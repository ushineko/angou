package gui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"fyne.io/fyne/v2"

	angoucontainer "github.com/ushineko/angou/internal/container"

	fd "github.com/ushineko/fynedesygn"

	"github.com/ushineko/angou/internal/core"
	"github.com/ushineko/angou/internal/store"
)

// Talking to the core from a GUI.
//
// internal/core is synchronous and asks for what it needs through callbacks: a
// passphrase through Secrets, a yes/no through Decider. On a terminal those
// block on a read. Here they have to block on a dialog, and a dialog cannot be
// answered by the thread that is blocked -- Fyne draws on one thread, and
// waiting on it from inside it is a deadlock.
//
// So every core call runs on a goroutine, and every callback hops back to the
// UI thread with fyne.Do to put its question on screen, then waits on a channel
// for the answer. That is the whole trick, and it is why nothing in this file
// may be called from a widget handler directly.

// StoreEnv names the environment variable holding the default store directory.
const StoreEnv = "ANGOU_STORE"

// prefStore is where the GUI used to remember the chosen store, before the
// choice moved into the config file both front ends read. Still read once, to
// migrate a window that had already been pointed at a store.
const prefStore = "store.dir"

// storeDir is the store this window is working with, or empty when none has
// been chosen.
//
// $ANGOU_STORE wins when it is set, so a shell that already names a store keeps
// naming it and the CLI and the GUI agree in that session. Otherwise the
// remembered choice is used, because a GUI is normally launched from a desktop
// entry with no environment at all — requiring the variable would mean the
// taskbar icon always led to first-run setup.
//
// The remembered choice lives in core's config file rather than in Fyne's
// preferences, which is what makes `angou ls` in a terminal and the window agree
// about which store this machine works with. They are one tool over one store;
// having each front end remember its own was a difference with no reason behind
// it.
//
// A store path is not a secret. It is already in $ANGOU_STORE, in the shell
// history of anyone using the CLI, and in doctor's output. What is never
// written there is a fingerprint, a passphrase, or anything out of the store.
func (u *ui) storeDir() string {
	if v := os.Getenv(StoreEnv); v != "" {
		return v
	}
	if dir := core.RememberedStore(); dir != "" {
		return dir
	}
	// A window that had chosen a store before the choice was shared: adopt it
	// once, so upgrading does not look like the store was forgotten.
	if old := u.sh.App.Preferences().String(prefStore); old != "" {
		if err := core.RememberStore(old); err == nil {
			u.sh.App.Preferences().RemoveValue(prefStore)
		}
		return old
	}
	return ""
}

// setStoreDir remembers a store and reloads everything for it.
func (u *ui) setStoreDir(dir string) {
	if err := core.RememberStore(dir); err != nil {
		u.sh.Flash("Could not remember "+dir+" as this machine's store: "+err.Error()+
			". This window is using it, but the command line and the next run will not.", fd.StatusWarn)
	}
	u.session = Session{StoreDir: dir}
	// Everything on screen describes the previous store.
	u.entries, u.entriesOK = nil, false
	u.doctor, u.doctorOK = nil, false
	u.releases, u.releasesOK = nil, false
	u.agentOK = false
	u.twoFactor = TwoFactorState{}
	u.candidates = nil
	u.sh.Rebuild()
	if os.Getenv(StoreEnv) != "" && os.Getenv(StoreEnv) != dir {
		u.sh.Flash("$"+StoreEnv+" is set and takes precedence, so this window is still using "+
			os.Getenv(StoreEnv)+".", fd.StatusWarn)
	}
}

// guiSecrets asks for a passphrase in a modal dialog.
//
// The buffer it returns is core's to zero. This type keeps no copy: R7.2 forbids
// a passphrase living in a widget, a field, or a closure past the operation that
// needed it, and a struct field here would be exactly that.
type guiSecrets struct{ u *ui }

func (g guiSecrets) Recovery(prompt string) ([]byte, error) {
	secret := ask(g.u, func(answer chan<- []byte) { g.u.askPassphrase(prompt, answer) })
	if secret == nil {
		return nil, core.ErrNoSecret
	}
	return secret, nil
}

// Code asks for an authenticator code. Like Recovery, it keeps no copy.
func (g guiSecrets) Code(prompt string) ([]byte, error) {
	code := ask(g.u, func(answer chan<- []byte) { g.u.askCode(prompt, answer) })
	if code == nil {
		return nil, core.ErrNoSecret
	}
	return code, nil
}

// guiDecider answers core's mid-operation questions in a dialog.
type guiDecider struct{ u *ui }

func (g guiDecider) Ask(d core.Decision) bool {
	return ask(g.u, func(answer chan<- bool) { g.u.askDecision(d, answer) })
}

// events routes core's reporting into the window: verbose logging is dropped
// (there is no stderr to write to and no --verbose to ask for it), and notices
// become banners.
//
// The wording is core's, unchanged. That is the point of the contract: the two
// front ends must not drift into telling users different things about the same
// state.
func (u *ui) events() core.Events {
	return core.Events{
		Notice: func(msg string) {
			fyne.Do(func() { u.sh.Flash(msg, fd.StatusWarn) })
		},
	}
}

// withSession runs fn against an open store, off the UI thread.
//
// The session is not cached between calls. Holding one open for the lifetime of
// the window would keep the unlocked identity in memory for as long as the
// window is up, which is the agent's job -- bounded and visible -- rather than
// something a window should do quietly. Where that cost is real, the answer is
// to start an agent, not to make this window a worse one.
func (u *ui) withSession(what string, fn func(*core.Session) error) {
	u.withSessionThen(what, fn, func() {})
}

// withSessionThen also runs after on the UI thread, however it went, before the
// progress comes down and the section rebuilds.
func (u *ui) withSessionThen(what string, fn func(*core.Session) error, after func()) {
	dir := u.storeDir()
	if dir == "" {
		u.sh.Flash("No store is configured. Set $"+StoreEnv+" or run the first-run setup.", fd.StatusBad)
		after()
		return
	}
	go func() {
		done := u.busy(what + "…")
		defer done()
		defer fyne.Do(after)

		s, err := core.Open(dir, guiSecrets{u: u}, u.events())
		if err != nil {
			// Mark the load attempted. Without this a failed or cancelled open
			// leaves the section asking again on the next rebuild, which turns
			// one declined passphrase dialog into an endless run of them.
			//
			// The route is dropped for the same reason: a machine whose
			// two-factor code has run out no longer opens without asking, so
			// arriving at a section must not try again by itself.
			fyne.Do(func() {
				u.entriesOK, u.doctorOK, u.agentOK = true, true, true
				u.session.Route = core.RouteNone
			})
			u.report(what, err)
			return
		}
		if err := fn(s); err != nil {
			u.report(what, err)
		}
	}()
}

// report puts an error on screen, or says nothing when the user simply declined.
func (u *ui) report(what string, err error) {
	if errors.Is(err, core.ErrNoSecret) || errors.Is(err, core.ErrDeclined) {
		return // the user answered no; that is not a failure to report
	}
	fyne.Do(func() { u.sh.Flash(what+": "+reportText(err), fd.StatusBad) })
}

// reportText is an error as this window words it. Where core names a command,
// the window has a button instead.
func reportText(err error) string {
	if again, ok := errors.AsType[*core.SetUpAgainError](err); ok {
		return again.Reason + " The store itself is not affected. In Machine, use Bootstrap under " +
			"\"Set this machine up\". It asks for the recovery passphrase."
	}
	return err.Error()
}

// ok reports a completed operation, and treats what is on screen as stale.
//
// An operation that succeeded has usually changed the store, so refreshing the
// section without discarding what it was built from would redraw the same
// out-of-date listing. Invalidating is the safe default: reloading costs one
// store open, and showing a store that no longer matches reality is how someone
// removes the wrong file.
func (u *ui) ok(msg string) {
	fyne.Do(func() {
		u.sh.Flash(msg, fd.StatusGood)
		u.sh.Invalidate()
	})
}

// opensWithoutAsking reports whether reopening the store would go through
// silently — a machine holding a local key, or one with a live agent session.
//
// It decides whether a section reloads by itself. Where reopening is free the
// listing should be current, because the store is a directory other things write
// to: a file encrypted from the command line, or synced in from another machine,
// is not something the window should keep quiet about until it is restarted.
// Where reopening means a passphrase prompt, doing that on every navigation
// would be intolerable, so those machines refresh on request instead.
func (u *ui) opensWithoutAsking() bool {
	return u.session.Route == core.RouteLocalKey || u.session.Route == core.RouteAgent
}

// Loaded data.
//
// Each section renders from these and asks for them when they are empty. They
// are filled on a goroutine and the section is rebuilt when they arrive, which
// is what keeps the window responsive while a store is being opened -- opening
// one can mean an Argon2id derivation and a passphrase dialog.

// loadEntries fills the store listing.
func (u *ui) loadEntries() {
	if u.opening {
		return
	}
	u.opening = true
	u.withSessionThen("Open the store", func(s *core.Session) error {
		entries := make([]StoreEntry, 0, len(s.List()))
		for _, e := range s.List() {
			entries = append(entries, entryFrom(s, e))
		}
		trusted, route := s.IndexTrusted(), s.Route()
		fyne.Do(func() {
			u.entries, u.entriesOK = entries, true
			// The status bar names the route, so it is redrawn rather than
			// left showing what was true before the store was opened.
			u.session.Route = route
			if !trusted {
				u.sh.Flash("The index is missing or did not verify, so this listing is empty. "+
					"Reindex rebuilds it from the blobs themselves.", fd.StatusWarn)
			}
			u.sh.Rebuild()
		})
		return nil
	}, func() { u.opening = false })
}

// loadDoctor fills the diagnostic report.
//
// core.NoSecrets, not the dialog: doctor is what someone runs when a command is
// already failing in a way they do not understand, and opening it with a
// passphrase prompt would be a worse diagnostic. The report is smaller without
// the store-level facts, not wrong.
func (u *ui) loadDoctor() {
	dir := u.storeDir()
	if dir == "" {
		return
	}
	go func() {
		done := u.busy("Inspecting this machine…")
		defer done()
		r := core.Doctor(dir, core.NoSecrets{}, core.Events{})
		groups := make([]DoctorGroup, 0, len(r.Sections))
		for _, sec := range r.Sections {
			g := DoctorGroup{Title: sec.Title}
			for _, f := range sec.Findings {
				g.Rows = append(g.Rows, DoctorRow{
					Label:  f.Label,
					Value:  f.Value,
					Status: statusFrom(f.Severity),
				})
			}
			groups = append(groups, g)
		}
		fyne.Do(func() {
			u.doctor, u.doctorOK = groups, true
			u.sh.Refresh()
		})
	}()
}

// loadAgent fills the session-cache state.
func (u *ui) loadAgent() {
	dir := u.storeDir()
	if dir == "" {
		return
	}
	go func() {
		done := u.busy("Checking for an agent session…")
		defer done()
		st, err := core.AgentState(dir)
		if err != nil {
			// Not worth a banner: an unreachable agent is the normal case. Mark
			// it loaded anyway, or the section asks again on every rebuild.
			fyne.Do(func() { u.agentOK = true })
			return
		}
		socket, _ := core.AgentSocket(dir)
		fyne.Do(func() {
			u.agentOK = true
			u.session.Agent = AgentState{
				Running:   st.Running && !st.Expired,
				Remaining: st.Remaining,
				Socket:    socket,
			}
			u.sh.Refresh()
		})
	}()
}

// entryFrom converts a core listing row into what the table renders.
func entryFrom(s *core.Session, e store.IndexEntry) StoreEntry {
	// The blob name is derived rather than stored in the index: it is the keyed
	// hash of the logical path, which is what makes the store's filenames
	// disclose nothing about what is in it.
	raw, err := s.BlobID(e.Path)
	if err != nil {
		raw = ""
	}
	return StoreEntry{
		LogicalPath: e.Path,
		RawName:     raw,
		Size:        e.Size,
		Mode:        e.Mode,
		Modified:    time.Unix(e.MTime, 0),
		Origin:      e.Origin,
	}
}

// statusFrom maps a core severity onto the window's own ranking. They are
// deliberately separate types: core's is about the finding, this one is about
// how to paint it.
func statusFrom(s core.Severity) fd.Status {
	switch s {
	case core.SeverityGood:
		return fd.StatusGood
	case core.SeverityWarn:
		return fd.StatusWarn
	case core.SeverityBad:
		return fd.StatusBad
	}
	return fd.StatusInfo
}

// formatMode renders a POSIX mode as rwxr-xr-x. The CLI has its own copy beside
// its listing code; the two are small, independent, and would be a worse
// dependency than a duplicate.
func formatMode(mode uint32) string {
	const bits = "rwxrwxrwx"
	out := []byte("---------")
	for i := 0; i < 9; i++ {
		if mode&(1<<uint(8-i)) != 0 {
			out[i] = bits[i]
		}
	}
	return string(out)
}

// encryptSelected encrypts the ticked candidates.
//
// The checkbox list is the decider: core asks about each file, and the answer
// is already recorded. That is the same operation the CLI runs with --auto,
// with a different Decider behind it — which is the whole point of the contract.
func (u *ui) encryptSelected(cands []ScanCandidate) {
	var chosen []core.Candidate
	for _, c := range cands {
		if c.Selected && !c.Stored {
			chosen = append(chosen, core.Candidate{Path: c.Path, Reason: c.Reason, Size: c.Size})
		}
	}
	if len(chosen) == 0 {
		u.sh.Flash("Nothing is selected.", fd.StatusWarn)
		return
	}

	u.withSession("Encrypt", func(s *core.Session) error {
		r, err := s.EncryptCandidates(context.Background(), chosen, angoucontainer.EncodingArmor,
			core.DeciderFunc(func(core.Decision) bool { return true }), core.EncryptProgress{
				Skipped: func(src string, err error) {
					if err != nil {
						path := src
						cause := err
						fyne.Do(func() { u.sh.Flash("Skipped "+path+": "+cause.Error(), fd.StatusWarn) })
					}
				},
			})
		if err != nil {
			return err
		}
		u.ok(fmt.Sprintf("Encrypted %d, skipped %d. The originals are untouched.", r.Stored, r.Skipped))
		return nil
	})
}

// createStore is the first-run flow: init, then optionally set this machine up.
//
// The passphrase is shown only after the store it opens exists. Telling someone
// to write down a phrase before the thing it unlocks has been created hands them
// a phrase that opens nothing when creation fails — and creation does fail, on a
// full disk, an unwritable directory, or a machine without the memory for the
// derivation.
func (u *ui) createStore(dir string, generate, bootstrap bool) {
	if dir == "" {
		u.sh.Flash("Choose a directory for the store first.", fd.StatusWarn)
		return
	}
	if core.StoreExists(dir) {
		u.sh.Flash(dir+" already holds a store. Choose \"Open a store that already exists\" to "+
			"use it; initializing over it is not offered.", fd.StatusBad)
		return
	}

	go func() {
		// Slow in a way that needs saying: creating a store derives a key with
		// Argon2id and generates a keypair, and a window that looks frozen
		// invites a second click on a button that must not run twice.
		done := u.busy("Creating the store…")
		defer done()

		var (
			secret    []byte
			bits      float64
			generated bool
		)
		if generate {
			phrase, b, err := core.GeneratePassphrase()
			if err != nil {
				u.report("Create the store", err)
				return
			}
			secret, bits, generated = []byte(phrase), b, true
		} else {
			var err error
			secret, err = guiSecrets{u: u}.Recovery("Choose a recovery passphrase:")
			if err != nil {
				u.report("Create the store", err)
				return
			}
			bits, err = core.CheckPassphrase(string(secret))
			if err != nil {
				zero(secret)
				u.report("Create the store", err)
				return
			}
		}
		defer zero(secret)

		s, err := core.Init(dir, secret, u.events())
		if err != nil {
			u.report("Create the store", err)
			return
		}
		if generated {
			shown := string(secret)
			ask(u, func(read chan<- struct{}) { u.showRecoveryPassphrase(shown, bits, read) })
		}

		if !bootstrap {
			fyne.Do(func() { u.setStoreDir(dir) })
			u.ok("Created the store at " + dir + ".")
			return
		}
		exported, err := s.ExportLocalIdentity()
		if err != nil {
			u.report("Set this machine up", err)
			return
		}
		defer zero(exported)
		if _, err := s.SetUpMachine(exported); err != nil {
			u.report("Set this machine up", err)
			return
		}
		fyne.Do(func() { u.setStoreDir(dir) })
		u.ok("Created the store at " + dir + " and set this machine up.")
	}()
}

// startScan walks a directory for credentials and fills the Encrypt list.
//
// Separate from the button that usually starts it so a capture can drive it
// too: the Encrypt section is a list of what a scan found, and photographing it
// with nothing found shows nothing worth showing.
func (u *ui) startScan(root string) {
	u.scanning = true
	u.sh.Refresh()
	go func() {
		done := u.busy("Scanning for credentials…")
		defer func() {
			done()
			fyne.Do(func() {
				u.scanning = false
				u.sh.Refresh()
			})
		}()

		found, err := core.Scan(root)
		if err != nil {
			u.report("Scan", err)
			return
		}
		out := make([]ScanCandidate, 0, len(found))
		for _, c := range found {
			sc := ScanCandidate{Path: c.Path, Reason: c.Reason, Size: c.Size, Selected: true}
			if _, err := core.StoredAs(c.Path); err != nil {
				// A file the store cannot name is shown with the reason rather
				// than silently dropped, and cannot be selected.
				sc.Reason = c.Reason + " — cannot be stored: " + err.Error()
				sc.Selected, sc.Stored = false, true
			}
			out = append(out, sc)
		}
		fyne.Do(func() {
			u.candidates = out
			if len(out) == 0 {
				u.sh.Flash("Nothing under "+root+" looked like a credential. That is not an "+
					"assurance: the scan knows the usual names and places, not every way a "+
					"secret can be written down.", fd.StatusInfo)
			}
			u.sh.Refresh()
		})
	}()
}

// loadReleases fills the bootstrap-namespace listing.
func (u *ui) loadReleases() {
	u.withSession("Read the bootstrap namespace", func(s *core.Session) error {
		arts, err := s.StashedBinaries()
		if err != nil {
			return err
		}
		out := make([]ReleaseEntry, 0, len(arts))
		for _, a := range arts {
			out = append(out, ReleaseEntry{
				Kind:     string(a.Kind),
				Platform: a.GOOS + "/" + a.GOARCH,
				Version:  a.Version,
				Size:     a.Metadata.Size,
				// release.List only returns an artifact when its signature and
				// metadata are both present and parse, so anything listed here
				// is signed. The field stays because an unsigned leftover on
				// disk is a state worth being able to show.
				Signed: true,
			})
		}
		fyne.Do(func() {
			u.releases, u.releasesOK = out, true
			u.sh.Refresh()
		})
		return nil
	})
}
