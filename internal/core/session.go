package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ushineko/angou/internal/agent"
	"github.com/ushineko/angou/internal/buildinfo"
	"github.com/ushineko/angou/internal/keyring"
	"github.com/ushineko/angou/internal/localkey"
	"github.com/ushineko/angou/internal/prompt"
	"github.com/ushineko/angou/internal/release"
	"github.com/ushineko/angou/internal/store"
)

// BootstrapScriptName is the plaintext entrypoint kept beside the store.
const BootstrapScriptName = "bootstrap.sh"

// Route names how a store was opened.
//
// A front end that does not report this leaves the user unable to tell a machine
// that has been set up from one asking for the passphrase every time, which is
// the single most useful thing to know about a machine's relationship to a
// store. The CLI reports it in its --verbose stream; the GUI shows it in the
// status bar.
type Route int

const (
	// RouteNone means no store is open.
	RouteNone Route = iota
	// RouteAgent means a running agent served the key.
	RouteAgent
	// RouteLocalKey means the machine-local key was unwrapped with the keyring.
	RouteLocalKey
	// RouteRecovery means the store's own key bundle was opened with the
	// recovery passphrase, which is the route for a machine that has not been
	// set up.
	RouteRecovery
)

// String names the route in the words the interface uses.
func (r Route) String() string {
	switch r {
	case RouteAgent:
		return "an agent session"
	case RouteLocalKey:
		return "this machine's key"
	case RouteRecovery:
		return "the recovery passphrase"
	}
	return "not open"
}

// Open unlocks the store by whichever route this machine supports, then asks for
// an authenticator code where the store requires one.
//
// The fast route is the machine-local copy of the identity, unwrapped with the
// unlock passphrase held in the keyring. The slow route is the store's own key
// bundle under the recovery passphrase, which is what a machine uses before it
// has been bootstrapped and the only route where no keyring backend exists
// (spec 001 R2.5).
func Open(dir string, secrets Secrets, ev Events) (*Session, error) {
	dir = ExpandPath(dir)
	s, route, err := open(dir, secrets, ev)
	if err != nil {
		return nil, err
	}
	// The version floor is checked on every unlock, not only in bootstrap.
	// Checking it there alone would leave the rollback R5.4.2 exists to stop
	// perfectly usable once the older binary was installed: it could still read
	// and write every blob, which is the part that matters.
	if err := CheckVersionFloor(s.Meta().VersionFloor, s.Root(), buildinfo.Version); err != nil {
		return nil, err
	}
	if err := admit(s, secrets, ev); err != nil {
		return nil, err
	}
	finish(s, ev)
	if route == RouteRecovery {
		// After finish, not before: the order these lines appear in is part of
		// the output the e2e suite and the user's eye both depend on.
		suggestBootstrap(dir, ev)
	}
	return &Session{st: s, ev: ev, route: route}, nil
}

// OpenDiagnostic does everything Open does except enforce the version floor.
//
// It exists for `doctor`, which is the command someone runs to find out why
// everything else is refusing. A diagnostic that refuses for the very reason
// being diagnosed tells the user nothing; doctor reports the floor instead.
func OpenDiagnostic(dir string, secrets Secrets, ev Events) (*Session, error) {
	dir = ExpandPath(dir)
	s, route, err := open(dir, secrets, ev)
	if err != nil {
		return nil, err
	}
	if err := admit(s, secrets, ev); err != nil {
		return nil, err
	}
	finish(s, ev)
	if route == RouteRecovery {
		suggestBootstrap(dir, ev)
	}
	return &Session{st: s, ev: ev, route: route}, nil
}

// open takes the first route this machine supports, and reports which one. The
// caller suggests bootstrapping only after the recovery route.
func open(dir string, secrets Secrets, ev Events) (*store.Store, Route, error) {
	ev.logf("opening store %s", dir)

	// The agent first, when one is running: it is the only route that costs
	// neither a key derivation nor a keyring round trip.
	if s, err := openFromAgent(dir); err == nil {
		ev.logf("using the running agent")
		return s, RouteAgent, nil
	} else if !errors.Is(err, agent.ErrNoAgent) && !errors.Is(err, agent.ErrExpired) {
		// A reachable agent that refused is worth reporting rather than
		// silently working around.
		ev.noticef("angou: the agent for this store did not serve the key (%v); falling back.", err)
	}

	if localkey.Exists(dir) {
		ev.logf("using the machine-local key and the keyring")
		s, err := OpenLocal(dir, ev)
		return s, RouteLocalKey, err
	}

	ev.logf("no local key on this machine; using the recovery passphrase")
	s, err := openWithRecovery(dir, secrets, ev)
	if err != nil {
		return nil, RouteNone, err
	}
	return s, RouteRecovery, nil
}

// suggestBootstrap points out the faster route, but only where taking it would
// actually work.
//
// This machine is opening the store the slow way — a passphrase prompt and a key
// derivation on every command — and that is the fallback for machines with no
// keyring rather than the way the tool is meant to be used. Someone who has
// never been told about `bootstrap` has no reason to suspect it exists. The
// keyring is checked first so the suggestion is never made where it cannot be
// followed.
func suggestBootstrap(dir string, ev Events) {
	// Available, not Open. Opening a wallet can raise a dialog and wait for it,
	// and blocking a command in order to offer advice about it would be a worse
	// bug than the missing advice.
	if !keyring.Available() {
		return
	}
	ev.noticef("angou: this machine asks for the recovery passphrase every time. "+
		"To stop that:\n    angou bootstrap --store %s", dir)
}

// openFromAgent takes the cached route.
func openFromAgent(dir string) (*store.Store, error) {
	client, err := agent.Dial(dir)
	if err != nil {
		return nil, err
	}
	identity, err := client.Identity()
	if err != nil {
		return nil, err
	}
	defer prompt.Zero(identity)
	return store.OpenWithExportedIdentity(dir, identity)
}

// SetUpAgainError reports a local key that nothing on this machine can open. The
// store is unaffected, and setting the machine up again is the way out. Reason
// is separate so each front end can name its own way of doing that.
type SetUpAgainError struct {
	Dir    string
	Reason string
	Err    error
}

func (e *SetUpAgainError) Error() string {
	return e.Reason + "\nThe store itself is not affected, but nothing local can recover this " +
		"machine's key. Have the recovery passphrase ready, and set the machine up again:\n" +
		"    angou bootstrap --force --store " + e.Dir
}

func (e *SetUpAgainError) Unwrap() error { return e.Err }

// OpenLocal takes the keyring route. It does not silently fall back to the
// recovery passphrase on failure: a local key that will not open is a state the
// user has to know about, and R2.4 requires the tool to say so rather than issue
// a passphrase prompt the user cannot answer.
func OpenLocal(dir string, ev Events) (*store.Store, error) {
	dir = ExpandPath(dir)
	entry, err := localkey.Entry(dir)
	if err != nil {
		return nil, err
	}

	ring, err := keyring.Open()
	if err != nil {
		if errors.Is(err, keyring.ErrUnavailable) {
			return nil, fmt.Errorf("this machine holds a local key for the store, but no keyring is "+
				"reachable to unlock it.\nStart the keyring, or remove the local key and use the "+
				"recovery passphrase:\n    angou bootstrap --forget\nUnderlying cause: %w", err)
		}
		return nil, err
	}
	defer func() { _ = ring.Close() }()

	unlockSecret, err := ring.Get(entry)
	if err != nil {
		if errors.Is(err, keyring.ErrNoEntry) {
			// R2.4: the keyring entry is the unlock passphrase's only copy, so
			// this state is unrecoverable locally. Say that, rather than
			// prompting for something the user was never told.
			return nil, &SetUpAgainError{Dir: dir, Err: err,
				Reason: "The local key for this store is present, but its keyring entry is gone, and " +
					"that entry was the only copy of the password protecting it."}
		}
		return nil, err
	}
	defer prompt.Zero(unlockSecret)

	exported, err := localkey.Read(dir, unlockSecret)
	if errors.Is(err, localkey.ErrMismatch) {
		return nil, &SetUpAgainError{Dir: dir, Err: err,
			Reason: "The keyring entry does not open this machine's local key: the password in it " +
				"belongs to something else."}
	}
	if err != nil {
		return nil, err
	}
	defer prompt.Zero(exported)

	ev.logf("unwrapped the local key with the keyring entry")
	return store.OpenWithExportedIdentity(dir, exported)
}

// openWithRecovery takes the recovery-passphrase route.
func openWithRecovery(dir string, secrets Secrets, ev Events) (*store.Store, error) {
	secret, err := secrets.Recovery("Recovery passphrase: ")
	if err != nil {
		return nil, err
	}
	defer prompt.Zero(secret)

	s, err := store.Open(dir, secret)
	if err != nil {
		return nil, err
	}
	ev.logf("opened the key bundle with the recovery passphrase")
	return s, nil
}

// finish runs the checks every unlock performs once the store is open.
func finish(s *store.Store, ev Events) {
	// Opportunistic drift check on every unlock (R5.8.1). A warning, never a
	// failure: an altered installer does not make the store unreadable.
	warnIfBootstrapDrifted(s, ev)
	ev.logf("store identity %s", s.Fingerprint())
	ev.logf("index %s", map[bool]string{true: "loaded", false: "missing or unverified"}[s.IndexTrusted])

	if !s.IndexTrusted {
		// R3.7: the index is a cache, never authoritative. Degrade browsing and
		// say so, rather than failing an operation that does not need it.
		ev.notice("angou: the index is missing or did not verify; run `angou reindex` to rebuild it.")
	}
}

// OpenQuietly opens the store by whichever route needs no interaction, so a
// diagnostic can report store-level facts when it can and stay silent when it
// cannot. It never prompts: doctor is what a user runs when something is already
// confusing, and a diagnostic that stops to ask for a passphrase is a worse
// diagnostic.
func OpenQuietly(dir string, secrets Secrets, ev Events) (*store.Store, error) {
	dir = ExpandPath(dir)
	if localkey.Exists(dir) {
		s, err := OpenLocal(dir, ev)
		if err != nil {
			return nil, err
		}
		finish(s, ev)
		return s, nil
	}
	secret, err := secrets.Recovery("")
	if err != nil {
		return nil, errors.New("no non-interactive route into the store")
	}
	defer prompt.Zero(secret)
	s, err := store.Open(dir, secret)
	if err != nil {
		return nil, err
	}
	finish(s, ev)
	return s, nil
}

// warnIfBootstrapDrifted compares each installer beside the store against the
// digest recorded inside it. This is drift detection after the fact, never a
// guarantee about the first run. An installer with no recorded digest is not
// reported: there is nothing to compare it against.
func warnIfBootstrapDrifted(s *store.Store, ev Events) {
	checks, err := checkInstallers(s)
	if err != nil {
		return
	}
	for _, c := range checks {
		if c.Recorded != "" && !c.Matches {
			ev.noticef("angou: WARNING — %s does not match the digest recorded in this store.\n"+
				"angou: Read it before any machine runs it; see `angou verify-bootstrap`.", c.Name)
		}
	}
}

// CheckVersionFloor refuses a binary older than the floor the store records.
//
// A validly signed old release is still an old release, and replaying one is how
// write access to a store becomes execution (R5.4.2).
func CheckVersionFloor(floor, root, version string) error {
	if floor == "" {
		return nil
	}
	if release.CompareVersions(version, floor) >= 0 {
		return nil
	}
	// Say how to fix it, not only what is wrong. The machine hitting this has an
	// old angou and a synced store, and the store is carrying the current
	// version and an installer for it — so the answer is sitting right there,
	// and "install the current version" on its own sends someone looking for a
	// download page.
	remedy := "Install the current version and try again"
	if name, command := HostInstaller(root); fileExists(filepath.Join(root, name)) {
		remedy = "This store carries the current version and an installer for it:\n" +
			"    " + command + "\n" +
			"That installs " + floor + " here, after which this command works."
	}
	return fmt.Errorf("this angou is version %s, but %s has had %s installed from it.\n"+
		"Refusing to bootstrap with an older binary: a validly signed old release is still\n"+
		"an old release, and replaying one is how write access to a store becomes execution.\n"+
		"%s",
		version, root, floor, remedy)
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
