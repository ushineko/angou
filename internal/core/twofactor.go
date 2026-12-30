package core

import (
	"errors"
	"fmt"
	"image"
	"path/filepath"
	"time"

	"github.com/ushineko/angou/internal/buildinfo"
	"github.com/ushineko/angou/internal/localkey"
	"github.com/ushineko/angou/internal/prompt"
	"github.com/ushineko/angou/internal/release"
	"github.com/ushineko/angou/internal/store"
	"github.com/ushineko/angou/internal/twofactor"
)

// Authenticator codes on top of whichever route opened the store (spec 005).
//
// admit is the check, and every path that hands a front end a Session goes
// through it. It is a rule this program applies after the store is decrypted in
// memory, not part of the encryption; internal/twofactor says what follows from
// that.

// TwoFactorVersion is the first release that knows about authenticator codes.
//
// Turning them on raises the store's version floor to this. An older angou
// ignores the enrollment and drops it the next time it rewrites the store
// metadata, which would turn the check off for every machine without a word.
const TwoFactorVersion = "0.7.0"

const codePrompt = "Authenticator code (or a backup code): "

var (
	// ErrTwoFactorOff reports an operation that needs an enrollment.
	ErrTwoFactorOff = errors.New("two-factor is off for this store. Turn it on with `angou 2fa enable`")
	// ErrTwoFactorOn reports an attempt to enroll over an existing enrollment.
	ErrTwoFactorOn = errors.New("two-factor is already on for this store. " +
		"To move it to a new phone, use `angou 2fa enable --replace`")
)

// admit returns nil once this machine holds a valid grant, asking for a code if
// it does not.
func admit(st *store.Store, secrets Secrets, ev Events) error {
	e := st.Meta().TwoFactor
	if e == nil {
		return nil
	}
	dir, err := localkey.Dir(st.Root())
	if err != nil {
		return err
	}
	if expires, ok := twofactor.LoadMachine(dir).GrantExpires(e, time.Now()); ok {
		ev.logf("two-factor: this machine's last code is good until %s", expires.Format(time.RFC3339))
		return nil
	}
	ev.logf("two-factor: this machine needs a code")
	return verifyCode(st, secrets, ev)
}

// verifyCode asks for a code and accepts nothing in its place, not even a valid
// grant. Success starts a new 24 hours on this machine.
func verifyCode(st *store.Store, secrets Secrets, ev Events) error {
	dir, err := localkey.Dir(st.Root())
	if err != nil {
		return err
	}
	var last error
	for range twofactor.AttemptsPerCommand {
		// Reloaded each time round: another angou may have been counting too.
		if err := twofactor.LoadMachine(dir).Throttled(time.Now()); err != nil {
			return joinCause(last, err)
		}
		question := codePrompt
		if last != nil {
			question = "angou: " + last.Error() + "\n" + codePrompt
		}
		code, err := secrets.Code(question)
		if err != nil {
			return err
		}
		last = tryCode(st, dir, string(code), ev)
		prompt.Zero(code)
		if last == nil {
			return nil
		}
		if !errors.Is(last, twofactor.ErrWrongCode) && !errors.Is(last, twofactor.ErrReusedCode) {
			return last
		}
	}
	return last
}

func joinCause(last, err error) error {
	if last == nil {
		return err
	}
	return fmt.Errorf("%w\n%w", last, err)
}

func tryCode(st *store.Store, dir, code string, ev Events) error {
	now := time.Now()
	m := twofactor.LoadMachine(dir)
	e := st.Meta().TwoFactor.Clone()

	step, err := e.Match(code, now, m.LastStep)
	switch {
	case err == nil:
		m.LastStep = step
	case errors.Is(err, twofactor.ErrWrongCode) && e.UseBackupCode(code):
		// Spent before it is honored: a code that could not be removed from the
		// store must not be accepted, or it would work again.
		if err := st.SetTwoFactor(e); err != nil {
			return fmt.Errorf("could not mark the backup code used, so it was not accepted: %w", err)
		}
		ev.noticef("angou: that backup code is now spent; %d left. If the phone is gone, enroll a new\n"+
			"one with `angou 2fa enable --replace`.", len(e.BackupSHA256))
	case errors.Is(err, twofactor.ErrWrongCode):
		m.Failed(now)
		// If failures cannot be counted, guessing cannot be slowed, so stop.
		if saveErr := m.Save(dir); saveErr != nil {
			return saveErr
		}
		return err
	default:
		return err
	}

	if err := m.Grant(e, now); err != nil {
		return err
	}
	if err := m.Save(dir); err != nil {
		return fmt.Errorf("the code was right, but this machine could not record it: %w", err)
	}
	return nil
}

// TwoFactor is the handle for managing codes.
//
// It opens without asking for a code, because its operations either report state
// or ask for a fresh one themselves. It is not a Session and gives no way to
// reach what the store holds.
type TwoFactor struct {
	st      *store.Store
	secrets Secrets
	ev      Events
	dir     string
}

// OpenTwoFactor opens a store to manage its two-factor setting.
func OpenTwoFactor(dir string, secrets Secrets, ev Events) (*TwoFactor, error) {
	dir = ExpandPath(dir)
	st, _, err := open(dir, secrets, ev)
	if err != nil {
		return nil, err
	}
	if err := CheckVersionFloor(st.Meta().VersionFloor, st.Root(), buildinfo.Version); err != nil {
		return nil, err
	}
	local, err := localkey.Dir(st.Root())
	if err != nil {
		return nil, err
	}
	return &TwoFactor{st: st, secrets: secrets, ev: ev, dir: local}, nil
}

// TwoFactorStatus is what can be said about a store's setting from here.
type TwoFactorStatus struct {
	On         bool
	EnrolledAt time.Time
	// Granted is true while this machine's last code is still good.
	Granted     bool
	Expires     time.Time
	BackupCodes int
}

// Status reports the setting. It never asks for a code.
func (t *TwoFactor) Status() TwoFactorStatus { return twoFactorStatus(t.st, t.dir) }

func twoFactorStatus(st *store.Store, localDir string) TwoFactorStatus {
	e := st.Meta().TwoFactor
	if e == nil {
		return TwoFactorStatus{}
	}
	expires, ok := twofactor.LoadMachine(localDir).GrantExpires(e, time.Now())
	return TwoFactorStatus{
		On:          true,
		EnrolledAt:  time.Unix(e.EnrolledAt, 0),
		Granted:     ok,
		Expires:     expires,
		BackupCodes: len(e.BackupSHA256),
	}
}

// Enrollment is what a front end shows while the phone is being set up. It
// carries the authenticator secret: put it in front of the user and nowhere
// else.
type Enrollment struct {
	QR   image.Image
	Text string
}

// Enroller shows an enrollment and returns the code the phone gives for it. It
// is called again with the reason when the code was wrong.
type Enroller func(e Enrollment, previous error) ([]byte, error)

// Enable enrolls a phone and returns the backup codes, which are shown once and
// cannot be recovered afterwards. Nothing is saved until a code from the phone
// has been checked, so a failed scan cannot lock anyone out.
//
// With an enrollment already in place, replace has to be set and a fresh code
// from the old one is asked for first.
func (t *TwoFactor) Enable(replace bool, enroll Enroller) ([]string, error) {
	if release.CompareVersions(buildinfo.Version, TwoFactorVersion) < 0 {
		return nil, fmt.Errorf("this angou is version %s, and two-factor needs %s or later: turning it "+
			"on makes the store refuse older versions, including this one", buildinfo.Version, TwoFactorVersion)
	}
	if t.st.Meta().TwoFactor != nil {
		if !replace {
			return nil, ErrTwoFactorOn
		}
		if err := verifyCode(t.st, t.secrets, t.ev); err != nil {
			return nil, err
		}
	}
	t.warnAboutOtherMachines()

	fresh, codes, err := twofactor.New(time.Now())
	if err != nil {
		return nil, err
	}
	qr, err := fresh.QRCode(filepath.Base(t.st.Root()))
	if err != nil {
		return nil, err
	}
	step, err := confirmEnrollment(fresh, Enrollment{QR: qr, Text: fresh.SecretText()}, enroll)
	if err != nil {
		return nil, err
	}

	// The floor first. If the second write fails, the store merely refuses old
	// versions; the other way round, an old version could erase the enrollment.
	if _, err := t.st.RaiseVersionFloor(TwoFactorVersion, release.CompareVersions); err != nil {
		return nil, err
	}
	if err := t.st.SetTwoFactor(fresh); err != nil {
		return nil, err
	}
	m := twofactor.Machine{LastStep: step}
	if err := m.Grant(fresh, time.Now()); err != nil {
		return codes, err
	}
	if err := m.Save(t.dir); err != nil {
		// On, and the codes still have to be shown. This machine just asks
		// again sooner than it would have.
		t.ev.noticef("angou: this machine could not record the code, so it will ask again: %v", err)
	}
	return codes, nil
}

func confirmEnrollment(fresh *twofactor.Enrollment, shown Enrollment, enroll Enroller) (int64, error) {
	var last error
	for range twofactor.AttemptsPerCommand {
		code, err := enroll(shown, last)
		if err != nil {
			return 0, err
		}
		step, err := fresh.Match(string(code), time.Now(), 0)
		prompt.Zero(code)
		if err == nil {
			return step, nil
		}
		last = err
	}
	return 0, fmt.Errorf("two-factor was not turned on: %w", last)
}

// warnAboutOtherMachines says what raising the version floor will do elsewhere,
// before it is done.
func (t *TwoFactor) warnAboutOtherMachines() {
	if release.CompareVersions(t.st.Meta().VersionFloor, TwoFactorVersion) >= 0 {
		return // already refusing anything older
	}
	artifacts, _ := release.List(filepath.Join(t.st.Root(), store.BootstrapDir))
	carried := "This store carries no installer that new. Install it on them yourself, or run\n" +
		"`angou release` first."
	for _, a := range artifacts {
		if release.CompareVersions(a.Version, TwoFactorVersion) >= 0 {
			carried = "This store carries a new enough angou for at least one platform; `angou doctor`\n" +
				"lists them."
			break
		}
	}
	t.ev.noticef("angou: turning this on makes the store refuse any angou older than %s, on every\n"+
		"machine, and turning it off again does not undo that. Upgrade the other machines first.\n%s",
		TwoFactorVersion, carried)
}

// Disable turns codes off for every machine. It asks for a fresh code.
func (t *TwoFactor) Disable() error {
	if t.st.Meta().TwoFactor == nil {
		return ErrTwoFactorOff
	}
	if err := verifyCode(t.st, t.secrets, t.ev); err != nil {
		return err
	}
	if err := t.st.SetTwoFactor(nil); err != nil {
		return err
	}
	return twofactor.RemoveMachine(t.dir)
}

// ReplaceBackupCodes voids the current backup codes and returns new ones. It
// asks for a fresh code.
func (t *TwoFactor) ReplaceBackupCodes() ([]string, error) {
	if t.st.Meta().TwoFactor == nil {
		return nil, ErrTwoFactorOff
	}
	if err := verifyCode(t.st, t.secrets, t.ev); err != nil {
		return nil, err
	}
	e := t.st.Meta().TwoFactor.Clone()
	codes, err := e.ReplaceBackupCodes()
	if err != nil {
		return nil, err
	}
	if err := t.st.SetTwoFactor(e); err != nil {
		return nil, err
	}
	return codes, nil
}
