package twofactor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/ushineko/angou/internal/fsx"
)

// GrantLifetime is how long one accepted code lasts on a machine. It runs from
// when the code was entered and use does not extend it.
const GrantLifetime = 24 * time.Hour

const (
	machineFile = "twofactor.json"

	// AttemptsPerCommand is how many codes one command asks for.
	AttemptsPerCommand = 3
	freeFailures       = 3
	firstDelay         = 30 * time.Second
	maxDelay           = 15 * time.Minute
)

// ThrottledError reports that this machine has seen too many wrong codes.
type ThrottledError struct{ Wait time.Duration }

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("too many wrong codes on this machine; try again in %s",
		e.Wait.Round(time.Second))
}

// Machine is this machine's record for one store.
//
// Only the grant is authenticated. The counters are plain: deleting the file
// resets them, which costs whoever does it the grant and lifts the delay. They
// slow guessing through angou, and nothing more.
type Machine struct {
	GrantedAt int64  `json:"granted_at,omitempty"`
	GrantMAC  []byte `json:"grant_mac,omitempty"`
	// LastStep is the newest time step accepted here.
	LastStep    int64 `json:"last_step,omitempty"`
	Failures    int   `json:"failures,omitempty"`
	LastFailure int64 `json:"last_failure,omitempty"`
}

// LoadMachine reads the record from a store's local-state directory. A missing
// or unreadable one is an empty record, which means "ask for a code".
func LoadMachine(dir string) Machine {
	var m Machine
	raw, err := os.ReadFile(filepath.Join(dir, machineFile)) //nolint:gosec // a path this program chose
	if err != nil {
		return Machine{}
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return Machine{}
	}
	return m
}

// Save writes the record atomically at 0600.
func (m Machine) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode two-factor state: %w", err)
	}
	// CreateTemp creates the file at 0600.
	tmp, err := os.CreateTemp(dir, ".twofactor-*")
	if err != nil {
		return fmt.Errorf("write two-factor state: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op once renamed
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write two-factor state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write two-factor state: %w", err)
	}
	if err := fsx.Rename(tmp.Name(), filepath.Join(dir, machineFile)); err != nil {
		return fmt.Errorf("write two-factor state: %w", err)
	}
	return nil
}

// RemoveMachine deletes the record. Removing an absent one is not an error.
func RemoveMachine(dir string) error {
	err := os.Remove(filepath.Join(dir, machineFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove two-factor state: %w", err)
	}
	return nil
}

// Grant starts a new 24 hours.
//
// The MAC key comes from the authenticator secret, so writing a grant takes
// having had the store open, and a new enrollment voids every older grant.
func (m *Machine) Grant(e *Enrollment, now time.Time) error {
	mac, err := grantMAC(e, now.Unix())
	if err != nil {
		return err
	}
	m.GrantedAt, m.GrantMAC = now.Unix(), mac
	m.Failures, m.LastFailure = 0, 0
	return nil
}

// GrantExpires returns when the current grant runs out, or false when there is
// no valid one. A grant dated in the future is not valid: it means the clock
// moved, and honoring it would extend the 24 hours by that much.
func (m Machine) GrantExpires(e *Enrollment, now time.Time) (time.Time, bool) {
	want, err := grantMAC(e, m.GrantedAt)
	if err != nil || !hmac.Equal(want, m.GrantMAC) {
		return time.Time{}, false
	}
	granted := time.Unix(m.GrantedAt, 0)
	expires := granted.Add(GrantLifetime)
	if granted.After(now) || !now.Before(expires) {
		return time.Time{}, false
	}
	return expires, true
}

// Throttled returns an error while this machine has to wait before another try.
func (m Machine) Throttled(now time.Time) error {
	delay := delayFor(m.Failures)
	if delay == 0 {
		return nil
	}
	wait := time.Unix(m.LastFailure, 0).Add(delay).Sub(now)
	if wait <= 0 {
		return nil
	}
	// A last failure dated in the future must not lock anyone out for longer
	// than the delay itself.
	return &ThrottledError{Wait: min(wait, delay)}
}

// Failed records a wrong code.
func (m *Machine) Failed(now time.Time) {
	m.Failures++
	m.LastFailure = now.Unix()
}

func delayFor(failures int) time.Duration {
	if failures < freeFailures {
		return 0
	}
	delay := firstDelay
	for i := freeFailures; i < failures && delay < maxDelay; i++ {
		delay *= 2
	}
	return min(delay, maxDelay)
}

func grantMAC(e *Enrollment, grantedAt int64) ([]byte, error) {
	key := make([]byte, 32)
	r := hkdf.New(sha256.New, e.Secret, nil, []byte("angou two-factor grant v1"))
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, fmt.Errorf("derive grant key: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	_ = binary.Write(mac, binary.BigEndian, grantedAt)
	return mac.Sum(nil), nil
}
