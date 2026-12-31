package core

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/ushineko/angou/internal/keyring"
	"github.com/ushineko/angou/internal/localkey"
	"github.com/ushineko/angou/internal/prompt"
)

// installLocalKey gives this machine a new local key and a new keyring entry
// that opens it, then retires the ones they replace (spec 006 R3.1).
//
// The old pair is not touched until the new one is known to work. Each local key
// has an entry of its own, so writing the new password cannot destroy the old
// one, and a failure or an interruption leaves the machine opening the store the
// way it did before. The most an interruption leaves behind is an entry no key
// file refers to, which opens nothing.
func installLocalKey(ring keyring.Keyring, dir, fingerprint string, exported []byte, ev Events) error {
	previous := ownEntry(ring, dir, ev)

	secret, err := localkey.GenerateUnlockPassphrase()
	if err != nil {
		return err
	}
	defer prompt.Zero(secret)
	id, err := localkey.NewEntryID()
	if err != nil {
		return err
	}
	entry := localkey.EntryKey(fingerprint, id)

	if err := ring.Set(entry, secret); err != nil {
		_ = ring.Remove(entry)
		return err
	}
	staged, err := localkey.WriteStaged(dir, fingerprint, id, exported, secret)
	if err != nil {
		_ = ring.Remove(entry)
		return err
	}
	if err := checkStaged(ring, entry, staged, exported); err != nil {
		_ = localkey.DiscardStaged(staged)
		_ = ring.Remove(entry)
		return err
	}
	if err := localkey.CommitStaged(staged); err != nil {
		// The rename did not happen, so the previous key is still the one in
		// place.
		_ = localkey.DiscardStaged(staged)
		_ = ring.Remove(entry)
		return err
	}

	// Confirm the machine can now open the store by the keyring route, so a
	// broken setup is reported by the command that caused it rather than by the
	// next one the user runs (spec 001 R5.9).
	if err := SelfTest(dir, ev); err != nil {
		return fmt.Errorf("local key written but its self-test failed: %w", err)
	}

	if previous != "" {
		if err := ring.Remove(previous); err != nil {
			ev.noticef("angou: this machine is set up, but its previous keyring entry could not be "+
				"removed (%v). It no longer opens anything.", err)
		}
	}
	return nil
}

// checkStaged reads the password back from the keyring, rather than trusting the
// copy in memory, and confirms it opens the staged key.
func checkStaged(ring keyring.Keyring, entry, staged string, exported []byte) error {
	stored, err := ring.Get(entry)
	if err != nil {
		return fmt.Errorf("read back the new keyring entry: %w", err)
	}
	defer prompt.Zero(stored)
	identity, err := localkey.ReadStaged(staged, stored)
	if err != nil {
		return fmt.Errorf("check the new local key: %w", err)
	}
	defer prompt.Zero(identity)
	if !bytes.Equal(identity, exported) {
		return errors.New("the new local key did not round-trip")
	}
	return nil
}

// entryOpensKey reports whether the entry this machine's local key names holds
// the password that opens it. It returns nil, keyring.ErrNoEntry,
// localkey.ErrMismatch, or whatever stopped it finding out.
//
// It is also what decides whose an entry is. Setups made before spec 006 shared
// one entry per store, holding the password of whichever was made last, so the
// name alone does not say which setup would lose by its removal.
func entryOpensKey(ring keyring.Keyring, dir string) error {
	entry, err := localkey.Entry(dir)
	if err != nil {
		return err
	}
	secret, err := ring.Get(entry)
	if err != nil {
		return err
	}
	defer prompt.Zero(secret)
	identity, err := localkey.Read(dir, secret)
	if err != nil {
		return err
	}
	prompt.Zero(identity)
	return nil
}

// ownEntry returns the entry belonging to the local key in place, or nothing
// where there is no key, no entry, or an entry that is not this key's to remove.
func ownEntry(ring keyring.Keyring, dir string, ev Events) string {
	if !localkey.Exists(dir) {
		return ""
	}
	if err := entryOpensKey(ring, dir); err != nil {
		ev.logf("leaving the existing keyring entry alone: %v", err)
		return ""
	}
	entry, err := localkey.Entry(dir)
	if err != nil {
		return ""
	}
	return entry
}

// forgetEntry removes the entry that opens this machine's local key. Where it
// leaves one behind it returns the reason, worded for the user.
func forgetEntry(dir string) (string, error) {
	ring, err := keyring.Open()
	if errors.Is(err, keyring.ErrUnavailable) {
		return "The keyring could not be reached, so its entry for this store may still be there. " +
			"Without the local key it opens nothing.", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = ring.Close() }()

	err = entryOpensKey(ring, dir)
	switch {
	case errors.Is(err, keyring.ErrNoEntry):
		return "", nil
	case errors.Is(err, localkey.ErrMismatch):
		return "The keyring entry for this store was left in place. It does not open this local key, " +
			"so another setup of the store on this machine may be using it.", nil
	case errors.Is(err, localkey.ErrCorrupt):
		return "The local key was damaged, so angou could not tell which keyring entry was its own " +
			"and removed none.", nil
	case err != nil:
		return "", err
	}
	entry, err := localkey.Entry(dir)
	if err != nil {
		return "", err
	}
	return "", ring.Remove(entry)
}
