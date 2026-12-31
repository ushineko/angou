// Package localkey manages the machine-local copy of the store identity.
//
// The local copy is wrapped by the unlock passphrase — 32 bytes from a CSPRNG,
// held only in the platform keyring (spec 001 R2.2, R2.4). It is disposable
// derived state: everything here can be rebuilt by re-running bootstrap against
// the store, so nothing in this package is a place of last resort for key
// material.
//
// No stretching is applied to the unlock passphrase. Argon2id exists on the
// recovery path because a human-chosen passphrase is guessable; a 256-bit random
// value is not, and spending 64 MiB and a quarter of a second on every command
// to stretch it would buy nothing. That difference in cost is the point of
// having two passphrases at all.
package localkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/hkdf"

	"github.com/ushineko/angou/internal/fsx"
)

// UnlockPassphraseLen is the size of the unlock passphrase (R2.2).
const UnlockPassphraseLen = 32

var (
	// ErrNoLocalKey reports that this machine holds no local copy for the store.
	ErrNoLocalKey = errors.New("no local key for this store")
	// ErrCorrupt reports local state that exists but cannot be used.
	ErrCorrupt = errors.New("local key state is unusable")
	// ErrMismatch reports a password that does not open the local key, which
	// means the keyring entry holds another setup's password.
	ErrMismatch = errors.New("the keyring entry does not open the local key")
)

// Version 1 files carry no entry ID, and their password is in an entry named
// after the store alone. Every setup of that store on the machine shared the
// entry, so setting up a second one broke the first (spec 006). They are still
// read, and never written.
const (
	legacyVersion = 1
	fileVersion   = 2
)

// entryIDLen is the size of an entry ID in bytes, before hex encoding.
const entryIDLen = 8

// file is the on-disk local key.
type file struct {
	Version int `json:"version"`
	// Fingerprint identifies which store this is, so the keyring entry can be
	// found without first decrypting the payload. It is local state in a 0700
	// directory, not something that travels with the store, so it carries none
	// of the correlation risk R1.3 keeps out of a blob header.
	Fingerprint string `json:"fingerprint"`
	// Entry is the ID of the keyring entry holding this file's password. It is
	// a name, not a secret.
	Entry   string `json:"entry,omitempty"`
	Payload []byte `json:"payload"`
}

// NewEntryID draws the ID that gives a local key a keyring entry of its own.
func NewEntryID() (string, error) {
	id := make([]byte, entryIDLen)
	if _, err := rand.Read(id); err != nil {
		return "", fmt.Errorf("generate keyring entry ID: %w", err)
	}
	return hex.EncodeToString(id), nil
}

// EntryKey is what the keyring files a local key's password under. An empty ID
// is a version 1 key.
func EntryKey(fingerprint, id string) string {
	if id == "" {
		return fingerprint
	}
	return fingerprint + "-" + id
}

// GenerateUnlockPassphrase draws a fresh unlock passphrase.
//
// It is drawn from crypto/rand and from nothing else. Deriving it from the
// hostname, /etc/machine-id, or any other host value would make the local
// wrapper recoverable by anyone who images the disk and reads this function
// (R2.3).
func GenerateUnlockPassphrase() ([]byte, error) {
	secret := make([]byte, UnlockPassphraseLen)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generate unlock passphrase: %w", err)
	}
	return secret, nil
}

// Dir returns the directory holding local state for a store.
func Dir(storeDir string) (string, error) {
	abs, err := filepath.Abs(storeDir)
	if err != nil {
		return "", fmt.Errorf("resolve store directory: %w", err)
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(baseDir(), "local", hex.EncodeToString(sum[:8])), nil
}

// baseDir is ~/.local/share/angou, isolated from the user's GnuPG keyring
// (R2.6).
func baseDir() string {
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "angou")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		// No discoverable home: fall back to the working directory rather than
		// writing key material somewhere the user cannot find it.
		return ".angou"
	}
	return filepath.Join(home, ".local", "share", "angou")
}

func path(storeDir string) (string, error) {
	dir, err := Dir(storeDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "identity.local"), nil
}

// Exists reports whether this machine holds a local copy for the store.
func Exists(storeDir string) bool {
	p, err := path(storeDir)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// Fingerprint returns the identity fingerprint recorded alongside the local copy.
func Fingerprint(storeDir string) (string, error) {
	f, err := load(storeDir)
	if err != nil {
		return "", err
	}
	return f.Fingerprint, nil
}

// Entry returns the keyring key the local copy's password is filed under.
func Entry(storeDir string) (string, error) {
	f, err := load(storeDir)
	if err != nil {
		return "", err
	}
	return EntryKey(f.Fingerprint, f.Entry), nil
}

// WriteStaged writes the wrapped identity to a temporary path beside its final
// one and returns that path, so a caller can check that it opens before it
// replaces a key that works. The local tree is 0700 throughout: it is key
// material (R2.6).
func WriteStaged(storeDir, fingerprint, entryID string, identity, unlock []byte) (string, error) {
	dir, err := Dir(storeDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create local key directory: %w", err)
	}
	payload, err := seal(unlock, identity)
	if err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(file{
		Version:     fileVersion,
		Fingerprint: fingerprint,
		Entry:       entryID,
		Payload:     payload,
	}, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode local key: %w", err)
	}
	staged := filepath.Join(dir, "identity.local.staged")
	if err := os.WriteFile(staged, raw, 0o600); err != nil {
		return "", fmt.Errorf("write staged local key: %w", err)
	}
	return staged, nil
}

// CommitStaged moves a staged local key into place, replacing any existing one.
func CommitStaged(staged string) error {
	final := filepath.Join(filepath.Dir(staged), "identity.local")
	if err := fsx.Rename(staged, final); err != nil {
		return fmt.Errorf("commit local key: %w", err)
	}
	return nil
}

// DiscardStaged removes a staged local key that will not be committed.
func DiscardStaged(staged string) error {
	if err := os.Remove(staged); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("discard staged local key: %w", err)
	}
	return nil
}

// Read unwraps the identity with the unlock passphrase.
func Read(storeDir string, unlock []byte) ([]byte, error) {
	f, err := load(storeDir)
	if err != nil {
		return nil, err
	}
	return f.unwrap(unlock)
}

// ReadStaged unwraps a staged local key that has not been committed yet.
func ReadStaged(staged string, unlock []byte) ([]byte, error) {
	f, err := loadFile(staged)
	if err != nil {
		return nil, err
	}
	return f.unwrap(unlock)
}

func (f file) unwrap(unlock []byte) ([]byte, error) {
	identity, err := open(unlock, f.Payload)
	if err != nil {
		return nil, ErrMismatch
	}
	return identity, nil
}

// Remove deletes the local copy. Removing absent state is not an error, because
// the operation's purpose is to leave nothing behind.
func Remove(storeDir string) error {
	dir, err := Dir(storeDir)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove local key: %w", err)
	}
	return nil
}

func load(storeDir string) (file, error) {
	p, err := path(storeDir)
	if err != nil {
		return file{}, err
	}
	return loadFile(p)
}

func loadFile(p string) (file, error) {
	var f file
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return f, ErrNoLocalKey
		}
		return f, fmt.Errorf("read local key: %w", err)
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return f, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	switch f.Version {
	case legacyVersion:
		// Whatever the file claims, a version 1 key has no entry of its own.
		f.Entry = ""
	case fileVersion:
		if id, err := hex.DecodeString(f.Entry); err != nil || len(id) != entryIDLen {
			return f, fmt.Errorf("%w: it names no valid keyring entry", ErrCorrupt)
		}
	default:
		return f, fmt.Errorf("%w: unsupported version %d", ErrCorrupt, f.Version)
	}
	return f, nil
}

// deriveKey turns the unlock passphrase into an AES-256 key. HKDF rather than a
// password KDF: the input is already 256 bits of CSPRNG output, so this is
// domain separation, not stretching.
func deriveKey(unlock []byte) ([]byte, error) {
	key := make([]byte, 32)
	r := hkdf.New(sha256.New, unlock, nil, []byte("angou local identity wrap v1"))
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, fmt.Errorf("derive local wrapping key: %w", err)
	}
	return key, nil
}

func seal(unlock, plaintext []byte) ([]byte, error) {
	gcm, err := newGCM(unlock)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func open(unlock, ciphertext []byte) ([]byte, error) {
	gcm, err := newGCM(unlock)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("ciphertext is shorter than its nonce")
	}
	nonce, body := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	out, err := gcm.Open(nil, nonce, body, nil)
	if err != nil {
		return nil, fmt.Errorf("authenticated decryption failed: %w", err)
	}
	return out, nil
}

func newGCM(unlock []byte) (cipher.AEAD, error) {
	key, err := deriveKey(unlock)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize AES: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize GCM: %w", err)
	}
	return gcm, nil
}
