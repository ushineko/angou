// Package twofactor holds the authenticator-code check: enrollment, code and
// backup-code verification, and this machine's 24-hour grant (spec 005).
//
// What it is not: part of the store's encryption. There is no server, so the
// program checking a code has to hold the secret that generates it, and it only
// has that after the store is already open in memory. The check is a rule angou
// applies. A modified build, or any program holding the recovery passphrase or
// this machine's keyring entry, can skip it, and nothing here should be
// described as though it could not.
package twofactor

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"strings"
	"time"

	"github.com/boombuler/barcode/qr"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
)

const (
	// secretSize is 160 bits, the length RFC 4226 recommends for HMAC-SHA-1.
	secretSize = 20
	period     = 30
	codeDigits = 6
	// skew is how many steps either side of the current one are accepted.
	skew = 1

	// BackupCodeCount is how many backup codes a set holds.
	BackupCodeCount = 10
	// backupCodeLen is 16 base32 characters, 80 bits.
	backupCodeLen = 16

	quietZone = 4
)

var (
	// ErrWrongCode reports a code that is not valid now and is not an unused
	// backup code.
	ErrWrongCode = errors.New("that code is not right. If it keeps failing, check this machine's clock")
	// ErrReusedCode reports a code this machine has already accepted.
	ErrReusedCode = errors.New("that code was already used on this machine; wait for the next one")
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Enrollment is what the store records. It lives inside the store's encrypted
// metadata.
type Enrollment struct {
	Secret     []byte `json:"secret"`
	EnrolledAt int64  `json:"enrolled_at"`
	// BackupSHA256 holds digests of the unused backup codes. A plain hash is
	// enough: each code is 80 random bits, not something a person chose.
	BackupSHA256 []string `json:"backup_sha256,omitempty"`
}

// New draws a fresh enrollment and its backup codes.
func New(now time.Time) (*Enrollment, []string, error) {
	secret := make([]byte, secretSize)
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, fmt.Errorf("generate authenticator secret: %w", err)
	}
	e := &Enrollment{Secret: secret, EnrolledAt: now.Unix()}
	codes, err := e.ReplaceBackupCodes()
	if err != nil {
		return nil, nil, err
	}
	return e, codes, nil
}

// Clone returns a copy that can be changed without touching the original.
func (e *Enrollment) Clone() *Enrollment {
	c := *e
	c.Secret = append([]byte(nil), e.Secret...)
	c.BackupSHA256 = append([]string(nil), e.BackupSHA256...)
	return &c
}

// SecretText is the secret as an authenticator app accepts it typed in.
func (e *Enrollment) SecretText() string { return b32.EncodeToString(e.Secret) }

// QRCode renders the enrollment for an authenticator app to scan, at one pixel
// per module with the quiet zone scanners need around it.
func (e *Enrollment) QRCode(account string) (image.Image, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "angou",
		AccountName: account,
		Secret:      e.Secret,
		Period:      period,
		Digits:      codeDigits,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return nil, fmt.Errorf("build enrollment URI: %w", err)
	}
	code, err := qr.Encode(key.URL(), qr.M, qr.Auto)
	if err != nil {
		return nil, fmt.Errorf("encode QR code: %w", err)
	}
	size := code.Bounds().Dx() + 2*quietZone
	out := image.NewGray(image.Rect(0, 0, size, size))
	draw.Draw(out, out.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(out, code.Bounds().Add(image.Pt(quietZone, quietZone)), code, code.Bounds().Min, draw.Src)
	return out, nil
}

// IsAuthenticatorCode reports whether the text has the shape of an
// authenticator code rather than of a backup code.
func IsAuthenticatorCode(code string) bool {
	code = normalize(code)
	if len(code) != codeDigits {
		return false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Match finds the time step a code belongs to. Steps at or before lastStep are
// refused, so a code seen over someone's shoulder cannot be typed again here.
func (e *Enrollment) Match(code string, now time.Time, lastStep int64) (int64, error) {
	if !IsAuthenticatorCode(code) {
		return 0, ErrWrongCode
	}
	code = normalize(code)
	current := now.Unix() / period
	reused := false
	for step := current - skew; step <= current+skew; step++ {
		if step < 0 {
			continue
		}
		ok, err := hotp.ValidateCustom(code, uint64(step), e.SecretText(), hotp.ValidateOpts{
			Digits: codeDigits, Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			return 0, fmt.Errorf("check code: %w", err)
		}
		if !ok {
			continue
		}
		if step <= lastStep {
			reused = true
			continue
		}
		return step, nil
	}
	if reused {
		return 0, ErrReusedCode
	}
	return 0, ErrWrongCode
}

// UseBackupCode removes a backup code from the set, reporting whether it was in
// it. The caller has to save the enrollment for the removal to hold.
func (e *Enrollment) UseBackupCode(code string) bool {
	want := []byte(digest(code))
	for i, have := range e.BackupSHA256 {
		if subtle.ConstantTimeCompare(want, []byte(have)) == 1 {
			e.BackupSHA256 = append(e.BackupSHA256[:i:i], e.BackupSHA256[i+1:]...)
			return true
		}
	}
	return false
}

// ReplaceBackupCodes voids the current set and returns a new one, formatted for
// a person to write down.
func (e *Enrollment) ReplaceBackupCodes() ([]string, error) {
	codes := make([]string, BackupCodeCount)
	digests := make([]string, BackupCodeCount)
	for i := range codes {
		raw := make([]byte, backupCodeLen*5/8)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("generate backup code: %w", err)
		}
		text := b32.EncodeToString(raw)
		codes[i] = text[:4] + "-" + text[4:8] + "-" + text[8:12] + "-" + text[12:]
		digests[i] = digest(text)
	}
	e.BackupSHA256 = digests
	return codes, nil
}

func digest(code string) string {
	sum := sha256.Sum256([]byte(normalize(code)))
	return hex.EncodeToString(sum[:])
}

// normalize drops the spaces and dashes people type or copy with a code.
func normalize(code string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(code))
}
