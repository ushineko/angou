//go:build e2e && e2e_keyring && linux

package e2e

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ushineko/angou/internal/core"
	"github.com/ushineko/angou/internal/keyring"
	"github.com/ushineko/angou/internal/localkey"
)

// TestTwoFactorCoversTheKeyringRoute is the case two-factor exists for: a
// machine that otherwise opens the store without asking for anything.
func TestTwoFactorCoversTheKeyringRoute(t *testing.T) {
	e := keyringEnv(t)
	e.bin = buildAt(t, core.TwoFactorVersion)
	e.initStoreUnbootstrapped()
	p := enroll(t, e)
	expire(t, e, p)

	bad := wrongCode(p)
	r := e.runTTY([]reply{typed(askCode, bad), typed(askCode, bad), typed(askCode, bad)}, "bootstrap")
	require.NotZero(t, r.code)
	require.False(t, localkey.Exists(e.store), "a wrong code must not leave a local key")
	ring, err := keyring.Open()
	require.NoError(t, err)
	defer func() { _ = ring.Close() }()
	_, err = ring.Get(e.fingerprint)
	require.ErrorIs(t, err, keyring.ErrNoEntry, "a wrong code must not leave a keyring entry")

	expire(t, e, p) // also clears the delay the wrong codes earned
	r = e.runTTY([]reply{typed(askCode, p.next())}, "bootstrap")
	require.Zero(t, r.code, r.stdout)
	e.mustRunNoPassphrase("ls")

	expire(t, e, p)
	r = e.runNoPassphrase("ls")
	require.NotZero(t, r.code)
	require.Contains(t, r.stderr, "needs an authenticator code")
}
