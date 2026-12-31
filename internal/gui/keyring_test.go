//go:build e2e_keyring && linux

package gui

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"

	"github.com/ushineko/angou/internal/core"
	"github.com/ushineko/angou/internal/keyring"
	"github.com/ushineko/angou/internal/localkey"
)

// findIn returns the first object in a tree, popups included, that match picks.
func findIn[T fyne.CanvasObject](root fyne.CanvasObject, match func(T) bool) (T, bool) {
	var none T
	if root == nil || !root.Visible() {
		return none, false
	}
	if o, ok := root.(T); ok && match(o) {
		return o, true
	}
	var children []fyne.CanvasObject
	switch o := root.(type) {
	case *fyne.Container:
		children = o.Objects
	case fyne.Widget:
		children = test.WidgetRenderer(o).Objects()
	}
	for _, c := range children {
		if o, ok := findIn(c, match); ok {
			return o, true
		}
	}
	return none, false
}

// TestSetThisMachineUpRepairsABrokenLocalKey drives the button, against the real
// keyring and a store of its own (spec 006 R6).
func TestSetThisMachineUpRepairsABrokenLocalKey(t *testing.T) {
	if !keyring.Available() {
		t.Skip("no keyring is running")
	}
	u := testUI(t)
	dir := filepath.Join(t.TempDir(), "store")
	raw := make([]byte, 24)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	recovery := hex.EncodeToString(raw)

	s, err := core.Init(dir, []byte(recovery), core.Events{})
	require.NoError(t, err)
	exported, err := s.ExportLocalIdentity()
	require.NoError(t, err)
	_, err = s.SetUpMachine(exported)
	require.NoError(t, err)

	broken, err := localkey.Entry(dir)
	require.NoError(t, err)
	ring, err := keyring.Open()
	require.NoError(t, err)
	t.Cleanup(func() {
		if now, err := localkey.Entry(dir); err == nil {
			require.NoError(t, ring.Remove(now))
		}
		require.NoError(t, ring.Remove(broken))
		_ = ring.Close()
	})
	require.NoError(t, ring.Set(broken, raw))
	_, err = core.Open(dir, core.NoSecrets{}, core.Events{})
	require.ErrorIs(t, err, localkey.ErrMismatch)

	u.setStoreDir(dir)
	press := func(root fyne.CanvasObject, label string) {
		t.Helper()
		b, ok := findIn(root, func(b *widget.Button) bool { return b.Text == label })
		require.Truef(t, ok, "no %q button", label)
		test.Tap(b)
	}
	overlay := func() fyne.CanvasObject { return u.sh.Window.Canvas().Overlays().Top() }

	press(u.buildMachine(), "Bootstrap")
	entry, err := localkey.Entry(dir)
	require.NoError(t, err)
	require.Equal(t, broken, entry, "nothing may change before the user confirms")
	press(overlay(), "Replace")

	var field *widget.Entry
	require.Eventually(t, func() bool {
		var ok bool
		field, ok = findIn(overlay(), func(e *widget.Entry) bool { return e.Password })
		return ok
	}, 10*time.Second, 50*time.Millisecond, "it must ask for the recovery passphrase")
	field.SetText(recovery)
	press(overlay(), "Continue")

	require.Eventually(t, func() bool {
		_, err := core.Open(dir, core.NoSecrets{}, core.Events{})
		return err == nil
	}, 20*time.Second, 100*time.Millisecond, "the machine must open the store by itself again")
}
