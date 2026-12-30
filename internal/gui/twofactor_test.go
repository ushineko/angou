package gui

import (
	"image"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"

	"github.com/ushineko/angou/internal/core"
	"github.com/ushineko/angou/internal/twofactor"
)

func TestAskEntryAnswersOnceAndClearsWhatWasTyped(t *testing.T) {
	u := testUI(t)
	entry := widget.NewEntry()
	closed := 0
	// Room for a second answer, so one would be seen rather than block.
	answer := make(chan []byte, 2)
	u.askEntry("angou", container.NewVBox(entry), entry, fyne.NewSize(300, 200), func() { closed++ }, answer)

	entry.SetText("123456")
	entry.OnSubmitted(entry.Text) // also hides the dialog, which reports a dismissal

	require.Equal(t, []byte("123456"), <-answer)
	require.Empty(t, answer, "Enter must not be followed by a second answer")
	require.Empty(t, entry.Text, "the code must not stay in the widget")
	require.Equal(t, 1, closed)
}

func TestAskEnrollmentDrawsWithAndWithoutAnError(t *testing.T) {
	u := testUI(t)
	e := core.Enrollment{QR: image.NewGray(image.Rect(0, 0, 41, 41)), Text: "ABCD"}
	for _, previous := range []error{nil, twofactor.ErrWrongCode} {
		require.NotPanics(t, func() { u.askEnrollment(e, previous, make(chan []byte, 1)) })
	}
}

// Where the setting cannot be read without the recovery passphrase, the block
// still has to offer everything, or a machine with no keyring could not reach
// it.
func TestTwoFactorBlockOffersEveryOperationWhenTheSettingIsUnknown(t *testing.T) {
	u := testUI(t)
	labels := func(s TwoFactorState) map[string]bool {
		s.Loaded = true
		u.twoFactor = s
		found := map[string]bool{}
		var walk func(fyne.CanvasObject)
		walk = func(o fyne.CanvasObject) {
			switch o := o.(type) {
			case *widget.Button:
				found[o.Text] = true
			case *fyne.Container:
				for _, c := range o.Objects {
					walk(c)
				}
			}
		}
		walk(u.buildTwoFactorBlock())
		return found
	}
	all := map[string]bool{"Turn on": true, "Replace phone": true, "Replace codes": true, "Turn off": true}
	require.Equal(t, all, labels(TwoFactorState{}))
	require.Equal(t, map[string]bool{"Turn on": true}, labels(TwoFactorState{Known: true}))
	require.NotContains(t, labels(TwoFactorState{Known: true, Status: core.TwoFactorStatus{On: true}}), "Turn on")
}
