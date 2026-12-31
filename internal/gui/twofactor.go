package gui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	fd "github.com/ushineko/fynedesygn"
	"github.com/ushineko/fynedesygn/dialogs"
	"github.com/ushineko/fynedesygn/widgets"

	"github.com/ushineko/angou/internal/core"
)

// Authenticator codes (spec 005): the Machine section's block, and the dialogs
// core's questions appear in.

// loadTwoFactor reads the setting without asking for anything. Where that needs
// the recovery passphrase the block says it does not know, rather than raising a
// dialog because someone looked at a section.
func (u *ui) loadTwoFactor() {
	dir := u.storeDir()
	if dir == "" {
		return
	}
	u.twoFactor.Loaded = true
	go func() {
		done := u.busy("Checking two-factor…")
		defer done()
		state := TwoFactorState{Loaded: true}
		if t, err := core.OpenTwoFactor(dir, core.NoSecrets{}, core.Events{}); err == nil {
			state.Known, state.Status = true, t.Status()
		}
		fyne.Do(func() {
			u.twoFactor = state
			u.sh.Refresh()
		})
	}()
}

// withTwoFactor runs fn against the two-factor handle, off the UI thread.
func (u *ui) withTwoFactor(what string, fn func(*core.TwoFactor) error) {
	dir := u.storeDir()
	if dir == "" {
		u.sh.Flash("No store is configured.", fd.StatusBad)
		return
	}
	go func() {
		done := u.busy(what + "…")
		defer done()
		t, err := core.OpenTwoFactor(dir, guiSecrets{u: u}, u.events())
		if err == nil {
			err = fn(t)
		}
		if err != nil {
			u.report(what, err)
		}
	}()
}

func (u *ui) enrollPhone(replace bool) {
	u.withTwoFactor("Turn on two-factor", func(t *core.TwoFactor) error {
		codes, err := t.Enable(replace, func(e core.Enrollment, previous error) ([]byte, error) {
			code := ask(u, func(answer chan<- []byte) { u.askEnrollment(e, previous, answer) })
			if code == nil {
				return nil, core.ErrDeclined
			}
			return code, nil
		})
		// Shown even beside an error: if the enrollment was saved, these are the
		// only copy.
		if len(codes) > 0 {
			ask(u, func(read chan<- struct{}) { u.showBackupCodes(codes, read) })
		}
		if err != nil {
			return err
		}
		u.ok("Two-factor is on. This machine will ask for a code again in 24 hours.")
		return nil
	})
}

func (u *ui) buildTwoFactorBlock() fyne.CanvasObject {
	if !u.twoFactor.Loaded {
		u.loadTwoFactor()
	}
	st := u.twoFactor.Status

	body := container.NewVBox(
		widget.NewLabelWithStyle("Two-factor", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
	)

	state := widgets.StatusText("off", fd.StatusInfo)
	switch {
	case !u.twoFactor.Known:
		state = widgets.StatusText("not known without the recovery passphrase", fd.StatusInfo)
	case st.On && st.Granted:
		state = widgets.StatusText("on · asks again after "+st.Expires.Format("2006-01-02 15:04"), fd.StatusGood)
	case st.On:
		state = widgets.StatusText("on · asks for a code next time", fd.StatusGood)
	}
	form := widget.NewForm(widget.NewFormItem("State", state))
	if st.On {
		left := widgets.StatusText(fmt.Sprintf("%d left", st.BackupCodes), fd.StatusInfo)
		if st.BackupCodes == 0 {
			left = widgets.StatusText("none left: losing the phone locks you out", fd.StatusWarn)
		}
		form.Append("Backup codes", left)
	}
	body.Add(form)

	// Where the setting is not known, every operation is offered and core
	// refuses the ones that do not apply. Hiding them would make them
	// unreachable on a machine with no keyring.
	if !st.On {
		body.Add(action("Turn on two-factor",
			"Asks for a code from an authenticator app, such as Google Authenticator, on every machine "+
				"that opens this store. One code lasts 24 hours on a machine. It does not strengthen the "+
				"encryption: angou checks the code itself, so a modified build can skip it.",
			"Turn on", false, func() {
				dialogs.ConfirmDestructive(u.sh.Window, "Turn on two-factor?",
					"The store will refuse any angou older than "+core.TwoFactorVersion+", on every machine, "+
						"and turning two-factor off again does not undo that. Upgrade your other machines first.\n\n"+
						"You will be given ten backup codes. If you lose the phone and all of them, angou will "+
						"not open this store, even with the recovery passphrase.",
					"Turn on", func() { u.enrollPhone(false) })
			}))
	}
	if st.On || !u.twoFactor.Known {
		body.Add(action("Enroll a new phone",
			"Voids the old phone and its backup codes. Asks for a code from the old phone, or a backup code, first.",
			"Replace phone", false, func() { u.enrollPhone(true) }))
		body.Add(action("Replace the backup codes",
			"Shows ten new codes once and voids the old ones. Asks for a fresh code first.",
			"Replace codes", false, func() {
				u.withTwoFactor("Replace backup codes", func(t *core.TwoFactor) error {
					codes, err := t.ReplaceBackupCodes()
					if err != nil {
						return err
					}
					ask(u, func(read chan<- struct{}) { u.showBackupCodes(codes, read) })
					u.ok("Replaced the backup codes. The old ones no longer work.")
					return nil
				})
			}))
		body.Add(action("Turn off two-factor",
			"No machine will ask for a code. Asks for a fresh code first.",
			"Turn off", true, func() {
				dialogs.ConfirmDestructive(u.sh.Window, "Turn off two-factor?",
					"Every machine that opens this store stops asking for a code.",
					"Turn off", func() {
						u.withTwoFactor("Turn off two-factor", func(t *core.TwoFactor) error {
							if err := t.Disable(); err != nil {
								return err
							}
							u.ok("Two-factor is off for this store, on every machine it syncs to.")
							return nil
						})
					})
			}))
	}
	return body
}

// askCode puts core's request for a code on screen. Called on the UI thread, by
// guiSecrets.
func (u *ui) askCode(prompt string, answer chan<- []byte) {
	note := widget.NewLabel(prompt)
	note.Wrapping = fyne.TextWrapWord
	entry := widget.NewEntry()
	entry.SetPlaceHolder("6 digits, or a backup code")
	u.askEntry("angou", container.NewVBox(note, entry), entry, fyne.NewSize(460, 240), nil, answer)
}

func (u *ui) askEnrollment(e core.Enrollment, previous error, answer chan<- []byte) {
	code := canvas.NewImageFromImage(e.QR)
	code.ScaleMode = canvas.ImageScalePixels
	code.FillMode = canvas.ImageFillContain
	code.SetMinSize(fyne.NewSize(260, 260))

	// Selectable, because the alternative to scanning is copying it.
	key := widget.NewLabel(e.Text)
	key.Selectable = true
	key.Wrapping = fyne.TextWrapBreak
	key.TextStyle = fyne.TextStyle{Monospace: true}

	entry := widget.NewEntry()
	entry.SetPlaceHolder("code shown by the app")

	body := container.NewVBox(
		widget.NewLabel("Scan this with your authenticator app, or type the key into it."),
		code, key, entry,
	)
	if previous != nil {
		wrong := widget.NewLabel(previous.Error())
		wrong.Wrapping = fyne.TextWrapWord
		wrong.Importance = widget.DangerImportance
		body.Add(wrong)
	}
	u.askEntry("Enroll a phone", body, entry, fyne.NewSize(480, 520), func() {
		// Dropped with the dialog, so neither outlives it in a widget.
		code.Image = nil
		code.Refresh()
		key.SetText("")
	}, answer)
}

// askEntry shows a dialog around one entry and answers exactly once: with what
// was typed, or nil when it was dismissed. Enter answers as Continue does.
func (u *ui) askEntry(title string, body fyne.CanvasObject, entry *widget.Entry, size fyne.Size,
	closed func(), answer chan<- []byte,
) {
	answered := false
	finish := func(ok bool) {
		if answered {
			return
		}
		answered = true
		var typed []byte
		if ok {
			// Non-nil even when empty, which core reports as a wrong code.
			typed = append([]byte{}, entry.Text...)
		}
		entry.SetText("")
		if closed != nil {
			closed()
		}
		answer <- typed
	}
	d := dialog.NewCustomConfirm(title, "Continue", "Cancel", body, finish, u.sh.Window)
	entry.OnSubmitted = func(string) {
		finish(true)
		d.Hide()
	}
	d.Resize(size)
	d.Show()
	u.sh.Window.Canvas().Focus(entry)
}

// showBackupCodes displays a set of codes exactly once, and reports when the
// dialog closes.
func (u *ui) showBackupCodes(codes []string, read chan<- struct{}) {
	list := widget.NewLabel(strings.Join(codes, "\n"))
	list.TextStyle = fyne.TextStyle{Monospace: true}
	list.Alignment = fyne.TextAlignCenter
	list.Selectable = true

	warn := widget.NewLabel("Each works once, in place of a code from the phone. They are shown this once. " +
		"Write them down somewhere that is not this machine and not the phone. Lose the phone and all " +
		"of these, and angou will not open this store, even with the recovery passphrase.")
	warn.Wrapping = fyne.TextWrapWord
	warn.Importance = widget.WarningImportance

	d := dialog.NewCustom("Your backup codes", "I have written them down",
		container.NewVBox(list, widget.NewSeparator(), warn), u.sh.Window)
	d.SetOnClosed(func() {
		list.SetText("")
		read <- struct{}{}
	})
	d.Resize(fyne.NewSize(480, 440))
	d.Show()
}
