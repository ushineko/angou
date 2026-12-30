package cli

import (
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ushineko/angou/internal/core"
	"github.com/ushineko/angou/internal/prompt"
)

func newTwoFactorCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "2fa",
		Short: "Ask for an authenticator code before opening the store",
		Long: "With two-factor on, angou asks for a code from an authenticator app, such as\n" +
			"Google Authenticator, however the store is opened: the keyring, the agent, or the\n" +
			"recovery passphrase. One code lasts 24 hours on that machine, counted from when\n" +
			"you typed it. The setting is part of the store, so you enroll once and every\n" +
			"machine asks.\n\n" +
			"Be clear about what this protects you from. It stops someone using angou at a\n" +
			"desktop you left unlocked, once the 24 hours are up, and someone using angou\n" +
			"elsewhere with a copy of the store and your recovery passphrase. It does not make\n" +
			"the encryption stronger. The code is checked by angou after the store is open in\n" +
			"memory, so a modified build can skip it, and so can any program of yours that\n" +
			"reads the keyring or asks the agent.\n\n" +
			"With no terminal to type on, a command that needs a code fails. A scheduled job\n" +
			"stops working when the 24 hours run out, until you enter a code on that machine.",
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	cmd.AddCommand(newTwoFactorEnableCmd(), newTwoFactorDisableCmd(),
		newTwoFactorCodesCmd(), newTwoFactorStatusCmd())
	return cmd
}

func openTwoFactor() (*core.TwoFactor, error) {
	dir, err := storeDir()
	if err != nil {
		return nil, err
	}
	return core.OpenTwoFactor(dir, cliSecrets{}, events())
}

func newTwoFactorEnableCmd() *cobra.Command {
	var replace bool
	cmd := &cobra.Command{
		Use:   "enable",
		Short: "Enroll a phone, or replace the one enrolled",
		Long: "enable shows a QR code to scan and asks for a code to prove the scan worked.\n" +
			"Nothing changes until that code is right. It then prints ten backup codes, once.\n\n" +
			"Write the backup codes down. If you lose the phone and every backup code, angou\n" +
			"will not open the store, even with the recovery passphrase.\n\n" +
			"Upgrade your other machines first. Turning this on makes the store refuse any\n" +
			"angou older than " + core.TwoFactorVersion + ", because an older one would ignore the setting and could\n" +
			"erase it. Turning two-factor off again does not lift that.\n\n" +
			"--replace enrolls a new phone and voids the old one and its backup codes. It asks\n" +
			"for a code from the old phone, or a backup code, first.",
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// Both ends: the code is typed on one, and the other shows the
			// secret, which must not land in a file or a pipe.
			if !prompt.Interactive() {
				return errors.New("enrolling shows a secret and asks for a code, so it needs a terminal " +
					"for both input and output")
			}
			t, err := openTwoFactor()
			if err != nil {
				return err
			}
			codes, err := t.Enable(replace, enrollOnTerminal)
			// Shown even beside an error: if the enrollment was saved, these are
			// the only copy.
			if len(codes) > 0 {
				printBackupCodes(os.Stdout, codes)
			}
			if err != nil {
				return err
			}
			fmt.Println("Two-factor is on. This machine will ask for a code again in 24 hours.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&replace, "replace", false, "enroll a new phone in place of the current one")
	return cmd
}

func enrollOnTerminal(e core.Enrollment, previous error) ([]byte, error) {
	question := "Code shown by the app: "
	if previous != nil {
		question = "angou: " + previous.Error() + "\n" + question
	} else {
		fmt.Println("Scan this with your authenticator app:")
		fmt.Println()
		renderQR(os.Stdout, e.QR)
		fmt.Println()
		fmt.Printf("Or type this key into the app: %s\n", groupsOfFour(e.Text))
		fmt.Println("Both stay in this terminal's scrollback. Clear it when you are done.")
		fmt.Println()
	}
	return prompt.Code(question)
}

func newTwoFactorDisableCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "disable",
		Short: "Stop asking for codes, on every machine",
		Long: "disable removes the enrollment from the store, so no machine asks for a code. It\n" +
			"needs a fresh code or a backup code, even if you entered one recently.",
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			t, err := openTwoFactor()
			if err != nil {
				return err
			}
			if err := t.Disable(); err != nil {
				return err
			}
			fmt.Println("Two-factor is off for this store, on every machine it syncs to.")
			return nil
		},
	}
}

func newTwoFactorCodesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "codes",
		Short: "Replace the backup codes",
		Long: "codes prints ten new backup codes, once, and voids the old ones. It needs a fresh\n" +
			"code or a backup code, even if you entered one recently.",
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if !prompt.Interactive() {
				return errors.New("this prints backup codes, so it needs a terminal for both input and output")
			}
			t, err := openTwoFactor()
			if err != nil {
				return err
			}
			codes, err := t.ReplaceBackupCodes()
			if err != nil {
				return err
			}
			printBackupCodes(os.Stdout, codes)
			fmt.Println("The previous backup codes no longer work.")
			return nil
		},
	}
}

func newTwoFactorStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Report whether codes are required, and when this machine asks next",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			t, err := openTwoFactor()
			if err != nil {
				return err
			}
			st := t.Status()
			if !st.On {
				fmt.Println("Two-factor is off for this store.")
				return nil
			}
			fmt.Printf("Two-factor is on, enrolled %s.\n", st.EnrolledAt.Format("2006-01-02 15:04"))
			if st.Granted {
				fmt.Printf("This machine asks for a code again after %s.\n", st.Expires.Format("2006-01-02 15:04"))
			} else {
				fmt.Println("This machine asks for a code on the next command.")
			}
			fmt.Printf("Backup codes left: %d\n", st.BackupCodes)
			return nil
		},
	}
}

func printBackupCodes(w io.Writer, codes []string) {
	_, _ = fmt.Fprintln(w, "\nBackup codes. Each works once, in place of a code from the phone:")
	for _, c := range codes {
		_, _ = fmt.Fprintf(w, "  %s\n", c)
	}
	_, _ = fmt.Fprintln(w, "\nThey are shown this once. Write them down somewhere that is not this machine and\n"+
		"not the phone. Lose the phone and all of these, and angou will not open this\n"+
		"store, even with the recovery passphrase.")
}

func groupsOfFour(s string) string {
	var out []string
	for ; len(s) > 4; s = s[4:] {
		out = append(out, s[:4])
	}
	return strings.Join(append(out, s), " ")
}

// renderQR draws two modules per character cell, as black on white whatever the
// terminal's own colors are: many scanners will not read an inverted code.
func renderQR(w io.Writer, img image.Image) {
	b := img.Bounds()
	dark := func(x, y int) bool {
		return y < b.Max.Y && color.GrayModel.Convert(img.At(x, y)).(color.Gray).Y < 128
	}
	for y := b.Min.Y; y < b.Max.Y; y += 2 {
		var line strings.Builder
		for x := b.Min.X; x < b.Max.X; x++ {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				line.WriteRune('█')
			case top:
				line.WriteRune('▀')
			case bottom:
				line.WriteRune('▄')
			default:
				line.WriteRune(' ')
			}
		}
		_, _ = fmt.Fprintf(w, "\x1b[38;5;16;48;5;231m%s\x1b[0m\n", line.String())
	}
}
