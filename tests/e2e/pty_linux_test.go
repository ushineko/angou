//go:build e2e && linux

package e2e

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// openPTY returns the two ends of a pseudo-terminal.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	master = os.NewFile(uintptr(fd), "ptmx")
	require.NoError(t, unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0))
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	require.NoError(t, err)
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	require.NoError(t, err)
	return master, slave
}

// reply answers one prompt. It is handed everything printed so far, because
// enrolling means reading the secret off the screen before a code can be made.
type reply struct {
	prompt string
	answer func(screen string) string
}

// runTTY runs angou on a terminal, answering each prompt in turn. The recovery
// passphrase still arrives on a descriptor, so only codes are typed.
func (e *env) runTTY(replies []reply, args ...string) result {
	e.t.Helper()
	master, slave := openPTY(e.t)
	defer func() { _ = master.Close() }()

	r, w, err := os.Pipe()
	require.NoError(e.t, err)
	_, _ = fmt.Fprintf(w, "%s\n%s\n%s\n", e.recovery, e.recovery, e.recovery)
	_ = w.Close()
	defer func() { _ = r.Close() }()

	cmd := passphraseCommand(e.bin, r, args...)
	cmd.Dir, cmd.Env = e.work, e.childEnv()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	require.NoError(e.t, cmd.Start())
	_ = slave.Close()
	timeout := time.AfterFunc(60*time.Second, func() { _ = cmd.Process.Kill() })
	defer timeout.Stop()

	var screen bytes.Buffer
	answeredUpTo := 0
	buf := make([]byte, 4096)
	for {
		n, readErr := master.Read(buf)
		screen.Write(buf[:n])
		if len(replies) > 0 {
			if i := strings.Index(screen.String()[answeredUpTo:], replies[0].prompt); i >= 0 {
				answeredUpTo = screen.Len()
				_, _ = master.WriteString(replies[0].answer(screen.String()) + "\n")
				replies = replies[1:]
			}
		}
		if readErr != nil {
			break // EIO once the child has closed its end
		}
	}
	_ = cmd.Wait()
	out := strings.ReplaceAll(screen.String(), "\r\n", "\n")
	require.Emptyf(e.t, replies, "angou %v never asked %d expected question(s):\n%s", args, len(replies), out)
	return result{stdout: out, code: cmd.ProcessState.ExitCode()}
}
