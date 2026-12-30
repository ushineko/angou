//go:build e2e

package e2e

import (
	"encoding/base32"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ushineko/angou/internal/core"
)

// buildAt builds the CLI claiming a given version, with build-static's flags.
//
// Two-factor turns on what the version floor does, so these tests need binaries
// on both sides of it, whatever VERSION says on the day.
func buildAt(t *testing.T, version string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "angou-"+version)
	cgo := "0"
	switch runtime.GOOS {
	case "darwin":
		cgo = "1"
	case "windows":
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-trimpath",
		"-ldflags=-w -s -X github.com/ushineko/angou/internal/buildinfo.Version="+version,
		"-o", bin, "./cmd/angou")
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo)
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "%s", out)
	return bin
}

func twofactorSecret(text string) ([]byte, error) {
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
}

// TestTwoFactorEnableNeedsATerminal: enrolling prints a secret, so it must not
// run with its output going to a file or a pipe.
func TestTwoFactorEnableNeedsATerminal(t *testing.T) {
	e := newEnv(t)
	e.bin = buildAt(t, core.TwoFactorVersion)
	e.initStore()
	r := e.run("2fa", "enable")
	require.NotZero(t, r.code)
	require.Contains(t, r.stderr, "needs a terminal")
	require.NotContains(t, r.stdout, "key")
	require.Contains(t, e.mustRun("2fa", "status").stdout, "off")
}
