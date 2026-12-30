//go:build e2e && linux

// These run angou on a real pseudo-terminal, because a code can only be typed on
// one. The harness for that is Linux-only; twofactor_test.go holds what needs no
// terminal and runs everywhere.

package e2e

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/ushineko/angou/internal/core"
	"github.com/ushineko/angou/internal/localkey"
	"github.com/ushineko/angou/internal/twofactor"
)

const askCode = "Authenticator code"

// phone stands in for the authenticator app.
type phone struct {
	t        *testing.T
	secret   string
	lastStep int64
	backup   []string
}

// next returns a code angou has not seen, waiting for one if it has to.
func (p *phone) next() string {
	p.t.Helper()
	for {
		now := time.Now().Unix() / 30
		step := max(now-1, p.lastStep+1)
		if step <= now+1 {
			p.lastStep = step
			code, err := totp.GenerateCode(p.secret, time.Unix(step*30, 0))
			require.NoError(p.t, err)
			return code
		}
		time.Sleep(time.Second)
	}
}

func (p *phone) enrollment() *twofactor.Enrollment {
	raw, err := twofactorSecret(p.secret)
	require.NoError(p.t, err)
	return &twofactor.Enrollment{Secret: raw}
}

func typed(prompt, text string) reply {
	return reply{prompt: prompt, answer: func(string) string { return text }}
}

func wrongCode(p *phone) string {
	// Any code from an hour ago that is not also valid now.
	code, err := totp.GenerateCode(p.secret, time.Now().Add(-time.Hour))
	require.NoError(p.t, err)
	return code
}

var (
	keyLine    = regexp.MustCompile(`type this key into the app: ([A-Z2-7 ]+)`)
	backupLine = regexp.MustCompile(`(?m)^  ([A-Z2-7]{4}(?:-[A-Z2-7]{4}){3})$`)
)

func readSecret(t *testing.T, screen string) string {
	t.Helper()
	m := keyLine.FindStringSubmatch(screen)
	require.NotNilf(t, m, "no key on screen:\n%s", screen)
	return strings.ReplaceAll(strings.TrimSpace(m[1]), " ", "")
}

func readBackupCodes(t *testing.T, screen string) []string {
	t.Helper()
	var codes []string
	for _, m := range backupLine.FindAllStringSubmatch(screen, -1) {
		codes = append(codes, m[1])
	}
	require.Len(t, codes, 10, "expected ten backup codes:\n%s", screen)
	return codes
}

// newTwoFactorEnv is a store with a phone enrolled, and one file in it.
func newTwoFactorEnv(t *testing.T) (*env, *phone) {
	t.Helper()
	e := newEnv(t)
	e.bin = buildAt(t, core.TwoFactorVersion)
	t.Setenv("XDG_DATA_HOME", filepath.Join(e.home, ".local", "share"))
	e.initStore()
	e.mustRun("enc", "--as", "a.env", e.writePlaintext("a.env", []byte("FIELD=value\n"), 0o600))
	return e, enroll(t, e)
}

func enroll(t *testing.T, e *env, before ...reply) *phone {
	t.Helper()
	p := &phone{t: t}
	args := []string{"2fa", "enable"}
	if len(before) > 0 {
		args = append(args, "--replace")
	}
	r := e.runTTY(append(before, reply{prompt: "Code shown by the app", answer: func(screen string) string {
		p.secret = readSecret(t, screen)
		return p.next()
	}}), args...)
	require.Zero(t, r.code, r.stdout)
	p.backup = readBackupCodes(t, r.stdout)
	return p
}

// setGrant replaces this machine's record with one granted at the given time.
func setGrant(t *testing.T, e *env, p *phone, granted time.Time) {
	t.Helper()
	m := twofactor.Machine{LastStep: p.lastStep}
	require.NoError(t, m.Grant(p.enrollment(), granted))
	require.NoError(t, m.Save(machineDir(t, e)))
}

func machineDir(t *testing.T, e *env) string {
	t.Helper()
	dir, err := localkey.Dir(e.store)
	require.NoError(t, err)
	return dir
}

func expire(t *testing.T, e *env, p *phone) { setGrant(t, e, p, time.Now().Add(-25*time.Hour)) }

func storeFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	require.NoError(t, filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			files[path] = string(readFile(t, path))
		}
		return err
	}))
	return files
}

func TestTwoFactorAsksAgainAfter24Hours(t *testing.T) {
	e, p := newTwoFactorEnv(t)

	require.Contains(t, e.mustRun("ls").stdout, "a.env", "enrolling covers this machine for 24 hours")
	setGrant(t, e, p, time.Now().Add(-23*time.Hour))
	e.mustRun("ls")

	expire(t, e, p)
	before := storeFiles(t, e.store)
	r := e.run("rm", "a.env")
	require.NotZero(t, r.code)
	require.Contains(t, r.stderr, "needs an authenticator code")
	require.NotContains(t, r.stdout, "a.env")
	require.Equal(t, before, storeFiles(t, e.store), "a refused command must change nothing")

	r = e.runTTY([]reply{typed(askCode, p.next())}, "ls")
	require.Zero(t, r.code, r.stdout)
	require.Contains(t, r.stdout, "a.env")
	e.mustRun("ls")
}

func TestTwoFactorEnableSavesNothingWithoutARightCode(t *testing.T) {
	e := newEnv(t)
	e.bin = buildAt(t, core.TwoFactorVersion)
	e.initStore()
	before := storeFiles(t, e.store)

	wrong := reply{prompt: "Code shown by the app", answer: func(screen string) string {
		return wrongCode(&phone{t: t, secret: readSecret(t, screen)})
	}}
	r := e.runTTY([]reply{wrong, wrong, wrong}, "2fa", "enable")
	require.NotZero(t, r.code)
	require.Contains(t, r.stdout, "two-factor was not turned on")
	require.Contains(t, r.stdout, "carries no installer that new")
	require.Equal(t, before, storeFiles(t, e.store))
	require.Contains(t, e.mustRun("2fa", "status").stdout, "off")
}

func TestTwoFactorIgnoresGrantsItDidNotIssue(t *testing.T) {
	e, p := newTwoFactorEnv(t)

	refused := func(why string) {
		require.NotZerof(t, e.run("ls").code, "%s was honored", why)
	}
	setGrant(t, e, p, time.Now().Add(time.Hour))
	refused("a grant dated in the future")

	expire(t, e, p)
	m := twofactor.LoadMachine(machineDir(t, e))
	m.GrantedAt = time.Now().Unix()
	require.NoError(t, m.Save(machineDir(t, e)))
	refused("a grant with its date moved")

	// A new phone voids grants issued under the old one.
	enroll(t, e, typed(askCode, p.next()))
	e.mustRun("ls")
	setGrant(t, e, p, time.Now())
	refused("a grant from the previous enrollment")
}

func TestTwoFactorRefusesWrongAndReusedCodesAndSlowsDown(t *testing.T) {
	e, p := newTwoFactorEnv(t)
	expire(t, e, p)

	used, err := totp.GenerateCode(p.secret, time.Unix(p.lastStep*30, 0))
	require.NoError(t, err)
	bad := wrongCode(p)
	r := e.runTTY([]reply{typed(askCode, used), typed(askCode, bad), typed(askCode, bad)}, "ls")
	require.NotZero(t, r.code)
	require.NotContains(t, r.stdout, "a.env")
	require.Contains(t, r.stdout, "that code is not right")

	// The third wrong code starts the delay, and it holds for the next command
	// even with a right code to hand.
	r = e.runTTY([]reply{typed(askCode, bad)}, "ls")
	require.Contains(t, r.stdout, "too many wrong codes")
	r = e.runTTY(nil, "ls")
	require.NotZero(t, r.code)
	require.Contains(t, r.stdout, "try again in")
}

func TestTwoFactorBackupCodesWorkOnce(t *testing.T) {
	e, p := newTwoFactorEnv(t)

	expire(t, e, p)
	r := e.runTTY([]reply{typed(askCode, p.backup[0])}, "ls")
	require.Zero(t, r.code, r.stdout)
	require.Contains(t, r.stdout, "9 left")

	expire(t, e, p)
	r = e.runTTY([]reply{typed(askCode, p.backup[0]), typed(askCode, p.backup[1])}, "ls")
	require.Zero(t, r.code, r.stdout)
	require.Contains(t, r.stdout, "that code is not right")

	// A lost phone: a backup code alone gets a new one enrolled.
	replacement := enroll(t, e, typed(askCode, p.backup[2]))
	expire(t, e, replacement)
	r = e.runTTY([]reply{typed(askCode, p.backup[3]), typed(askCode, replacement.next())}, "ls")
	require.Zero(t, r.code, r.stdout)
	require.Contains(t, r.stdout, "that code is not right", "the old phone's backup codes must be void")
}

func TestTwoFactorChangesNeedAFreshCode(t *testing.T) {
	e, p := newTwoFactorEnv(t)
	e.mustRun("ls") // a valid grant is in place throughout

	require.NotZero(t, e.run("2fa", "disable").code, "a grant alone must not turn two-factor off")
	require.NotZero(t, e.run("2fa", "codes").code)
	require.NotZero(t, e.runTTY(nil, "2fa", "enable").code, "enrolling over a phone needs --replace")

	r := e.runTTY([]reply{typed(askCode, p.next())}, "2fa", "codes")
	require.Zero(t, r.code, r.stdout)
	fresh := readBackupCodes(t, r.stdout)
	require.NotContains(t, fresh, p.backup[0])

	r = e.runTTY([]reply{typed(askCode, p.backup[0]), typed(askCode, fresh[0])}, "2fa", "disable")
	require.Zero(t, r.code, r.stdout)
	require.NoFileExists(t, filepath.Join(machineDir(t, e), "twofactor.json"))
	require.Contains(t, e.mustRun("2fa", "status").stdout, "off")
	e.mustRun("ls")
}

func TestTwoFactorSurvivesAnIdentityRekey(t *testing.T) {
	e, p := newTwoFactorEnv(t)
	r := e.mustRunLines(2, "rekey", "--identity")
	require.Contains(t, r.stderr, "2fa enable --replace")

	expire(t, e, p)
	require.NotZero(t, e.run("ls").code)
	require.Zero(t, e.runTTY([]reply{typed(askCode, p.next())}, "ls").code)
}

func TestTwoFactorCoversTheAgentAndBootstrap(t *testing.T) {
	e, p := newTwoFactorEnv(t)
	startAgent(t, e, "60s")
	e.mustRunNoPassphrase("ls")

	expire(t, e, p)
	r := e.runNoPassphrase("ls")
	require.NotZero(t, r.code)
	require.Contains(t, r.stderr, "needs an authenticator code", "a running agent must not stand in for a code")

	bad := wrongCode(p)
	r = e.runTTY([]reply{typed(askCode, bad), typed(askCode, bad), typed(askCode, bad)}, "bootstrap")
	require.NotZero(t, r.code)
	require.NoFileExists(t, filepath.Join(machineDir(t, e), "identity.local"))
}

func TestTwoFactorExemptOperationsDoNotAsk(t *testing.T) {
	e, p := newTwoFactorEnv(t)
	expire(t, e, p)

	require.Regexp(t, `two-factor:\s+on`, e.mustRun("doctor").stdout)
	require.Contains(t, e.mustRun("2fa", "status").stdout, "on the next command")
	e.mustRun("ls", "--raw")
	e.mustRun("clone", "--to", filepath.Join(e.work, "copy"))
	e.mustRunNoPassphrase("agent", "status")
	e.mustRunNoPassphrase("bootstrap", "--forget")
}

// TestTwoFactorAsksOnEveryMachine is the store-wide half: a copy of the store on
// a machine that has never seen it asks, with the right passphrase in hand.
func TestTwoFactorAsksOnEveryMachine(t *testing.T) {
	e, p := newTwoFactorEnv(t)
	other := newEnv(t)
	other.bin, other.recovery, other.store = e.bin, e.recovery, e.store

	require.Contains(t, other.run("ls").stderr, "needs an authenticator code")
	require.Zero(t, other.runTTY([]reply{typed(askCode, p.next())}, "ls").code)
	other.mustRun("ls")
}

func TestTwoFactorLocksOutOlderVersions(t *testing.T) {
	e, _ := newTwoFactorEnv(t)
	e.bin = buildAt(t, "0.6.1")
	r := e.run("ls")
	require.NotZero(t, r.code)
	require.Contains(t, r.stderr, core.TwoFactorVersion)
}

func TestTwoFactorEnableRefusesABuildItWouldLockOut(t *testing.T) {
	e := newEnv(t)
	e.bin = buildAt(t, "0.6.1")
	e.initStore()
	r := e.runTTY(nil, "2fa", "enable")
	require.NotZero(t, r.code)
	require.Contains(t, r.stdout, "needs "+core.TwoFactorVersion)
}

func TestTwoFactorVerboseLeaksNothing(t *testing.T) {
	e, p := newTwoFactorEnv(t)
	expire(t, e, p)
	code := p.next()
	r := e.runTTY([]reply{typed(askCode, code)}, "-v", "ls")
	require.Zero(t, r.code, r.stdout)
	require.NotContains(t, r.stdout, code)
	require.NotContains(t, r.stdout, p.secret)
	for _, b := range p.backup {
		require.NotContains(t, r.stdout, b)
	}
}
