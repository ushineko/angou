//go:build e2e && e2e_keyring && linux

package e2e

import (
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"

	"github.com/ushineko/angou/internal/keyring"
	"github.com/ushineko/angou/internal/localkey"
)

// One keyring entry per local key (spec 006).

// walletBackends are the APIs that are running here. ksecretd serves both, but
// an item written through one is not always visible through the other.
func walletBackends(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, b := range []string{keyring.BackendSecretService, keyring.BackendKWallet} {
		if backendAvailable(t, b) {
			out = append(out, b)
		}
	}
	return out
}

// walletEntries lists the keys of every entry angou holds for one store
// identity, whichever setup made it. angou itself cannot do this: it only ever
// asks for an entry by name.
func walletEntries(t *testing.T, fingerprint string) []string {
	t.Helper()
	require.NotEmpty(t, fingerprint, "listing with no fingerprint would match the developer's own entries")
	conn, err := dbus.SessionBus()
	require.NoError(t, err)

	found := map[string]bool{}
	for _, backend := range walletBackends(t) {
		for _, key := range listBackend(t, conn, backend) {
			if key == fingerprint || strings.HasPrefix(key, fingerprint+"-") {
				found[key] = true
			}
		}
	}
	out := make([]string, 0, len(found))
	for key := range found {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

func listBackend(t *testing.T, conn *dbus.Conn, backend string) []string {
	t.Helper()
	var keys []string
	if backend == keyring.BackendSecretService {
		service := conn.Object("org.freedesktop.secrets", "/org/freedesktop/secrets")
		var unlocked, locked []dbus.ObjectPath
		require.NoError(t, service.Call("org.freedesktop.Secret.Service.SearchItems", 0,
			map[string]string{"xdg:schema": "org.ushineko.angou"}).Store(&unlocked, &locked))
		for _, item := range unlocked {
			v, err := conn.Object("org.freedesktop.secrets", item).GetProperty("org.freedesktop.Secret.Item.Attributes")
			require.NoError(t, err)
			attributes := map[string]string{}
			require.NoError(t, v.Store(&attributes))
			keys = append(keys, attributes["angou:store"])
		}
		return keys
	}
	wallet := conn.Object("org.kde.kwalletd6", "/modules/kwalletd6")
	const iface, app = "org.kde.KWallet.", "angou" // angou's own name, so no new access dialog
	var name string
	require.NoError(t, wallet.Call(iface+"localWallet", 0).Store(&name))
	var handle int32
	require.NoError(t, wallet.Call(iface+"open", 0, name, int64(0), app).Store(&handle))
	var names []string
	require.NoError(t, wallet.Call(iface+"entryList", 0, handle, keyring.Folder, app).Store(&names))
	for _, n := range names {
		keys = append(keys, strings.TrimPrefix(n, "unlock-"))
	}
	return keys
}

func withRings(t *testing.T, fn func(keyring.Keyring)) {
	t.Helper()
	for _, backend := range walletBackends(t) {
		t.Setenv(keyring.BackendEnv, backend)
		ring, err := keyring.Open()
		require.NoError(t, err)
		fn(ring)
		_ = ring.Close()
	}
	t.Setenv(keyring.BackendEnv, "")
}

func removeWalletEntry(t *testing.T, key string) {
	t.Helper()
	withRings(t, func(ring keyring.Keyring) {
		if err := ring.Remove(key); err != nil {
			t.Errorf("could not remove the test keyring entry %s: %v", key, err)
		}
	})
}

// runFingerprints names every identity the run may have left entries for.
func runFingerprints(e *env) []string {
	var out []string
	if e.fingerprint != "" {
		out = append(out, e.fingerprint)
	}
	if fp, err := localkey.Fingerprint(e.store); err == nil && !slices.Contains(out, fp) {
		out = append(out, fp)
	}
	return out
}

func (e *env) dataDir() string {
	if e.dataHome != "" {
		return e.dataHome
	}
	return filepath.Join(e.home, ".local", "share")
}

// secondSetup is the same machine and store with another data folder.
func secondSetup(t *testing.T, e *env) *env {
	t.Helper()
	other := *e
	other.dataHome = filepath.Join(t.TempDir(), "share")
	mkdirAll(t, other.dataHome)
	return &other
}

// localState reads a setup's own local key file and the entry it names.
func localState(t *testing.T, e *env) (raw, entry string) {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", e.dataDir())
	entry, err := localkey.Entry(e.store)
	require.NoError(t, err)
	return string(readLocalKeyFile(t, e)), entry
}

// buildRelease builds the CLI from a release tag, so compatibility is tested
// against what shipped.
func buildRelease(t *testing.T, tag string) string {
	t.Helper()
	src := t.TempDir()
	archive := filepath.Join(src, "src.tar")
	git := exec.Command("git", "archive", "--output", archive, tag)
	git.Dir = filepath.Join("..", "..")
	out, err := git.CombinedOutput()
	require.NoErrorf(t, err, "%s", out)
	out, err = exec.Command("tar", "-xf", archive, "-C", src).CombinedOutput()
	require.NoErrorf(t, err, "%s", out)

	bin := filepath.Join(src, "angou-"+tag)
	build := exec.Command("go", "build", "-trimpath", "-ldflags=-w -s -X "+
		"github.com/ushineko/angou/internal/buildinfo.Version="+strings.TrimPrefix(tag, "v"),
		"-o", bin, "./cmd/angou")
	build.Dir = src
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err = build.CombinedOutput()
	require.NoErrorf(t, err, "%s", out)
	return bin
}

const lastSharedEntryRelease = "v0.7.0"

func TestTwoSetupsOfOneStoreBothKeepWorking(t *testing.T) {
	first := keyringEnv(t)
	first.initStore()
	second := secondSetup(t, first)
	second.mustRun("bootstrap")

	first.mustRunNoPassphrase("ls")
	second.mustRunNoPassphrase("ls")

	_, firstEntry := localState(t, first)
	_, secondEntry := localState(t, second)
	require.ElementsMatch(t, []string{firstEntry, secondEntry}, walletEntries(t, first.fingerprint))

	// Forgetting one takes its own entry and leaves the other's.
	r := second.mustRunNoPassphrase("bootstrap", "--forget")
	require.NotContains(t, r.stderr, "left in place")
	first.mustRunNoPassphrase("ls")
	require.Equal(t, []string{firstEntry}, walletEntries(t, first.fingerprint))
}

func TestTwoCopiesOfAStoreOnOneMachineBothOpen(t *testing.T) {
	first := keyringEnv(t)
	first.initStore()

	second := *first
	second.store = filepath.Join(t.TempDir(), "copy")
	require.NoError(t, os.CopyFS(second.store, os.DirFS(first.store)))
	second.mustRun("bootstrap")

	first.mustRunNoPassphrase("ls")
	second.mustRunNoPassphrase("ls")
}

// TestAnOlderSetupKeepsWorking: opening a store set up by an older angou must
// neither fail nor rewrite its key, and a new setup beside it must not break it.
func TestAnOlderSetupKeepsWorking(t *testing.T) {
	old := buildRelease(t, lastSharedEntryRelease)
	for _, move := range [][]string{{"bootstrap", "--force"}, {"rekey", "--local"}} {
		t.Run(strings.Join(move, " "), func(t *testing.T) {
			e := keyringEnv(t)
			current := e.bin
			e.bin = old
			e.initStore()
			e.bin = current

			before, entry := localState(t, e)
			require.Equal(t, e.fingerprint, entry, "0.7.0 names the entry after the store alone")
			e.mustRunNoPassphrase("ls")
			second := secondSetup(t, e)
			second.mustRun("bootstrap")
			e.mustRunNoPassphrase("ls")
			after, _ := localState(t, e)
			require.Equal(t, before, after, "opening a store must not rewrite the local key")

			e.mustRun(move...)
			e.mustRunNoPassphrase("ls")
			second.mustRunNoPassphrase("ls")
			_, moved := localState(t, e)
			_, other := localState(t, second)
			require.NotEqual(t, e.fingerprint, moved)
			require.ElementsMatch(t, []string{moved, other}, walletEntries(t, e.fingerprint),
				"the old entry must be gone and nothing else left over")
		})
	}
}

// TestASetupBrokenByAnOlderVersion recreates the reported fault with the release
// that had it.
func TestASetupBrokenByAnOlderVersion(t *testing.T) {
	first := keyringEnv(t)
	current := first.bin
	first.bin = buildRelease(t, lastSharedEntryRelease)
	first.initStore()
	second := secondSetup(t, first)
	second.mustRun("bootstrap") // replaces the password first still needs
	require.NotZero(t, first.runNoPassphrase("ls").code, "0.7.0 should show the fault this test is about")
	first.bin, second.bin = current, current

	r := first.runNoPassphrase("ls")
	require.NotZero(t, r.code)
	require.Contains(t, r.stderr, "angou bootstrap --force --store "+first.store)
	d := first.runNoPassphrase("doctor")
	require.Contains(t, d.stdout, "DOES NOT MATCH")
	require.NotContains(t, d.stdout, "opens the store without the recovery passphrase")

	t.Run("forget leaves the other setup's entry", func(t *testing.T) {
		third := secondSetup(t, first)
		require.NoError(t, os.CopyFS(third.dataHome, os.DirFS(first.dataDir())))
		r := third.mustRunNoPassphrase("bootstrap", "--forget")
		require.Contains(t, r.stderr, "left in place")
		second.mustRunNoPassphrase("ls")
	})

	t.Run("the named command repairs it", func(t *testing.T) {
		first.mustRun("bootstrap", "--force", "--store", first.store)
		first.mustRunNoPassphrase("ls")
		second.mustRunNoPassphrase("ls")
		require.Contains(t, first.mustRunNoPassphrase("doctor").stdout, "opens the local key")
	})
}

// TestAFailedReplacementLeavesTheMachineWorking makes the local key directory
// read-only, so the new key cannot be written after its password has been.
func TestAFailedReplacementLeavesTheMachineWorking(t *testing.T) {
	e := keyringEnv(t)
	e.initStore()
	before, entry := localState(t, e)
	dir, err := localkey.Dir(e.store)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	require.NotZero(t, e.run("bootstrap", "--force").code)
	require.NotZero(t, e.runNoPassphrase("rekey", "--local").code)

	after, _ := localState(t, e)
	require.Equal(t, before, after)
	require.Equal(t, []string{entry}, walletEntries(t, e.fingerprint), "no new entry may be left behind")
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, 1, "no staged file may be left behind")
	e.mustRunNoPassphrase("ls")
}

// TestAWrongPasswordInTheEntryIsReported covers a current setup whose entry was
// overwritten by something else.
func TestAWrongPasswordInTheEntryIsReported(t *testing.T) {
	e := keyringEnv(t)
	e.initStore()
	_, entry := localState(t, e)
	other := make([]byte, localkey.UnlockPassphraseLen)
	_, err := rand.Read(other)
	require.NoError(t, err)
	ring, err := keyring.Open()
	require.NoError(t, err)
	require.NoError(t, ring.Set(entry, other))
	require.NoError(t, ring.Close())

	require.Contains(t, e.runNoPassphrase("ls").stderr, "bootstrap --force --store")
	require.Contains(t, e.runNoPassphrase("doctor").stdout, "DOES NOT MATCH")
	e.mustRun("bootstrap", "--force")
	e.mustRunNoPassphrase("ls")
}
