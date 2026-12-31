package localkey

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEntryNamesTheKeyringEntryByFileVersion(t *testing.T) {
	const id = "0123456789abcdef"
	for name, tc := range map[string]struct {
		file file
		want string
	}{
		"version 1 uses the store's name":   {file{Version: 1, Fingerprint: "FP"}, "FP"},
		"version 1 ignores a stray ID":      {file{Version: 1, Fingerprint: "FP", Entry: id}, "FP"},
		"version 2 has its own entry":       {file{Version: 2, Fingerprint: "FP", Entry: id}, "FP-" + id},
		"version 2 with no ID is refused":   {file{Version: 2, Fingerprint: "FP"}, ""},
		"version 2 with a short ID":         {file{Version: 2, Fingerprint: "FP", Entry: "0123"}, ""},
		"version 2 with an ID that is text": {file{Version: 2, Fingerprint: "FP", Entry: "not-hexadecimal!"}, ""},
		"a later version is refused":        {file{Version: 3, Fingerprint: "FP", Entry: id}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_DATA_HOME", t.TempDir())
			dir, err := Dir("/store")
			require.NoError(t, err)
			require.NoError(t, os.MkdirAll(dir, 0o700))
			raw, err := json.Marshal(tc.file)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "identity.local"), raw, 0o600))

			got, err := Entry("/store")
			if tc.want == "" {
				require.ErrorIs(t, err, ErrCorrupt)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestAStagedKeyOpensOnlyWithItsOwnPassword(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	id, err := NewEntryID()
	require.NoError(t, err)
	secret, err := GenerateUnlockPassphrase()
	require.NoError(t, err)
	other, err := GenerateUnlockPassphrase()
	require.NoError(t, err)

	staged, err := WriteStaged("/store", "FP", id, []byte("identity"), secret)
	require.NoError(t, err)
	require.False(t, Exists("/store"), "staging must not replace the key in place")
	_, err = ReadStaged(staged, other)
	require.ErrorIs(t, err, ErrMismatch)
	got, err := ReadStaged(staged, secret)
	require.NoError(t, err)
	require.Equal(t, []byte("identity"), got)

	require.NoError(t, CommitStaged(staged))
	got, err = Read("/store", secret)
	require.NoError(t, err)
	require.Equal(t, []byte("identity"), got)
}
