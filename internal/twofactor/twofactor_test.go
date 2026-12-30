package twofactor

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
)

var at = time.Unix(1_800_000_015, 0)

func enrolled(t *testing.T) (*Enrollment, []string) {
	t.Helper()
	e, codes, err := New(at)
	require.NoError(t, err)
	return e, codes
}

func codeAt(t *testing.T, e *Enrollment, when time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(e.SecretText(), when)
	require.NoError(t, err)
	return code
}

func TestMatchAcceptsOneStepEitherSide(t *testing.T) {
	e, _ := enrolled(t)
	for offset, ok := range map[time.Duration]bool{
		-60 * time.Second: false, -30 * time.Second: true, 0: true, 30 * time.Second: true, 60 * time.Second: false,
	} {
		_, err := e.Match(codeAt(t, e, at.Add(offset)), at, 0)
		if ok {
			require.NoErrorf(t, err, "offset %s", offset)
		} else {
			require.ErrorIsf(t, err, ErrWrongCode, "offset %s", offset)
		}
	}
}

func TestMatchRefusesAStepAlreadyUsed(t *testing.T) {
	e, _ := enrolled(t)
	step, err := e.Match(codeAt(t, e, at), at, 0)
	require.NoError(t, err)

	_, err = e.Match(codeAt(t, e, at), at, step)
	require.ErrorIs(t, err, ErrReusedCode)
	_, err = e.Match(codeAt(t, e, at.Add(-30*time.Second)), at, step)
	require.ErrorIs(t, err, ErrReusedCode, "an older step must not work after a newer one")
	_, err = e.Match(codeAt(t, e, at.Add(30*time.Second)), at, step)
	require.NoError(t, err)
}

func TestMatchRefusesWhatIsNotACode(t *testing.T) {
	e, _ := enrolled(t)
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12345é"} {
		_, err := e.Match(bad, at, 0)
		require.ErrorIsf(t, err, ErrWrongCode, "%q", bad)
	}
}

func TestBackupCodesWorkOnceHoweverTheyAreTyped(t *testing.T) {
	e, codes := enrolled(t)
	require.Len(t, codes, BackupCodeCount)
	typed := " " + codes[3][:4] + " " + codes[3][5:]
	require.True(t, e.UseBackupCode(typed))
	require.False(t, e.UseBackupCode(codes[3]))
	require.Len(t, e.BackupSHA256, BackupCodeCount-1)
	require.False(t, e.UseBackupCode(""))

	_, err := e.ReplaceBackupCodes()
	require.NoError(t, err)
	require.False(t, e.UseBackupCode(codes[4]), "a replaced set must be void")
}

func TestCloneIsIndependent(t *testing.T) {
	e, codes := enrolled(t)
	require.True(t, e.Clone().UseBackupCode(codes[0]))
	require.True(t, e.UseBackupCode(codes[0]), "using a code on a clone changed the original")
}

func TestGrantLastsExactly24Hours(t *testing.T) {
	e, _ := enrolled(t)
	var m Machine
	require.NoError(t, m.Grant(e, at))

	for offset, valid := range map[time.Duration]bool{
		-time.Second: false, 0: true, GrantLifetime - time.Second: true, GrantLifetime: false,
	} {
		_, ok := m.GrantExpires(e, at.Add(offset))
		require.Equalf(t, valid, ok, "offset %s", offset)
	}

	altered := m
	altered.GrantedAt += 3600
	_, ok := altered.GrantExpires(e, at.Add(2*time.Hour))
	require.False(t, ok, "a moved date must not verify")

	other, _ := enrolled(t)
	_, ok = m.GrantExpires(other, at)
	require.False(t, ok, "a grant must not survive a new enrollment")
	_, ok = Machine{}.GrantExpires(e, at)
	require.False(t, ok)
}

func TestWrongCodesAreDelayedMoreEachTime(t *testing.T) {
	var m Machine
	want := []time.Duration{0, 0, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, maxDelay, maxDelay}
	for i, delay := range want {
		m.Failed(at)
		err := m.Throttled(at)
		if delay == 0 {
			require.NoErrorf(t, err, "failure %d", i+1)
			continue
		}
		var throttled *ThrottledError
		require.ErrorAsf(t, err, &throttled, "failure %d", i+1)
		require.Equalf(t, delay, throttled.Wait, "failure %d", i+1)
		require.NoError(t, m.Throttled(at.Add(delay)))
	}

	// A clock moved back must not lengthen the wait.
	var throttled *ThrottledError
	require.ErrorAs(t, m.Throttled(at.Add(-240*time.Hour)), &throttled)
	require.Equal(t, maxDelay, throttled.Wait)
}

func TestUnreadableMachineStateMeansAskAgain(t *testing.T) {
	e, _ := enrolled(t)
	dir := t.TempDir()
	var m Machine
	require.NoError(t, m.Grant(e, at))
	require.NoError(t, m.Save(dir))
	_, ok := LoadMachine(dir).GrantExpires(e, at)
	require.True(t, ok)

	require.NoError(t, RemoveMachine(dir))
	require.NoError(t, RemoveMachine(dir))
	require.Equal(t, Machine{}, LoadMachine(dir))
}
