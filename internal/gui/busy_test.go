package gui

import (
	"maps"
	"slices"
	"sync"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"

	"github.com/ushineko/angou/internal/core"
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

// progressLog records which operations have progress up.
type progressLog struct {
	mu sync.Mutex
	up map[string]int
}

func (p *progressLog) show(what string) func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.up[what]++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.up[what]--; p.up[what] == 0 {
			delete(p.up, what)
		}
	}
}

func (p *progressLog) now() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Sorted(maps.Keys(p.up))
}

func loggedUI() (*ui, *progressLog) {
	p := &progressLog{up: map[string]int{}}
	u := &ui{}
	u.work.show = p.show
	return u, p
}

// The popup is modal, so one that is up beside a question makes the question
// unanswerable, and one that closes takes the question with it.
func TestNoProgressIsUpWhileTheWindowWaitsForTheUser(t *testing.T) {
	test.NewTempApp(t)
	u, progress := loggedUI()
	repair := u.busy("repair")
	beside := u.busy("beside")
	require.Equal(t, []string{"beside", "repair"}, progress.now())

	var late func()
	got := ask(u, func(answer chan<- string) {
		require.Empty(t, progress.now(), "progress must be down before the question shows")
		late = u.busy("late")
		beside()
		require.Empty(t, progress.now(), "nothing may start over a question")

		inner := ask(u, func(second chan<- string) { second <- "inner" })
		require.Equal(t, "inner", inner)
		require.Empty(t, progress.now(), "one question is still on screen")
		answer <- "typed"
	})
	require.Equal(t, "typed", got)
	require.Equal(t, []string{"late", "repair"}, progress.now(), "what is still running shows again")

	late()
	repair()
	repair()
	require.Empty(t, progress.now())
}

func TestProgressSurvivesOperationsAndQuestionsAtOnce(t *testing.T) {
	test.NewTempApp(t)
	u, progress := loggedUI()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			done := u.busy("work")
			ask(u, func(answer chan<- struct{}) { answer <- struct{}{} })
			done()
		})
	}
	wg.Wait()
	require.Empty(t, progress.now(), "no popup may be left up")
}

// Both are shown exactly once, so the operation has to wait until they are read.
func TestASecretShownOnceReportsWhenItIsClosed(t *testing.T) {
	u := testUI(t)
	for _, show := range []func(chan<- struct{}){
		func(read chan<- struct{}) { u.showBackupCodes([]string{"one"}, read) },
		func(read chan<- struct{}) { u.showRecoveryPassphrase("one", 90, read) },
	} {
		read := make(chan struct{}, 1)
		show(read)
		require.Empty(t, read)
		button, ok := findIn(u.sh.Window.Canvas().Overlays().Top(), func(b *widget.Button) bool { return b.Text != "" })
		require.True(t, ok)
		test.Tap(button)
		require.Len(t, read, 1)
	}
}

func TestABrokenLocalKeyNamesTheButtonThatRepairsIt(t *testing.T) {
	msg := reportText(&core.SetUpAgainError{Dir: "/store", Reason: "It does not open."})
	require.Contains(t, msg, "It does not open.")
	require.Contains(t, msg, "Bootstrap")
	require.NotContains(t, msg, "--force")
}
