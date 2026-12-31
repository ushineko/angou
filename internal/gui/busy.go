package gui

import (
	"sync"

	"fyne.io/fyne/v2"
)

// Progress and questions share the window.
//
// The library's progress popup is modal. One that appears after a question
// covers it, and nothing underneath can be typed into. Closing one also closes
// every dialog opened above it, which would take a passphrase or a set of backup
// codes off the screen before they were read. So the popup comes down for as
// long as the window is waiting for the user, and goes back up afterwards.

// busyWork tracks the operations showing progress.
type busyWork struct {
	mu      sync.Mutex
	jobs    map[*busyJob]bool
	waiting int // questions on screen
	// show puts progress up and returns what takes it down. Nil means the
	// shell's; tests replace it, as the shell shows none without a window.
	show func(what string) func()
}

// busyJob is one operation. stop takes its progress down, and is nil while
// there is none up.
type busyJob struct {
	what string
	stop func()
}

// busy shows progress until the returned function is called. Everything in this
// package goes through it, never through the shell's own Busy, which a question
// could not take down.
func (u *ui) busy(what string) func() {
	job := &busyJob{what: what}
	u.work.mu.Lock()
	if u.work.jobs == nil {
		u.work.jobs = map[*busyJob]bool{}
	}
	u.work.jobs[job] = true
	u.work.mu.Unlock()
	u.showProgress(job)

	return func() {
		u.work.mu.Lock()
		delete(u.work.jobs, job)
		stop := job.stop
		job.stop = nil
		u.work.mu.Unlock()
		if stop != nil {
			stop()
		}
	}
}

// showProgress puts a job's progress up, unless a question is on screen. The
// shell is called without the lock, because it can rebuild a section, and that
// can start another job.
func (u *ui) showProgress(job *busyJob) {
	u.work.mu.Lock()
	wanted := u.work.jobs[job] && u.work.waiting == 0 && job.stop == nil
	u.work.mu.Unlock()
	if !wanted {
		return
	}
	show := u.work.show
	if show == nil {
		show = u.sh.Busy
	}
	stop := show(job.what)

	u.work.mu.Lock()
	if u.work.jobs[job] && u.work.waiting == 0 && job.stop == nil {
		job.stop, stop = stop, nil
	}
	u.work.mu.Unlock()
	if stop != nil {
		stop() // it finished, or a question arrived, in between
	}
}

// ask puts something on screen that waits for the user, with no progress over
// it, and returns the answer. show runs on the UI thread and must send exactly
// once. Never call ask from the UI thread.
func ask[T any](u *ui, show func(answer chan<- T)) T {
	u.work.mu.Lock()
	u.work.waiting++
	var stops []func()
	for job := range u.work.jobs {
		if job.stop != nil {
			stops = append(stops, job.stop)
			job.stop = nil
		}
	}
	u.work.mu.Unlock()
	for _, stop := range stops {
		stop()
	}

	answer := make(chan T, 1)
	fyne.Do(func() { show(answer) })
	got := <-answer

	u.work.mu.Lock()
	u.work.waiting--
	var resume []*busyJob
	if u.work.waiting == 0 {
		for job := range u.work.jobs {
			resume = append(resume, job)
		}
	}
	u.work.mu.Unlock()
	for _, job := range resume {
		u.showProgress(job)
	}
	return got
}
