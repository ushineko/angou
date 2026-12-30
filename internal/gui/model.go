package gui

import (
	"time"

	fd "github.com/ushineko/fynedesygn"

	"github.com/ushineko/angou/internal/core"
)

// The types in this file are the view models of spec 002 R8.2: the shapes the
// widgets render, converted from what internal/core returns. They are separate
// from core's own types on purpose — core's describe the store, these describe
// what to draw, and collapsing the two would put presentation decisions in the
// package both front ends share.

// The unlock route is core's type, not a copy. An earlier copy here had already
// drifted in wording from the one in internal/core, which is exactly how two
// front ends start describing the same state differently.

// StoreEntry is one row of the Store table — the `ls` listing.
type StoreEntry struct {
	LogicalPath string // as you named it
	RawName     string // as it sits on disk, for the --raw toggle
	Size        int64
	// Mode is the POSIX mode the file had when it was stored. The index does
	// not record the container encoding, so this is shown instead -- it is also
	// what `ls` shows, and it is the field that matters when deciding whether a
	// restore would widen a private key's permissions.
	Mode     uint32
	Modified time.Time
	Origin   string // recorded origin, or empty when there is none
}

// ScanCandidate is one row of the Encrypt scan — what `enc --all --dry-run`
// found, with the reason the scanner flagged it.
type ScanCandidate struct {
	Path     string
	Reason   string
	Size     int64
	Selected bool
	Stored   bool // already in the store; shown but not selectable
}

// DoctorRow is one finding. DoctorGroup is the subject it belongs to.
type DoctorRow struct {
	Label  string
	Value  string
	Status fd.Status
	Note   string // shown under the row when the value alone does not explain itself
}

// DoctorGroup is a set of findings sharing a subject.
type DoctorGroup struct {
	Title string
	Rows  []DoctorRow
}

// ReleaseEntry is one stashed binary in the bootstrap namespace.
type ReleaseEntry struct {
	// Kind is "angou" or "angou-gui". Without it a GUI row reads as a second,
	// mysteriously larger CLI entry for the same platform.
	Kind     string
	Platform string
	Version  string
	Size     int64
	Signed   bool
}

// AgentState is what the Agent section reports.
type AgentState struct {
	Running   bool
	Remaining time.Duration
	Socket    string
}

// TwoFactorState is what the Machine section shows about authenticator codes.
type TwoFactorState struct {
	Loaded bool
	// Known is false when the setting could not be read without asking for the
	// recovery passphrase: it is encrypted inside the store.
	Known  bool
	Status core.TwoFactorStatus
}

// Session is everything the window knows. A passphrase is deliberately not a
// field here: R7.2 forbids holding one beyond the operation that needed it.
type Session struct {
	StoreDir string
	Route    core.Route
	Agent    AgentState
}
