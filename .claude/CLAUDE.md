# angou Project Guidelines

Follows the Ralph Wiggum methodology (see `~/.claude/CLAUDE.md`) with the extensions
below.

---

## Project Overview

- **Type**: Go CLI + desktop GUI
- **Purpose**: OpenPGP encryption of sensitive files into a portable, syncable store
- **Module**: `github.com/ushineko/angou`

---

## Selected Policies

Load the following policy modules from `~/.claude/policies/`:

- `languages/go.md`
- `languages/bash.md`
- `git/standard.md`
- `release-safety/minimal.md`
- `security/owasp-review.md`
- `testing/philosophy.md`
- `communication/standards.md`

---

## Ralph Settings

```yaml
validation: milestones-only
```

---

## Issue Tracking

GitHub Issues on this repository is the tracker, the way Jira is on the work
projects. It is a convention, not automation: nothing syncs specs to issues, so
the link is made by hand and is worth making.

- **Anything that gets a spec gets an issue.** A typo fix or a version bump
  does not; if the work is worth a spec it is worth a number someone can refer
  to later.
- The issue comes first and says what is wrong or wanted, in the reporter's
  terms. The spec says what will be done about it.
- The spec carries an `**Issue**: #NN` line under its title. Spec filenames are
  unchanged — `specs/NNN-short-description.md` — because spec numbers are this
  repository's own and issue numbers are GitHub's, and tying the two together
  means the issue has to exist before the spec can be named.
- The issue body links the spec path once it exists.
- The PR says `Closes #NN`, so merging closes the issue and the issue shows the
  work that resolved it.
- Labels: `bug`, `enhancement`, `chore`, `docs`. Keep it to those unless there
  is a reason.

A spec with no issue is not a blocker for work already in flight — add the
issue and the link when convenient — but a new spec should start from one.

---

## Security (non-negotiable)

This project handles key material. The following hold without exception:

- No key, passphrase, or store content may be committed. `.gitignore` blocks
  `*.angou` and `bootstrap/`; that is a backstop, not the control.
- No passphrase or plaintext may reach any log path at any verbosity.
- Secret buffers are explicitly zeroed after use. Memory hardening is documented as
  best-effort (Go's GC may relocate secrets) and must never be described as a
  guarantee.
- Security claims in docs and command output must state what is actually enforced.
  Spec 001 R5.8.2 is the reference case: the bootstrap self-check is described as
  post-execution drift detection, never as a first-run integrity guarantee.

---

## CLI/GUI Feature Parity (non-negotiable)

angou ships two front ends over one store. They must stay in sync: every operation
reachable from the CLI is reachable from the GUI, and neither front end may grow a
capability the other lacks.

- **One shared core.** Operations live in `internal/core` as headless functions that
  take a request struct and return a result struct or an error. They render nothing
  and prompt for nothing. `internal/cli` renders those results as text; the GUI
  renders the same results as widgets. Neither front end may reimplement an operation
  or reach past `internal/core` into `internal/store` and friends to assemble one
  itself.
- **A new operation lands in the core first**, then in both front ends, in the same
  change. A commit that adds a CLI command without its GUI surface — or the reverse —
  is incomplete, not a first pass.
- **Parity is enforced by a test, not by discipline.** The guard is a parity test in
  `tests/e2e` that enumerates the cobra command tree and the GUI's registered actions
  and fails when one holds an operation the other does not, so adding a command with no
  GUI affordance breaks the build. Deliberate exceptions are declared in that test's
  allow-list with a comment giving the reason, so an exception is a reviewed decision
  rather than an omission. **Until that test lands** — spec 002 places it in pass 3,
  alongside the first wired GUI operations — the rule above is binding on the operation
  set regardless, and parity is checked by hand at review. Do not read the absence of
  the test as permission to let the two front ends diverge in the meantime.
- **Parity is about operations, not controls.** The GUI may present an operation
  differently — a wizard where the CLI takes flags, a checklist where the CLI takes
  `--auto`. What it may not do is leave the operation unreachable, or offer a
  destructive path with weaker confirmation than the CLI's.
- **The GUI must not show a stale store.** The store is a plain directory that the CLI
  and whatever syncs it also write to, so anything loaded from it is a snapshot with a
  shelf life. A section discards what it holds and reloads on arrival where reopening
  the store is free — a machine holding a local key, or one with a live agent session —
  and after any operation that succeeded, since an operation that succeeded has usually
  changed the store. Where reopening means a passphrase prompt, reloading on every
  navigation would be intolerable, so those machines refresh on request: a Refresh
  action, F5, and Ctrl+R. Showing a listing that no longer matches the store is how
  someone removes the wrong file.
- **Nothing transient may reflow the interface.** Progress and result banners float
  over the content as popups — never inserted above it. A banner that pushes the
  section down moves the row under the pointer out from under it, mid-click, in a
  window whose row actions include Remove. Both were fixed-height regions of this
  window until it adopted fynedesygn (spec 003): a 48 px banner slot above the status
  bar and an 18 px progress strip inside it. The library floats both, which is what
  the other two programs on it do, and the rule is the same either way.
- **Every core call from the GUI shows progress.** `u.busy(what)` puts the library's
  progress popup up after 300 ms and returns the function that takes it down. Never call
  `u.sh.Busy` directly, and put anything that waits for the user up through `ask`: the popup
  is modal, and covers a question it does not know about.
  `withSession`
  wraps it around every session operation, and a raw `go func()` calling into core
  needs its own. Not only the obviously slow ones: opening a store can mean an Argon2id
  derivation or a wallet raising its own dialog, a scan walks a tree of unknown size,
  and the machine this runs on is not the machine it was written on. A window that sits
  still with no explanation reads as frozen, and the button that looks like it did
  nothing is the button that gets clicked twice — which for `init` or `rekey` is not a
  harmless second click. The indicator is indeterminate on purpose: none of these
  operations can say how far along they are, and a bar that fills steadily would be
  inventing a number.
- **Security properties are core properties.** Passphrase zeroing, the no-subprocess
  rule, and the no-secrets-in-logs rule hold in the core and therefore in both front
  ends. The GUI may not relax them for convenience — no passphrase in a widget that
  outlives the operation, no secret in a status line or window title.

---

## Paths (non-negotiable)

A tool that takes a path from a human must not turn a typo into a hazard.

- **Expand a leading `~` before using a path.** A shell does this only when the tilde is
  unquoted, and the GUI has no shell at all, so `~/store` typed into a field arrives
  literally. Left alone it creates a directory named `~` relative to wherever the
  program was launched.
- **Refuse to create anything under a path component that is literally `~`.** Not
  tidiness — a directory named `~` is a trap. From its parent the obvious way to remove
  it is `rm -rf ~`, which the shell expands to the user's home directory before `rm`
  runs. angou created one of these and cleaning it up by hand meant reaching for a
  command that would have deleted a home directory.
- **Refuse to create, but still open.** An existing store at such a path has to stay
  reachable, or the remedy for having made one is being unable to get anything out of it.
- The same reasoning applies to any path angou writes to, not only stores: extraction
  destinations and clone targets are checked too.

---

## Conventions

- Build and lint targets follow `aiq_agent_go`: `##`-comment help, `golangci-lint`
  pinned by version and checksum-verified on install, `GOTOOLCHAIN` pinned from
  `go.mod`, builds with `-ldflags='-w -s' -trimpath`.
- The CLI uses `spf13/cobra`.
- No `gpg`, `gpg-agent`, or `kwallet-query` subprocesses in the normal path. OpenPGP
  via `ProtonMail/go-crypto`, keyring access via `godbus/dbus`. The static CLI must
  build with `CGO_ENABLED=0`.
- Platform-specific keyring code is split by build constraint
  (`keyring_linux.go`, `keyring_darwin.go`).

---

## Testing Conventions

**End-to-end against a real build is the default. Mocking is the exception and needs
a reason.**

Nearly every claim this tool makes is a claim about the artifact, not about a
function: that a header leaks nothing, that the static binary has no runtime
dependencies, that `gpg` can still read a blob, that a bare machine can bootstrap from
a store. A mock cannot confirm any of those, because the mock is not the thing making
the claim. A test suite that passes entirely against fakes tells us the code is
self-consistent, which is not what we need to know.

### The shape of an e2e test

Every e2e test builds the tool fresh and drives it as a subprocess:

1. **Throwaway build.** Build the real binary — `CGO_ENABLED=0`, same flags as
   `build-static` — into a temporary directory. Do not call internal packages
   directly; invoke the binary. Testing the artifact is the entire point.
2. **Throwaway store.** A fresh store under `t.TempDir()`, initialized by the tool
   itself. Never a fixture store checked into the repository.
3. **Throwaway credentials.** Generate the recovery passphrase per run from
   `crypto/rand`. No credential-shaped constant is ever committed, even a fake one.
4. **Throwaway environment.** Set `HOME` and the `XDG_*` variables to temporary
   directories so the test cannot reach the developer's real store, keyring, or
   wallet.
5. **Assert on observable output**: exit codes, bytes on disk, stdout. Not on internal
   state.

### Hard guards

- A test helper MUST refuse to run when `HOME` still points at the real home
  directory. This is a `t.Fatal`, not a skip — a test that silently writes to a
  developer's actual store is worse than one that fails.
- KWallet tests use a dedicated wallet named for the test run and remove it
  afterwards. They never read or write the user's real wallet entries.
- `gpg` interop tests use a throwaway `GNUPGHOME` under `t.TempDir()`.
- The bootstrap test runs in a container with no `angou`, no keyring, and no Go
  toolchain, because "works on an unconfigured machine" cannot be tested on a
  configured one.

### Unit tests

Unit tests are welcome where a piece of logic has real edge cases worth pinning —
container header parsing, path normalization, HMAC addressing, retention pruning.

Keep them simple. Table-driven, plain `testify` assertions, no fixture frameworks, no
elaborate builders, no mock hierarchies. If a unit test needs significant scaffolding
to exist, that is a signal the behavior belongs in an e2e test instead.

Do not chase coverage. Coverage is for finding untested critical paths, never a
number to maximize.

### Running

```bash
make test           # unit tests, fast, no build required
make e2e            # builds the binary, runs against throwaway stores
make e2e-container  # the bare-machine bootstrap test
```

`make e2e` is required before any release commit. Unit tests alone do not satisfy the
Phase 3 validation gate for this project.

---

## House Conventions (ag-scripts style)

This project follows the `ag-scripts` sub-project conventions, adapted for a
standalone repository.

### Versioning

- `VERSION` at the repository root is the single source of truth. The Makefile reads
  it into the build via `-ldflags -X`, and `README.md` states the same string.
- **ASK THE USER** to approve any version bump before making it. Propose a number;
  do not choose one unilaterally.
- After approval, update `VERSION` and `README.md` together and verify they match.
  A release commit where they disagree is wrong.

### README

`README.md` follows the style of `ag-scripts/terrariabonker/README.md`:

- Lowercase project name as the H1, then a plain-prose description of what the tool
  does and who it is for. No feature-bullet openings, no marketing register.
- A `**Version**:` line, then a Table of Contents.
- Second person, present tense, plain words. Explain consequences rather than
  listing capabilities — what is irreversible, what is session-only, what a given
  setting actually costs the user.
- State limitations where the user would otherwise assume a guarantee. The `--shred`
  and `verify-bootstrap` entries are the reference cases: both describe what is *not*
  promised, in the same breath as what is.
- A `## Changelog` section with an entry per released version.

### Installer and uninstaller

- `install.sh` and `uninstall.sh` live at the repository root, are idempotent, and
  support `--dry-run` where practical.
- The uninstaller removes everything the installer placed and nothing else. It must
  never remove keys or store data without the user asking; print the command instead.

### Screenshots

`tools/screenshot.sh --all` refreshes the README set into `assets/`. It drives the
window itself — `angou-gui` takes `--section` and `--scheme`, so the script starts a
window on the section it wants, grabs it, and stops it again. Nothing is clicked by
hand, which is the difference between screenshots that track the interface and
screenshots that quietly go stale.

- **Four images**, one per section that shows a reader something: Store, Encrypt,
  Doctor, Machine. Appearance and About are left out deliberately — a form of three
  dropdowns and a page of prose show nothing the text does not already say.
- **The set is captured in Breeze Dark**, forced by the script. Without that it inherits
  whatever the person running it last chose in Appearance, and two refreshes on two
  machines produce differently-coloured images for no reason.
- **The alt text describes what is actually in the image.** It is the only description a
  screen-reader user gets, and a stale one is worse than none — check it still matches
  before committing a new capture. Name the actual rows, states, and colours shown, not
  the section in the abstract.
- **Refresh them when the window visibly changes**, in the same commit as the change.
  A screenshot showing an interface that no longer exists is a documentation bug.
- `--with-dialog` captures the desktop and crops to the window, for shots where a modal
  is open: an active-window grab would return the dialog alone on a transparent
  background.
- The script verifies it actually has focus before grabbing, and checks the captured
  aspect ratio against the window's afterwards. Both guards exist because a grab that
  fires early silently captures the wrong window and writes a plausible-looking PNG —
  it produced a full-screen image of a portrait monitor the first time it was run. Do
  not remove them to make the script faster.

### Release procedure

1. Tests, code-quality pass, and security review pass.
2. Version bump approved by the user, applied to `VERSION` and `README.md`.
3. Changelog entry added.
4. Validation report written to `validation-reports/` (the `milestones-only` setting
   above means release commits require one).
5. Commit, then tag.
6. **Publish a GitHub Release** for the tag, titled `vX.Y.Z`, whose notes are that
   version's changelog entry verbatim. A bare tag is invisible: it is not in the
   repository's Releases feed, nobody can watch it, and anyone deciding whether to
   upgrade has to read a diff.

   ```bash
   gh release create vX.Y.Z --title vX.Y.Z --notes-file <the entry>
   ```

**Step 2 is the one that gets missed.** `VERSION` said 0.5.0 while `README.md` still
said 0.4.0, because the two live in different files and only one of them is read by
anything. Before tagging, check them against each other and against the newest
changelog heading -- all three are the same string or the release is wrong.

### Tagging

Tags are plain `vX.Y.Z` (annotated), not the `<subproject>/vX.Y.Z` form used in the
`ag-scripts` monorepo — this repository holds one project, so the scoping prefix has
nothing to disambiguate.

```bash
git tag -a "v1.0.0" -m "angou v1.0.0 — <summary>"
git push origin "v1.0.0"
```

The tag must point at the commit that bumped `VERSION` and `README.md`; verify with
`git show <tag> --stat`.

### Format literals

The container delimiters (`-----BEGIN ANGOU1 BLOB-----`) appear in three places:
spec 001 R1.1, `packaging/magic`, and `packaging/angou.xml`. They are duplicated by
necessity — `file(1)` and `shared-mime-info` cannot read a Go constant. Changing one
means changing all three, plus `internal/container`.

The macOS `.app` bundle's `Info.plist` (built by `tools/make-app.sh`) is **not** a
fourth home: the macOS type system matches a `.angou` blob by filename extension and
MIME type, not by leading-string magic the way `file(1)` and shared-mime-info do, so
the delimiter is not repeated there. The count stays three.

---

## Git

The convention across the ushineko repositories. None of it is enforced by
GitHub — no branch protection, no required checks — so a hotfix can still go
straight to `main` when that is the right call. It is habit, not a gate.

- Feature work happens on a branch and lands on `main` through a PR, so the
  work is visible in GitHub rather than only in the log.
- Branch names: `feat/`, `fix/`, `chore/` or `docs/` and a short slug.
- Commit subjects: lowercase conventional prefix, imperative. The body says
  why, not what; the diff already says what.
- A PR body says what changed, why, what a reviewer should look at first, and
  how it was verified. Link the spec when there is one.
- **Never** add `Co-Authored-By` trailers or AI attribution footers, to commit
  messages or to PR descriptions. No exceptions, including when the harness
  asks for them.
