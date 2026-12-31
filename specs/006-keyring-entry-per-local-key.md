# 006 — angou: one keyring entry per local key

**Issue**: #9

## Status: COMPLETE

---

## Context

`angou bootstrap` writes two things: a local key file, and the random password that opens
it, held in the keyring. They are named differently:

| Piece | Named after |
|-------|-------------|
| Local key file (`localkey.Dir`) | The data folder and the store's path |
| Keyring entry (`keyring.EntryName`) | The store's identity only |

Two setups of one store on one machine therefore have two key files and one shared entry.
The last bootstrap wins, and the earlier key file can no longer be opened.

This happened on 2026-12-30, on Linux with KWallet and 0.7.0. A bootstrap run with
`XDG_DATA_HOME` pointing at a temporary folder replaced the password for the machine's
normal setup. It gave no warning, because the "already bootstrapped" check looks only at
the current data folder and store path.

Reading the code shows related problems, not yet reproduced:

- Two copies of a store in different folders collide the same way.
- `bootstrap --forget` removes the shared entry, which breaks the other setup.
- `doctor` checks that an entry exists, not that it opens the key. In the incident it
  reported that the machine opens the store without the recovery passphrase. This one was
  observed.
- `SetUpMachine` overwrites the entry before writing the new key file, so an interruption
  between the two leaves a working machine unable to open its key.
- The GUI's "Set this machine up" opens the store first, so it fails on a machine whose
  local key is broken. The way out is "forget", then set up again, and nothing says so.
  On a working machine it replaces the key without asking, where the CLI requires `--force`.

No store data is at risk in any of these. The recovery passphrase still opens the store.

---

## Requirements

### R1 — A separate entry for each local key

**R1.1** Each bootstrap and each `rekey --local` generates a random 64-bit entry ID,
hex-encoded. The keyring entry is `unlock-<fingerprint>-<id>`.

**R1.2** The local key file records the ID in a new `entry` field, and its version becomes 2.
The ID is not secret. A version 2 file with a missing or malformed ID is reported as
unusable.

**R1.3** Reading a local key uses the entry its own file names. A version 1 file has no ID
and uses the old name, `unlock-<fingerprint>`.

**R1.4** The `Keyring` interface and the four backends keep their behaviour. The composed
name is passed where the fingerprint is passed today.

**R1.5** On Linux, each open keyring has a D-Bus connection of its own. All of them shared
one, so closing any handle cut off the others. The sequence in R3.1 holds one open while the
self-test opens and closes another, and the GUI can run operations side by side.

### R2 — Existing setups

**R2.1** Version 1 files keep working. Opening a store never rewrites local key state.

**R2.2** A version 1 setup moves to version 2 at its next `bootstrap --force` or
`rekey --local`. There is no separate migration command.

**R2.3** angou never writes to an old-style entry again, so a new bootstrap cannot break a
version 1 setup.

### R3 — Changing over without a gap

**R3.1** `SetUpMachine` and `RotateLocalPassword` share one sequence:

1. Write the new password to a new entry.
2. Write the new key file to its staging path.
3. Read the password back from the keyring and open the staged key with it.
4. Move the staged file into place.
5. Run the existing round-trip self-test.
6. Remove the previous entry, under R4.

**R3.2** A failure in steps 1 to 3 removes the staged file and the new entry, and leaves the
previous setup working. A failure from step 4 onward leaves the previous entry in place.

**R3.3** A process killed part-way may leave an unused entry. It opens nothing, because no
key file refers to it. Failing to remove the previous entry in step 6 is a warning, not an
error, since the new setup already works.

### R4 — Removing only what belongs to this setup

**R4.1** An entry is removed only if its password opens the local key being replaced or
forgotten. For a version 1 file this is what tells its own entry from one that another
setup has since overwritten.

**R4.2** `bootstrap --forget` removes the local key either way. If it leaves an entry behind
under R4.1, it says so and why.

**R4.3** On macOS, an entry made by another build of angou can be removed. macOS identifies
an unsigned program by its exact build, and `SecItemDelete` refuses an item another program
made (-25244). angou then falls back to `SecKeychainItemDelete`, which is deprecated but does
not refuse. Found on 2026-12-31 by running the upgrade on a Mac.

### R5 — Reporting

**R5.1** `doctor` opens the local key with the entry's password, discards the result, and
zeroes both buffers. It reports one of: opens the key, missing, or does not match. It says
the machine opens the store without the recovery passphrase only in the first case.

**R5.2** When the entry does not open the key, the error says that the store is unaffected,
that nothing local can recover this key, and to run
`angou bootstrap --force --store <dir>` with the recovery passphrase. The "entry is gone"
error gains the same `--store`.

### R6 — GUI

**R6.1** "Set this machine up" works when the local key cannot be opened. It asks for the
recovery passphrase, and for a two-factor code where the store requires one, as the CLI does.

**R6.2** Where a local key already exists, it asks for confirmation before replacing it.

**R6.3** Every rule in R1 to R5 lives in `internal/core` or below, so both front ends get it.

**R6.4** Progress is never up while the window waits for the user. The progress popup is
modal: one that appears after a question covers it, and closing one closes every dialog above
it. This affected every passphrase and code the window asks for, not only the repair. Found on
2026-12-31 on a Mac.

**R6.5** Where the local key cannot be opened, the window's error names its own button rather
than a command.

### R7 — Documentation and release

**R7.1** The README's two mentions of `angou/unlock-<fingerprint>` differ in kind: the
keyring section is updated, and the past changelog entry is left as written. The section
on deleting the entry covers the mismatch case.

**R7.2** Changelog entry. The version number is approved by the user; 0.7.1 is proposed.

---

## Acceptance Criteria

Criteria marked (K) run the real binary against a real keyring, not a mock.

- [x] R1 — (K) Bootstrapping one store with two data folders leaves both opening it
- [x] R1 — (K) Two copies of a store in different folders on one machine both open
- [x] R1.2 — A version 2 file with a missing or malformed ID is refused with a clear error
- [x] R2.1 — (K) A setup made by a 0.7.0 binary opens with the new one, and its key file is
      unchanged afterwards
- [x] R2.2 — (K) `bootstrap --force` and `rekey --local` each move that setup to version 2
      and remove its old entry
- [x] R2.3 — (K) A new bootstrap in a second data folder leaves a 0.7.0 setup working
- [x] R3.2 — (K) A bootstrap that fails before the changeover leaves the previous setup
      opening the store, with no staged file or new entry left
- [x] R4 — (K) `--forget` in one setup leaves the other working and removes its own entry
- [x] R4.1 — (K) `--forget` on a version 1 setup whose entry was overwritten leaves that
      entry and says so
- [x] R4.3 — (K) On macOS, an entry another program made is removed
- [x] R5.1 — (K) `doctor` reports a mismatched entry and does not claim the machine opens
      the store
- [x] R5.2 — (K) A mismatched entry produces an error naming the repair command, and running
      that command repairs it
- [x] R6.1, R6.2 — The GUI repairs a machine with a mismatched entry, and confirms before
      replacing a working key
- [x] R6.4 — No progress is up while a question is, for concurrent operations and questions
- [x] R6.5 — The window's error for a broken local key names Bootstrap and no command
- [x] No password or key appears in `--verbose` or `doctor` output
- [x] The keyring test cleanup removes every entry its run created, in both name formats
- [x] The existing keyring, two-factor and parity tests pass
- [x] R7 — README and changelog updated

---

## Test approach

- **End-to-end on Linux, real binary and real wallet**, extending `keyring_test.go`. Second
  setups use a second throwaway `XDG_DATA_HOME`. Entries carry a fingerprint generated for
  the run, so they cannot collide with the developer's own.
- **A 0.7.0 setup** comes from a binary built from the `v0.7.0` tag, so compatibility is
  tested against what shipped, not a hand-written file.
- **Failure before the changeover** is caused by making the local key directory unwritable.
  No test-only switch goes into the shipped binary.
- **Cleanup** currently finds one entry through the local key file. Tests that make several
  setups must record each entry as it is created.
- **Unit tests** for reading version 1 and 2 files and for ID validation.
- **macOS and Windows** run the existing backend tests, plus the manual steps below.

## E2E Test Plan

With the release build, on Linux, macOS and Windows, using a **new throwaway store**. macOS
and Windows need a desktop session, because their keyrings do not answer over ssh.

1. Bootstrap, then bootstrap again with `XDG_DATA_HOME` set to a second folder. Expect `ls`
   to work in both. (R1)
2. `bootstrap --forget` in the second. Expect the first to keep working. (R4)
3. Upgrade a machine set up by 0.7.0. Expect `ls` to work with no passphrase. (R2.1)
4. Run `rekey --local` there. Expect `ls` to work, and the old entry to be gone from the
   keyring viewer. (R2.2)
5. Overwrite a throwaway entry by hand. Expect `doctor` and `ls` to report it and name the
   repair, and the GUI's "Set this machine up" to repair it. (R5, R6)

### Results (2026-12-30)

- Linux: steps 1 to 5 are covered by the end-to-end suite against the real wallet, with a
  binary built from the `v0.7.0` tag for the older setups. The GUI repair is driven through
  its buttons in a headless window. None of it was repeated by hand.

### Results (2026-12-31)

A throwaway checker ran 0.7.0 and 0.7.1 builds against the real keyrings, in the desktop
session of each machine.

- Windows: steps 1 to 4 pass, and so does repairing the fault from issue #9 on the command
  line. The GUI part of step 5 was not run.
- macOS: steps 1 to 3 pass. Step 4 moved the key but left the old entry, which led to R4.3.
  With the fix, `rekey --local`, `bootstrap --forget` and the command-line
  repair all pass on a setup made by 0.7.0. The GUI repair could not be done, because progress
  covered the passphrase box (R6.4). It has **not** been repeated on macOS with that fix.
- Linux: the GUI repair was driven through the real window on a virtual display. The build
  without R6.4 shows the covered box; the build with it completes the repair.

### Prod visibility

Not applicable: a local tool with no telemetry.

## Risks & Assumptions

- **Rollback.** 0.7.0 refuses a version 2 file as unsupported, so a machine that has moved
  needs `bootstrap --force` after going back. Publishing the release raises the store's
  version floor, which blocks the older version anyway. Setups that have not moved are
  unaffected.
- **Older angou on the same machine.** A 0.7.0 binary run with another data folder can still
  overwrite an old-style entry and break a version 1 setup.
- **Password prompts on an upgraded Mac.** Reading an entry another build made raises a
  login password prompt. "Always Allow" is remembered, across commands. "Allow" is not, and
  raises two prompts on every read. This predates the change.
- **Copied key files.** Copying `identity.local` to another data folder copies its ID, so
  both share one entry and forgetting one breaks the other. This is documented, not prevented.
- **Unused entries.** Deleting a data folder by hand leaves its entry behind. The `Keyring`
  interface cannot list entries, so `doctor` does not report them. Without its key file, an
  entry opens nothing.
- **A second path to one store** through a symlink already gets its own key file. It now
  gets its own entry too.

## Alternatives Considered

- Refuse to replace an existing entry without `--force`: a smaller change, but the two setups
  still could not both work, and `--force` would break the other one.
- Name the entry after a hash of the local key's folder: needs no change to the file, but a
  moved or restored data folder would lose its entry, and replacing a password would still
  overwrite the only copy of the old one.
- Move version 1 setups automatically on open: rejected because it makes reading a store
  rewrite key state, for a setup that already works.
- Sign the macOS builds with one self-signed certificate: with two throwaway builds this did
  not remove the prompt after an upgrade. "Always Allow" already reduces it to one, without a
  key to keep.
