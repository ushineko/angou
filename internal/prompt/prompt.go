// Package prompt reads secrets from the user or from an explicitly-passed file
// descriptor.
//
// Nothing here writes a secret to any log path, and terminal input is never
// echoed (project security policy; spec 001 R6.5).
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// ErrNoInput reports that no passphrase source was available.
var ErrNoInput = errors.New("no passphrase source available")

// ErrNoTerminal reports a code that could not be asked for.
var ErrNoTerminal = errors.New("no terminal")

// Passphrase reads a passphrase. When fd is non-negative it is read from that
// already-open file descriptor, which is how the end-to-end suite supplies one
// without putting it in an environment variable or on a command line, both of
// which are readable by any process running as the same user.
func Passphrase(fd int, promptText string) ([]byte, error) {
	if fd >= 0 {
		return readFD(fd)
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, fmt.Errorf("%w: stdin is not a terminal and no --passphrase-fd was given", ErrNoInput)
	}
	fmt.Fprint(os.Stderr, promptText)
	secret, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	return secret, nil
}

// Confirm reads a passphrase twice and requires the two to agree.
func Confirm(fd int, first, second string) ([]byte, error) {
	a, err := Passphrase(fd, first)
	if err != nil {
		return nil, err
	}
	if fd >= 0 {
		// A file descriptor carries one value; asking for it twice is
		// meaningless and would block.
		return a, nil
	}
	b, err := Passphrase(fd, second)
	if err != nil {
		Zero(a)
		return nil, err
	}
	defer Zero(b)
	if string(a) != string(b) {
		Zero(a)
		return nil, errors.New("passphrases do not match")
	}
	return a, nil
}

// fdReaders holds one reader per descriptor for the life of the process.
//
// A command can need more than one passphrase — rekey --identity opens the store
// and then seals a new bundle — so the descriptor is a stream of passphrases,
// one per line, rather than a single value. Re-opening it per call would either
// re-read the first line or, with buffering, silently discard the rest.
var fdReaders = map[int]*bufio.Reader{}

func readFD(fd int) ([]byte, error) {
	reader, ok := fdReaders[fd]
	if !ok {
		// Descriptor 0 is standard input everywhere but Windows, where the value
		// names a handle and standard input's handle is not 0. Mapping it keeps
		// `--passphrase-fd 0 < file` meaning the same thing on every platform;
		// any other value is taken as an inherited handle there.
		f := os.Stdin
		if fd != 0 {
			f = os.NewFile(uintptr(fd), fmt.Sprintf("passphrase-fd-%d", fd))
		}
		if f == nil {
			return nil, fmt.Errorf("%w: file descriptor %d is not open", ErrNoInput, fd)
		}
		reader = bufio.NewReader(f)
		fdReaders[fd] = reader
	}

	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read passphrase from fd %d: %w", fd, err)
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, fmt.Errorf("%w: file descriptor %d yielded no further passphrase. "+
			"This command needs more than one; supply one per line", ErrNoInput, fd)
	}
	return []byte(line), nil
}

// Zero overwrites a secret buffer. Go's garbage collector may have relocated
// the backing array before this runs, so this reduces exposure rather than
// eliminating it; it is best-effort and is documented as such (spec 001 R-2).
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Code reads an authenticator or backup code from the terminal.
//
// There is deliberately no descriptor or flag for it: a code stands for someone
// being present, and a script that could supply one would not be (spec 005
// R2.5).
func Code(promptText string) ([]byte, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, fmt.Errorf("%w: this store needs an authenticator code, and there is nowhere to type "+
			"it.\nRun `angou ls` in a terminal on this machine and enter one; it lasts 24 hours", ErrNoTerminal)
	}
	return Passphrase(-1, promptText)
}

// Interactive reports whether standard input and output are both a terminal.
func Interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}
