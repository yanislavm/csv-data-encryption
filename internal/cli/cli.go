// Package cli implements the csvcrypt command line interface.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/yanislavm/csv-data-encryption/internal/csvcrypt"
)

// PasswordEnv is the environment variable consulted for the password.
const PasswordEnv = "CSVCRYPT_PASSWORD"

const usage = `csvcrypt encrypts and decrypts the individual values of CSV files.

Usage:
  csvcrypt encrypt [flags]
  csvcrypt decrypt [flags]
  csvcrypt version

Flags:
  -i, -in string         input file, "-" for stdin (default "-")
  -o, -out string        output file, "-" for stdout (default "-")
  -p, -password string   password (default: $CSVCRYPT_PASSWORD, otherwise prompted)
  -d, -delimiter string  value separator: a single character, "tab" or "\t" (default ",")
  -skip-header           leave the first row untouched

The password is prompted for on the terminal when it is not given. Passing it
with -password makes it visible to other users of the machine; prefer the
prompt or the environment variable.
`

// App holds the dependencies of the command line tool.
type App struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Getenv  func(string) string
	Prompt  func(label string) (string, error) // reads a password without echo
	Version string
}

// Run executes the tool and returns the process exit code.
func (a *App) Run(args []string) int {
	if err := a.run(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(a.Stderr, "error:", err)
		return 1
	}
	return 0
}

func (a *App) run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, usage)
		return errors.New("missing command")
	}
	switch args[0] {
	case "encrypt", "decrypt":
		return a.crypt(args[0], args[1:])
	case "version", "-version", "--version":
		fmt.Fprintln(a.Stdout, "csvcrypt", a.Version)
		return nil
	case "help", "-h", "-help", "--help":
		fmt.Fprint(a.Stdout, usage)
		return nil
	default:
		fmt.Fprint(a.Stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func (a *App) crypt(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() { fmt.Fprint(a.Stderr, usage) }

	var in, out, password, delim string
	var skipHeader bool
	for _, n := range []string{"i", "in"} {
		fs.StringVar(&in, n, "-", "input file")
	}
	for _, n := range []string{"o", "out"} {
		fs.StringVar(&out, n, "-", "output file")
	}
	for _, n := range []string{"p", "password"} {
		fs.StringVar(&password, n, "", "password")
	}
	for _, n := range []string{"d", "delimiter"} {
		fs.StringVar(&delim, n, ",", "value separator")
	}
	fs.BoolVar(&skipHeader, "skip-header", false, "leave the first row untouched")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	comma, err := parseDelimiter(delim)
	if err != nil {
		return err
	}
	if password == "" {
		password = a.Getenv(PasswordEnv)
	}
	if password == "" {
		if password, err = a.askPassword(cmd == "encrypt"); err != nil {
			return err
		}
	}

	var r io.Reader = a.Stdin
	closeInput := func() {}
	if in != "-" {
		f, err := os.Open(in)
		if err != nil {
			return err
		}
		closeInput = func() { f.Close() }
		defer closeInput()
		r = f
	}

	opts := csvcrypt.Options{Delimiter: comma, SkipHeader: skipHeader}
	process := csvcrypt.Decrypt
	if cmd == "encrypt" {
		process = csvcrypt.Encrypt
	}

	if out == "-" {
		return process(r, a.Stdout, password, opts)
	}
	return writeFile(out, func(w io.Writer) error {
		err := process(r, w, password, opts)
		// Windows cannot replace a file that is still open (in-place use).
		closeInput()
		return err
	})
}

func (a *App) askPassword(confirm bool) (string, error) {
	if a.Prompt == nil {
		return "", errors.New("no password given; use -password or " + PasswordEnv)
	}
	pw, err := a.Prompt("Password: ")
	if err != nil {
		return "", fmt.Errorf("reading password: %w", err)
	}
	if pw == "" {
		return "", errors.New("password must not be empty")
	}
	if confirm {
		again, err := a.Prompt("Confirm password: ")
		if err != nil {
			return "", fmt.Errorf("reading password: %w", err)
		}
		if again != pw {
			return "", errors.New("passwords do not match")
		}
	}
	return pw, nil
}

func parseDelimiter(s string) (rune, error) {
	switch strings.ToLower(s) {
	case "tab", "\\t", "\t":
		return '\t', nil
	}
	rs := []rune(s)
	if len(rs) != 1 {
		return 0, fmt.Errorf("delimiter must be a single character, got %q", s)
	}
	switch rs[0] {
	case '"', '\r', '\n', 0xFFFD:
		return 0, fmt.Errorf("invalid delimiter %q", s)
	}
	return rs[0], nil
}

// writeFile writes through a temporary file in the destination directory and
// renames it into place on success, so a failure never leaves a partial or
// clobbered output file (and in-place processing works).
func writeFile(path string, fn func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".csvcrypt-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := fn(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
