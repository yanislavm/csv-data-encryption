package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = "id,name\n1,Alice\n2,Bob\n"

type env map[string]string

func (e env) get(k string) string { return e[k] }

func newApp(stdin string, e env, prompts ...string) (*App, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	i := 0
	return &App{
		Stdin:  strings.NewReader(stdin),
		Stdout: &out,
		Stderr: &errb,
		Getenv: e.get,
		Prompt: func(string) (string, error) {
			if i >= len(prompts) {
				return "", errors.New("no tty")
			}
			i++
			return prompts[i-1], nil
		},
		Version: "1.2.3",
	}, &out, &errb
}

func TestStdinStdoutRoundTripWithPasswordFlag(t *testing.T) {
	a, enc, _ := newApp(sample, nil)
	if code := a.Run([]string{"encrypt", "-password", "pw"}); code != 0 {
		t.Fatalf("encrypt exit %d", code)
	}
	if strings.Contains(enc.String(), "Alice") {
		t.Fatal("not encrypted")
	}
	b, dec, _ := newApp(enc.String(), nil)
	if code := b.Run([]string{"decrypt", "-p", "pw"}); code != 0 {
		t.Fatalf("decrypt exit %d", code)
	}
	if dec.String() != sample {
		t.Errorf("got %q", dec.String())
	}
}

func TestFilesAndInPlace(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.csv")
	enc := filepath.Join(dir, "enc.csv")
	if err := os.WriteFile(in, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	a, _, errb := newApp("", nil)
	if code := a.Run([]string{"encrypt", "-in", in, "-out", enc, "-password", "pw"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	got, _ := os.ReadFile(enc)
	if strings.Contains(string(got), "Alice") {
		t.Error("not encrypted")
	}
	// decrypt in place
	if code := a.Run([]string{"decrypt", "-i", enc, "-o", enc, "-p", "pw"}); code != 0 {
		t.Fatalf("in-place exit %d: %s", code, errb)
	}
	got, _ = os.ReadFile(enc)
	if string(got) != sample {
		t.Errorf("got %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".csvcrypt-*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestFailureKeepsOutputUntouched(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.csv")
	os.WriteFile(path, []byte(sample), 0o644)
	a, _, _ := newApp("", nil)
	if code := a.Run([]string{"decrypt", "-i", path, "-o", path, "-p", "pw"}); code == 0 {
		t.Fatal("expected failure decrypting plain data")
	}
	got, _ := os.ReadFile(path)
	if string(got) != sample {
		t.Errorf("file modified: %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".csvcrypt-*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestPasswordFromEnv(t *testing.T) {
	a, enc, _ := newApp(sample, env{PasswordEnv: "envpw"})
	if code := a.Run([]string{"encrypt"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	b, dec, _ := newApp(enc.String(), env{PasswordEnv: "envpw"})
	if code := b.Run([]string{"decrypt"}); code != 0 || dec.String() != sample {
		t.Errorf("exit %d, got %q", code, dec.String())
	}
}

func TestFlagBeatsEnv(t *testing.T) {
	a, enc, _ := newApp(sample, env{PasswordEnv: "envpw"})
	a.Run([]string{"encrypt", "-p", "flagpw"})
	b, _, _ := newApp(enc.String(), nil)
	if code := b.Run([]string{"decrypt", "-p", "flagpw"}); code != 0 {
		t.Errorf("flag password not used, exit %d", code)
	}
}

func TestPasswordPrompt(t *testing.T) {
	a, enc, _ := newApp(sample, nil, "pw", "pw")
	if code := a.Run([]string{"encrypt"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	b, dec, _ := newApp(enc.String(), nil, "pw") // decrypt asks once
	if code := b.Run([]string{"decrypt"}); code != 0 || dec.String() != sample {
		t.Errorf("exit %d, got %q", code, dec.String())
	}
}

func TestPromptErrors(t *testing.T) {
	tests := map[string][]string{
		"mismatch":      {"a", "b"},
		"empty":         {""},
		"prompt fails":  {},
		"confirm fails": {"a"},
	}
	for name, prompts := range tests {
		a, _, errb := newApp(sample, nil, prompts...)
		if code := a.Run([]string{"encrypt"}); code != 1 {
			t.Errorf("%s: exit %d, stderr %q", name, code, errb)
		}
	}
	a, _, errb := newApp(sample, nil)
	a.Prompt = nil
	if code := a.Run([]string{"encrypt"}); code != 1 || !strings.Contains(errb.String(), PasswordEnv) {
		t.Errorf("no prompt: exit %d, %q", code, errb)
	}
}

func TestDelimiterAndSkipHeader(t *testing.T) {
	in := "id;name\n1;Alice\n"
	a, enc, _ := newApp(in, nil)
	if code := a.Run([]string{"encrypt", "-p", "pw", "-d", ";", "-skip-header"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(enc.String(), "id;name\n") || strings.Contains(enc.String(), "Alice") {
		t.Errorf("unexpected output %q", enc.String())
	}
	b, dec, _ := newApp(enc.String(), nil)
	if code := b.Run([]string{"decrypt", "-p", "pw", "-d", ";", "-skip-header"}); code != 0 || dec.String() != in {
		t.Errorf("exit %d, got %q", code, dec.String())
	}
}

func TestParseDelimiter(t *testing.T) {
	ok := map[string]rune{",": ',', ";": ';', "|": '|', "tab": '\t', "TAB": '\t', "\\t": '\t', "\t": '\t', "é": 'é'}
	for in, want := range ok {
		if got, err := parseDelimiter(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "ab", "\"", "\n", "\r"} {
		if _, err := parseDelimiter(in); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
}

func TestCommands(t *testing.T) {
	a, out, _ := newApp("", nil)
	if code := a.Run([]string{"version"}); code != 0 || strings.TrimSpace(out.String()) != "csvcrypt 1.2.3" {
		t.Errorf("version: %d %q", code, out)
	}
	for _, h := range []string{"help", "-h", "--help"} {
		a, out, _ = newApp("", nil)
		if code := a.Run([]string{h}); code != 0 || !strings.Contains(out.String(), "Usage:") {
			t.Errorf("%s: %d %q", h, code, out)
		}
	}
	a, _, errb := newApp("", nil)
	if code := a.Run(nil); code != 1 || !strings.Contains(errb.String(), "missing command") {
		t.Errorf("no args: %d %q", code, errb)
	}
	a, _, errb = newApp("", nil)
	if code := a.Run([]string{"bogus"}); code != 1 || !strings.Contains(errb.String(), "unknown command") {
		t.Errorf("bogus: %d %q", code, errb)
	}
}

func TestBadInvocations(t *testing.T) {
	cases := [][]string{
		{"encrypt", "-p", "pw", "extra"},
		{"encrypt", "-p", "pw", "-d", "xx"},
		{"encrypt", "-nope"},
		{"encrypt", "-p", "pw", "-i", filepath.Join(t.TempDir(), "missing.csv")},
		{"encrypt", "-p", "pw", "-o", filepath.Join(t.TempDir(), "no", "such", "dir.csv")},
	}
	for _, args := range cases {
		a, _, _ := newApp(sample, nil)
		if code := a.Run(args); code != 1 {
			t.Errorf("%v: exit %d, want 1", args, code)
		}
	}
}

func TestSubcommandHelp(t *testing.T) {
	a, _, _ := newApp("", nil)
	if code := a.Run([]string{"encrypt", "-h"}); code != 0 {
		t.Errorf("exit %d", code)
	}
}
