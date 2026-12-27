package csvcrypt

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/yanislavm/csv-data-encryption/internal/crypt"
)

const sample = "id,name,note\n1,Alice,\"hello, world\"\n2,Bob,\"line1\nline2\"\n3,,\n"

func TestRoundTrip(t *testing.T) {
	for _, opts := range []Options{{}, {Delimiter: ';'}, {Delimiter: '\t'}, {SkipHeader: true}} {
		in := sample
		if opts.Delimiter != 0 && opts.Delimiter != ',' {
			in = convertDelim(t, sample, opts.Delimiter)
		}
		var enc, dec bytes.Buffer
		if err := Encrypt(strings.NewReader(in), &enc, "pw", opts); err != nil {
			t.Fatalf("%+v encrypt: %v", opts, err)
		}
		if enc.String() == in {
			t.Errorf("%+v: output not encrypted", opts)
		}
		if strings.Contains(enc.String(), "Alice") {
			t.Errorf("%+v: plaintext leaked", opts)
		}
		if err := Decrypt(&enc, &dec, "pw", opts); err != nil {
			t.Fatalf("%+v decrypt: %v", opts, err)
		}
		if dec.String() != in {
			t.Errorf("%+v: round trip mismatch:\n got %q\nwant %q", opts, dec.String(), in)
		}
	}
}

func convertDelim(t *testing.T, s string, d rune) string {
	t.Helper()
	// sample only has commas inside the quoted value; rebuild explicitly.
	return strings.Join([]string{"id" + string(d) + "name" + string(d) + "note",
		"1" + string(d) + "Alice" + string(d) + "hello, world",
		"2" + string(d) + "Bob" + string(d) + "\"line1\nline2\"",
		"3" + string(d) + string(d), ""}, "\n")
}

func TestStructurePreserved(t *testing.T) {
	var enc bytes.Buffer
	if err := Encrypt(strings.NewReader(sample), &enc, "pw", Options{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(enc.String()), "\n")
	if len(lines) != 4 { // encrypted values never contain line breaks
		t.Fatalf("got %d lines: %q", len(lines), enc.String())
	}
	if n := strings.Count(lines[0], ","); n != 2 {
		t.Errorf("header has %d separators, want 2", n)
	}
}

func TestSkipHeader(t *testing.T) {
	var enc bytes.Buffer
	if err := Encrypt(strings.NewReader(sample), &enc, "pw", Options{SkipHeader: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc.String(), "id,name,note\n") {
		t.Errorf("header was modified: %q", enc.String())
	}
	if strings.Contains(enc.String(), "Alice") {
		t.Error("data row not encrypted")
	}
}

func TestRaggedRows(t *testing.T) {
	in := "a,b,c\n1,2\n3,4,5,6\n"
	var enc, dec bytes.Buffer
	if err := Encrypt(strings.NewReader(in), &enc, "pw", Options{}); err != nil {
		t.Fatal(err)
	}
	if err := Decrypt(&enc, &dec, "pw", Options{}); err != nil {
		t.Fatal(err)
	}
	if dec.String() != in {
		t.Errorf("got %q want %q", dec.String(), in)
	}
}

func TestEmptyInput(t *testing.T) {
	var out bytes.Buffer
	if err := Encrypt(strings.NewReader(""), &out, "pw", Options{}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Errorf("expected empty output, got %q", out.String())
	}
}

func TestWrongPassword(t *testing.T) {
	var enc, dec bytes.Buffer
	if err := Encrypt(strings.NewReader(sample), &enc, "right", Options{}); err != nil {
		t.Fatal(err)
	}
	err := Decrypt(&enc, &dec, "wrong", Options{})
	if !errors.Is(err, crypt.ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
	if !strings.Contains(err.Error(), "row 1, column 1") {
		t.Errorf("error lacks position: %v", err)
	}
}

func TestDecryptPlainData(t *testing.T) {
	if err := Decrypt(strings.NewReader(sample), &bytes.Buffer{}, "pw", Options{}); err == nil {
		t.Error("expected error decrypting unencrypted csv")
	}
}

func TestMalformedCSV(t *testing.T) {
	err := Encrypt(strings.NewReader("a,\"unterminated\n"), &bytes.Buffer{}, "pw", Options{})
	if err == nil {
		t.Error("expected error")
	}
}

func TestEmptyPassword(t *testing.T) {
	if err := Encrypt(strings.NewReader(sample), &bytes.Buffer{}, "", Options{}); err == nil {
		t.Error("encrypt: expected error")
	}
	if err := Decrypt(strings.NewReader(sample), &bytes.Buffer{}, "", Options{}); err == nil {
		t.Error("decrypt: expected error")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteError(t *testing.T) {
	if err := Encrypt(strings.NewReader(sample), failWriter{}, "pw", Options{}); err == nil {
		t.Error("expected write error")
	}
}

func TestTransformError(t *testing.T) {
	boom := errors.New("boom")
	err := Process(strings.NewReader("a,b\n"), &bytes.Buffer{}, Options{}, func(string) (string, error) { return "", boom })
	if !errors.Is(err, boom) {
		t.Errorf("got %v", err)
	}
}
