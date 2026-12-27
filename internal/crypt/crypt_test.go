package crypt

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	enc, err := NewEncryptor("secret")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewDecryptor("secret")
	if err != nil {
		t.Fatal(err)
	}
	values := []string{"", "hello", "with,comma", "multi\nline", "ünïcödé ✓", strings.Repeat("x", 10000)}
	for _, v := range values {
		c, err := enc.Encrypt(v)
		if err != nil {
			t.Fatalf("encrypt %q: %v", v, err)
		}
		if v != "" && strings.Contains(c, v) {
			t.Errorf("ciphertext leaks plaintext %q", v)
		}
		got, err := dec.Decrypt(c)
		if err != nil {
			t.Fatalf("decrypt %q: %v", v, err)
		}
		if got != v {
			t.Errorf("got %q, want %q", got, v)
		}
	}
}

func TestEncryptIsRandomised(t *testing.T) {
	enc, _ := NewEncryptor("secret")
	a, _ := enc.Encrypt("same")
	b, _ := enc.Encrypt("same")
	if a == b {
		t.Error("two encryptions of the same value are identical")
	}
}

func TestDifferentEncryptorsDecryptWithSamePassword(t *testing.T) {
	e1, _ := NewEncryptor("pw")
	e2, _ := NewEncryptor("pw")
	c1, _ := e1.Encrypt("one")
	c2, _ := e2.Encrypt("two")
	dec, _ := NewDecryptor("pw")
	if got, err := dec.Decrypt(c1); err != nil || got != "one" {
		t.Errorf("c1: %q, %v", got, err)
	}
	if got, err := dec.Decrypt(c2); err != nil || got != "two" {
		t.Errorf("c2: %q, %v", got, err)
	}
}

func TestWrongPassword(t *testing.T) {
	enc, _ := NewEncryptor("right")
	c, _ := enc.Encrypt("data")
	dec, _ := NewDecryptor("wrong")
	if _, err := dec.Decrypt(c); !errors.Is(err, ErrDecrypt) {
		t.Errorf("got %v, want ErrDecrypt", err)
	}
}

func TestTamperedData(t *testing.T) {
	enc, _ := NewEncryptor("pw")
	c, _ := enc.Encrypt("data")
	dec, _ := NewDecryptor("pw")
	raw, _ := base64.StdEncoding.DecodeString(c)
	for _, idx := range []int{1, 1 + saltSize, len(raw) - 1} { // salt, nonce, tag
		mod := append([]byte(nil), raw...)
		mod[idx] ^= 0xff
		if _, err := dec.Decrypt(base64.StdEncoding.EncodeToString(mod)); !errors.Is(err, ErrDecrypt) {
			t.Errorf("byte %d: got %v, want ErrDecrypt", idx, err)
		}
	}
}

func TestInvalidInput(t *testing.T) {
	dec, _ := NewDecryptor("pw")
	bad := base64.StdEncoding.EncodeToString(append([]byte{9}, make([]byte, 60)...))
	tests := map[string]string{
		"not base64":  "***",
		"too short":   base64.StdEncoding.EncodeToString([]byte("short")),
		"bad version": bad,
		"empty":       "",
	}
	for name, in := range tests {
		if _, err := dec.Decrypt(in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestEmptyPassword(t *testing.T) {
	if _, err := NewEncryptor(""); err == nil {
		t.Error("NewEncryptor: expected error")
	}
	if _, err := NewDecryptor(""); err == nil {
		t.Error("NewDecryptor: expected error")
	}
}
