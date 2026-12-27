// Package csvcrypt applies a transformation to every value of a CSV stream.
package csvcrypt

import (
	"encoding/csv"
	"fmt"
	"io"

	"github.com/yanislavm/csv-data-encryption/internal/crypt"
)

// Options controls how a CSV stream is processed.
type Options struct {
	// Delimiter separates values. Defaults to a comma.
	Delimiter rune
	// SkipHeader leaves the first record untouched.
	SkipHeader bool
}

// Transform converts one value.
type Transform func(string) (string, error)

// Process reads CSV records from r, passes every value through fn and writes
// the resulting records to w.
func Process(r io.Reader, w io.Writer, opts Options, fn Transform) error {
	delim := opts.Delimiter
	if delim == 0 {
		delim = ','
	}
	cr := csv.NewReader(r)
	cr.Comma = delim
	cr.FieldsPerRecord = -1 // allow ragged rows
	cw := csv.NewWriter(w)
	cw.Comma = delim

	for row := 1; ; row++ {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading csv: %w", err)
		}
		if !(opts.SkipHeader && row == 1) {
			for col, v := range rec {
				if rec[col], err = fn(v); err != nil {
					return fmt.Errorf("row %d, column %d: %w", row, col+1, err)
				}
			}
		}
		if err := cw.Write(rec); err != nil {
			return fmt.Errorf("writing csv: %w", err)
		}
	}
	cw.Flush()
	return cw.Error()
}

// Encrypt encrypts every value of the CSV in r and writes the result to w.
func Encrypt(r io.Reader, w io.Writer, password string, opts Options) error {
	enc, err := crypt.NewEncryptor(password)
	if err != nil {
		return err
	}
	return Process(r, w, opts, enc.Encrypt)
}

// Decrypt decrypts every value of the CSV in r and writes the result to w.
func Decrypt(r io.Reader, w io.Writer, password string, opts Options) error {
	dec, err := crypt.NewDecryptor(password)
	if err != nil {
		return err
	}
	return Process(r, w, opts, dec.Decrypt)
}
