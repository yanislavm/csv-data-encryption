// Package crypt encrypts and decrypts individual string values with a
// password. Every encrypted value is self contained, so values can be
// decrypted independently of each other.
//
// Value format (base64 encoded): version(1) | salt(16) | nonce(12) | ciphertext+tag.
// The key is derived with Argon2id (RFC 9106) and the value is sealed with
// XChaCha20-Poly1305, whose 192-bit random nonces are safe to use for any
// number of values under one key.
// Version and salt are authenticated as additional data.
package crypt

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	version   byte = 1
	saltSize       = 16
	keySize        = chacha20poly1305.KeySize
	nonceSize      = chacha20poly1305.NonceSizeX

	// RFC 9106 second recommended option for memory constrained environments.
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
)

// ErrDecrypt is returned when a value cannot be decrypted, which usually means
// a wrong password or corrupted data.
var ErrDecrypt = errors.New("decryption failed: wrong password or corrupted data")

func newAEAD(password string, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, keySize)
	return chacha20poly1305.NewX(key)
}

// Encryptor encrypts values with a key derived once from a password and a
// random salt.
type Encryptor struct {
	aead cipher.AEAD
	salt []byte
}

// NewEncryptor derives a key from password using a fresh random salt.
func NewEncryptor(password string) (*Encryptor, error) {
	if password == "" {
		return nil, errors.New("password must not be empty")
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generating salt: %w", err)
	}
	aead, err := newAEAD(password, salt)
	if err != nil {
		return nil, err
	}
	return &Encryptor{aead: aead, salt: salt}, nil
}

// Encrypt encrypts a single value. The result differs on every call.
func (e *Encryptor) Encrypt(plain string) (string, error) {
	out := make([]byte, 0, 1+saltSize+nonceSize+len(plain)+e.aead.Overhead())
	out = append(out, version)
	out = append(out, e.salt...)
	header := append([]byte(nil), out...)

	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generating nonce: %w", err)
	}
	out = append(out, nonce...)
	out = e.aead.Seal(out, nonce, []byte(plain), header)
	return base64.StdEncoding.EncodeToString(out), nil
}

// Decryptor decrypts values produced by an Encryptor. Derived keys are cached
// per salt, so a file encrypted in one run only pays the key derivation once.
type Decryptor struct {
	password string
	aeads    map[string]cipher.AEAD
}

// NewDecryptor returns a Decryptor for password.
func NewDecryptor(password string) (*Decryptor, error) {
	if password == "" {
		return nil, errors.New("password must not be empty")
	}
	return &Decryptor{password: password, aeads: map[string]cipher.AEAD{}}, nil
}

// Decrypt decrypts a single value.
func (d *Decryptor) Decrypt(encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("value is not valid base64: %w", err)
	}
	if len(raw) < 1+saltSize+nonceSize {
		return "", errors.New("value is too short to be encrypted data")
	}
	if raw[0] != version {
		return "", fmt.Errorf("unsupported format version %d", raw[0])
	}
	header := raw[:1+saltSize]
	salt := raw[1 : 1+saltSize]
	nonce := raw[1+saltSize : 1+saltSize+nonceSize]
	body := raw[1+saltSize+nonceSize:]

	aead, ok := d.aeads[string(salt)]
	if !ok {
		aead, err = newAEAD(d.password, salt)
		if err != nil {
			return "", err
		}
		d.aeads[string(salt)] = aead
	}
	plain, err := aead.Open(nil, nonce, body, header)
	if err != nil {
		return "", ErrDecrypt
	}
	return string(plain), nil
}
