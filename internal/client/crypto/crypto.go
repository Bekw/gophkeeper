// Package crypto provides AES-256-GCM encryption and decryption for the GophKeeper client.
//
// The master key is derived from the user's password using PBKDF2-SHA256 with a
// random 16-byte salt stored alongside the ciphertext.
//
// Ciphertext wire format (all fields concatenated):
//
//	[4 bytes magic][16 bytes salt][12 bytes nonce][N bytes AES-GCM ciphertext]
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/pbkdf2"
)

// magic is a 4-byte prefix written to every ciphertext blob so that
// GophKeeper can detect its own encrypted payloads.
var magic = [4]byte{'G', 'K', 'P', '1'}

const (
	saltLen  = 16
	nonceLen = 12
	keyLen   = 32 // AES-256
	iter     = 100_000
)

// ErrDecrypt is returned when decryption fails, typically due to a wrong password
// or a tampered ciphertext.
var ErrDecrypt = errors.New("crypto: decryption failed (wrong password or corrupted data)")

// Encrypt encrypts plaintext using AES-256-GCM with a key derived from password.
// A fresh random salt and nonce are generated for every call.
func Encrypt(plaintext []byte, password string) ([]byte, error) {
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("crypto: generate salt: %w", err)
	}

	key := deriveKey(password, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: new cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: new gcm: %w", err)
	}

	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	// Assemble the output blob: magic + salt + nonce + ciphertext.
	out := make([]byte, 4+saltLen+nonceLen+len(ciphertext))
	copy(out[0:4], magic[:])
	copy(out[4:4+saltLen], salt)
	copy(out[4+saltLen:4+saltLen+nonceLen], nonce)
	copy(out[4+saltLen+nonceLen:], ciphertext)

	return out, nil
}

// Decrypt reverses Encrypt. It returns ErrDecrypt for any authentication failure.
func Decrypt(blob []byte, password string) ([]byte, error) {
	minLen := 4 + saltLen + nonceLen + 16 // 16 = GCM tag size
	if len(blob) < minLen {
		return nil, ErrDecrypt
	}

	// Verify magic header.
	if binary.BigEndian.Uint32(blob[:4]) != binary.BigEndian.Uint32(magic[:]) {
		return nil, ErrDecrypt
	}

	salt := blob[4 : 4+saltLen]
	nonce := blob[4+saltLen : 4+saltLen+nonceLen]
	ciphertext := blob[4+saltLen+nonceLen:]

	key := deriveKey(password, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: new cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: new gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrDecrypt
	}

	return plaintext, nil
}

// deriveKey runs PBKDF2-SHA256 to produce a 32-byte AES key from a password and salt.
func deriveKey(password string, salt []byte) []byte {
	return pbkdf2.Key([]byte(password), salt, iter, keyLen, sha256.New)
}
