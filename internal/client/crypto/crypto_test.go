package crypto_test

import (
	"bytes"
	"testing"

	"github.com/Bekw/gophkeeper/internal/client/crypto"
)

func TestEncryptDecryptRoundtrip(t *testing.T) {
	t.Parallel()

	plaintext := []byte("super secret data 🔐")
	password := "correct-horse-battery-staple"

	blob, err := crypto.Encrypt(plaintext, password)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	got, err := crypto.Decrypt(blob, password)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(plaintext, got) {
		t.Errorf("roundtrip mismatch: want %q, got %q", plaintext, got)
	}
}

func TestEncryptProducesUniqueCiphertexts(t *testing.T) {
	t.Parallel()

	plaintext := []byte("same plaintext")
	password := "same password"

	blob1, err := crypto.Encrypt(plaintext, password)
	if err != nil {
		t.Fatal(err)
	}
	blob2, err := crypto.Encrypt(plaintext, password)
	if err != nil {
		t.Fatal(err)
	}

	// Random salt and nonce mean identical plaintexts produce different ciphertexts.
	if bytes.Equal(blob1, blob2) {
		t.Error("two encryptions of the same plaintext produced identical ciphertext (salt/nonce not random)")
	}
}

func TestDecryptWrongPassword(t *testing.T) {
	t.Parallel()

	blob, err := crypto.Encrypt([]byte("secret"), "correct")
	if err != nil {
		t.Fatal(err)
	}

	_, err = crypto.Decrypt(blob, "wrong")
	if err == nil {
		t.Fatal("expected error with wrong password, got nil")
	}
}

func TestDecryptTamperedData(t *testing.T) {
	t.Parallel()

	blob, err := crypto.Encrypt([]byte("secret"), "password")
	if err != nil {
		t.Fatal(err)
	}

	// Flip a byte in the ciphertext portion (after magic+salt+nonce = 4+16+12 = 32 bytes).
	if len(blob) > 32 {
		blob[32] ^= 0xFF
	}

	_, err = crypto.Decrypt(blob, "password")
	if err == nil {
		t.Fatal("expected error with tampered ciphertext, got nil")
	}
}

func TestDecryptTooShort(t *testing.T) {
	t.Parallel()

	_, err := crypto.Decrypt([]byte("short"), "password")
	if err == nil {
		t.Fatal("expected error for too-short blob, got nil")
	}
}

func TestDecryptBadMagic(t *testing.T) {
	t.Parallel()

	blob, err := crypto.Encrypt([]byte("hello"), "pass")
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt magic header.
	blob[0] = 0x00
	blob[1] = 0xFF

	_, err = crypto.Decrypt(blob, "pass")
	if err == nil {
		t.Fatal("expected error for bad magic, got nil")
	}
}

func TestEncryptEmptyPlaintext(t *testing.T) {
	t.Parallel()

	blob, err := crypto.Encrypt([]byte{}, "password")
	if err != nil {
		t.Fatalf("Encrypt empty: %v", err)
	}

	got, err := crypto.Decrypt(blob, "password")
	if err != nil {
		t.Fatalf("Decrypt empty: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected empty plaintext, got %d bytes", len(got))
	}
}

func TestEncryptLargePayload(t *testing.T) {
	t.Parallel()

	// 1 MB payload.
	plaintext := bytes.Repeat([]byte("A"), 1<<20)
	blob, err := crypto.Encrypt(plaintext, "password")
	if err != nil {
		t.Fatal(err)
	}
	got, err := crypto.Decrypt(blob, "password")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintext, got) {
		t.Error("large payload roundtrip failed")
	}
}
