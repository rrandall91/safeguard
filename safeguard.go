package safeguard

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"sync"
)

var (
	// ErrEncryptionKeyEmpty is returned when the EncryptionKey is empty.
	ErrEncryptionKeyEmpty = Error("encryption key is empty")
	// ErrInvalidEncryptionKey is returned when the EncryptionKey is invalid.
	ErrInvalidEncryptionKey = Error("invalid encryption key")
)

type Safeguard struct {
	*Config

	// the AES-GCM cipher is derived from the key once and cached, rather than
	// being rebuilt on every Encrypt/Decrypt call. cipher.AEAD is safe for
	// concurrent use, so a single Safeguard can be shared across goroutines.
	once    sync.Once
	gcm     cipher.AEAD
	initErr error
}

// Returns a new Safeguard.
func New(c *Config) *Safeguard {
	return &Safeguard{
		Config: c,
	}
}

// aead lazily builds (and caches) the AES-GCM cipher from the configured key.
// Validation and key-schedule setup therefore happen at most once per
// Safeguard, not once per call.
func (s *Safeguard) aead() (cipher.AEAD, error) {
	s.once.Do(func() {
		if s.initErr = s.Config.Validate(); s.initErr != nil {
			return
		}

		block, err := aes.NewCipher([]byte(s.Config.EncryptionKey))
		if err != nil {
			s.initErr = err
			return
		}

		s.gcm, s.initErr = cipher.NewGCM(block)
	})

	return s.gcm, s.initErr
}

// Hash returns a SHA256 hash of the given plaintext.
func (s *Safeguard) Hash(plaintext string) (hash string, err error) {
	h := sha256.New()

	_, err = h.Write([]byte(plaintext))
	if err != nil {
		return
	}

	hash = fmt.Sprintf("%x", h.Sum(nil))

	return
}

// Encrypt returns a base64 encoded AES-GCM ciphertext or an error.
func (s *Safeguard) Encrypt(plaintext string) (ciphertext string, err error) {
	gcm, err := s.aead()
	if err != nil {
		return
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return
	}

	ciphertextbyte := gcm.Seal(nonce, nonce, []byte(plaintext), nil)

	ciphertext = base64.StdEncoding.EncodeToString(ciphertextbyte)

	return
}

func (s *Safeguard) EncryptWithNonce(plaintext string, nonce string) (ciphertext string, err error) {
	gcm, err := s.aead()
	if err != nil {
		return
	}

	nonceByte := make([]byte, gcm.NonceSize())
	str, err := base64.StdEncoding.DecodeString(nonce)
	if _, err = io.ReadFull(bytes.NewReader(bytes.Repeat(str, gcm.NonceSize())), nonceByte); err != nil {
		return
	}

	ciphertextbyte := gcm.Seal(nonceByte, nonceByte, []byte(plaintext), nil)

	ciphertext = base64.StdEncoding.EncodeToString(ciphertextbyte)

	return
}

// EncryptString returns a base64 encoded AES-GCM ciphertext.
func (s *Safeguard) EncryptString(plaintext string) (ciphertext string) {
	str, err := s.Encrypt(plaintext)
	if err != nil {
		return
	}

	return str
}

// EncryptStringWithNonce returns a base64 encoded AES-GCM ciphertext with the given nonce.
func (s *Safeguard) EncryptStringWithNonce(plaintext string, nonce string) (ciphertext string) {
	str, err := s.EncryptWithNonce(plaintext, nonce)
	if err != nil {
		return
	}

	return str
}

// Decrypt returns the plaintext of the given base64 encoded AES-GCM ciphertext or an error.
func (s *Safeguard) Decrypt(ciphertext string) (plaintext string, err error) {
	gcm, err := s.aead()
	if err != nil {
		return
	}

	ciphertextbyte, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return
	}

	nonce := ciphertextbyte[:gcm.NonceSize()]
	plaintextbyte, err := gcm.Open(nil, nonce, ciphertextbyte[gcm.NonceSize():], nil)
	if err != nil {
		return
	}

	plaintext = string(plaintextbyte)

	return
}

// DecryptString returns the plaintext of the given base64 encoded AES-GCM ciphertext.
func (s *Safeguard) DecryptString(ciphertext string) (plaintext string) {
	str, err := s.Decrypt(ciphertext)
	if err != nil {
		return
	}

	return str
}
