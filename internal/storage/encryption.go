package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

const (
	nonceSize   = 12
	authTagSize = 16
)

var (
	wrongNonceSizeErr   = errors.New("invalid nonce size, expecting size of 12 bytes")
	wrongAuthTagSizeErr = errors.New("invalid auth tag size, expecting size of 16 bytes")
)

type EncryptedPayload struct {
	Nonce      []byte
	AuthTag    []byte
	Ciphertext []byte
}

func Encrypt(plaintext []byte, key [32]byte) (EncryptedPayload, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("error generating AES-GCM cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("error generating GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedPayload{}, fmt.Errorf("error generating random nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	tagSize := gcm.Overhead()
	splitIdx := len(sealed) - tagSize
	return EncryptedPayload{
		Nonce:      nonce,
		AuthTag:    sealed[splitIdx:],
		Ciphertext: sealed[:splitIdx],
	}, nil
}

func Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error) {
	if len(payload.Nonce) != nonceSize {
		return nil, wrongNonceSizeErr
	}
	if len(payload.AuthTag) != authTagSize {
		return nil, wrongAuthTagSizeErr
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("error generating AES-GCM cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("error generating GCM: %w", err)
	}

	sealed := make([]byte, 0, len(payload.Ciphertext)+len(payload.AuthTag))
	sealed = append(sealed, payload.Ciphertext...)
	sealed = append(sealed, payload.AuthTag...)
	plaintext, err := gcm.Open(nil, payload.Nonce, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("error decryping payload: %w", err)
	}
	return plaintext, nil
}
