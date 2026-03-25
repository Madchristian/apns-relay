package crypto

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// VerifySignature verifies an Ed25519 signature over the given message.
// The publicKey is expected as a base64url-encoded string.
func VerifySignature(publicKeyB64URL, signatureB64URL string, message []byte) error {
	pubKeyBytes, err := base64.RawURLEncoding.DecodeString(publicKeyB64URL)
	if err != nil {
		return fmt.Errorf("decode public key: %w", err)
	}

	if len(pubKeyBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key size: %d", len(pubKeyBytes))
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(signatureB64URL)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}

	if !ed25519.Verify(ed25519.PublicKey(pubKeyBytes), message, sigBytes) {
		return fmt.Errorf("signature verification failed")
	}

	return nil
}
