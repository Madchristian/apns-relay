package apns

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"sync"
	"time"
)

type TokenProvider struct {
	keyID  string
	teamID string
	key    *ecdsa.PrivateKey

	mu         sync.RWMutex
	token      string
	issuedAt   time.Time
	refreshAge time.Duration
}

func NewTokenProvider(keyID, teamID, keyPath string) (*TokenProvider, error) {
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read p8 key: %w", err)
	}

	key, err := parseP8Key(keyData)
	if err != nil {
		return nil, fmt.Errorf("parse p8 key: %w", err)
	}

	return &TokenProvider{
		keyID:      keyID,
		teamID:     teamID,
		key:        key,
		refreshAge: 50 * time.Minute,
	}, nil
}

// Token returns a cached JWT or generates a new one if expired.
func (tp *TokenProvider) Token() (string, error) {
	tp.mu.RLock()
	if tp.token != "" && time.Since(tp.issuedAt) < tp.refreshAge {
		t := tp.token
		tp.mu.RUnlock()
		return t, nil
	}
	tp.mu.RUnlock()

	tp.mu.Lock()
	defer tp.mu.Unlock()

	// Double-check after acquiring write lock
	if tp.token != "" && time.Since(tp.issuedAt) < tp.refreshAge {
		return tp.token, nil
	}

	now := time.Now()
	token, err := tp.generateJWT(now)
	if err != nil {
		return "", err
	}

	tp.token = token
	tp.issuedAt = now
	return token, nil
}

func (tp *TokenProvider) generateJWT(now time.Time) (string, error) {
	header := map[string]string{
		"alg": "ES256",
		"kid": tp.keyID,
	}
	claims := map[string]interface{}{
		"iss": tp.teamID,
		"iat": now.Unix(),
	}

	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	signingInput := headerB64 + "." + claimsB64

	digest := sha256.Sum256([]byte(signingInput))

	r, s, err := ecdsa.Sign(rand.Reader, tp.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign JWT: %w", err)
	}

	// ES256: r and s as 32-byte big-endian, concatenated
	curveBits := tp.key.Curve.Params().BitSize
	keyBytes := curveBits / 8
	if curveBits%8 > 0 {
		keyBytes++
	}

	rBytes := r.Bytes()
	sBytes := s.Bytes()

	sig := make([]byte, 2*keyBytes)
	copy(sig[keyBytes-len(rBytes):keyBytes], rBytes)
	copy(sig[2*keyBytes-len(sBytes):], sBytes)

	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return signingInput + "." + sigB64, nil
}

func parseP8Key(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8: %w", err)
	}

	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not ECDSA")
	}

	return ecKey, nil
}
