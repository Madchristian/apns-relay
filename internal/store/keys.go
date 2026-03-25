package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

type APIKey struct {
	GatewayID  string
	KeyHash    string
	DeviceID   string
	Topic      string
	RateLimit  int
	CreatedAt  string
	LastUsedAt *string
	Revoked    bool
}

// CreateKey generates a new API key for a gateway. If the gateway already has
// a non-revoked key, returns the existing key hash and an empty plaintext
// (idempotent registration — caller gets ok=true but cannot recover the key).
func (s *Store) CreateKey(gatewayID, deviceID, topic string, rateLimit int) (plaintext string, key *APIKey, err error) {
	// Check for existing non-revoked key (idempotent)
	existing, err := s.GetKeyByGateway(gatewayID)
	if err != nil {
		return "", nil, err
	}
	if existing != nil && !existing.Revoked {
		// Idempotent: return existing key info but not the plaintext
		return "", existing, nil
	}

	// Generate new key: rl_<32 bytes hex>
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("generate key: %w", err)
	}
	plaintext = "rl_" + hex.EncodeToString(raw)

	hash := sha256.Sum256([]byte(plaintext))
	keyHash := "sha256:" + hex.EncodeToString(hash[:])

	now := time.Now().UTC().Format(time.RFC3339)

	_, err = s.db.Exec(`
		INSERT INTO api_keys (gateway_id, key_hash, device_id, topic, rate_limit, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(gateway_id) DO UPDATE SET
			key_hash = excluded.key_hash,
			device_id = excluded.device_id,
			rate_limit = excluded.rate_limit,
			created_at = excluded.created_at,
			revoked = 0
	`, gatewayID, keyHash, deviceID, topic, rateLimit, now)
	if err != nil {
		return "", nil, fmt.Errorf("insert key: %w", err)
	}

	key = &APIKey{
		GatewayID: gatewayID,
		KeyHash:   keyHash,
		DeviceID:  deviceID,
		Topic:     topic,
		RateLimit: rateLimit,
		CreatedAt: now,
	}

	return plaintext, key, nil
}

// LookupByHash finds a non-revoked key by its SHA-256 hash.
func (s *Store) LookupByHash(keyHash string) (*APIKey, error) {
	var k APIKey
	var lastUsed sql.NullString
	err := s.db.QueryRow(`
		SELECT gateway_id, key_hash, device_id, topic, rate_limit, created_at, last_used_at, revoked
		FROM api_keys WHERE key_hash = ? AND revoked = 0
	`, keyHash).Scan(&k.GatewayID, &k.KeyHash, &k.DeviceID, &k.Topic, &k.RateLimit, &k.CreatedAt, &lastUsed, &k.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if lastUsed.Valid {
		k.LastUsedAt = &lastUsed.String
	}
	return &k, nil
}

// LookupByPlaintext hashes the plaintext key and looks it up.
func (s *Store) LookupByPlaintext(plaintext string) (*APIKey, error) {
	hash := sha256.Sum256([]byte(plaintext))
	keyHash := "sha256:" + hex.EncodeToString(hash[:])
	return s.LookupByHash(keyHash)
}

// TouchLastUsed updates the last_used_at timestamp.
func (s *Store) TouchLastUsed(gatewayID string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`UPDATE api_keys SET last_used_at = ? WHERE gateway_id = ?`, now, gatewayID)
	return err
}

// Revoke marks a key as revoked.
func (s *Store) Revoke(gatewayID string) error {
	result, err := s.db.Exec(`UPDATE api_keys SET revoked = 1 WHERE gateway_id = ? AND revoked = 0`, gatewayID)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return fmt.Errorf("key not found or already revoked")
	}
	return nil
}

// GetKeyByGateway retrieves the key entry for a gateway (including revoked).
func (s *Store) GetKeyByGateway(gatewayID string) (*APIKey, error) {
	var k APIKey
	var lastUsed sql.NullString
	err := s.db.QueryRow(`
		SELECT gateway_id, key_hash, device_id, topic, rate_limit, created_at, last_used_at, revoked
		FROM api_keys WHERE gateway_id = ?
	`, gatewayID).Scan(&k.GatewayID, &k.KeyHash, &k.DeviceID, &k.Topic, &k.RateLimit, &k.CreatedAt, &lastUsed, &k.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if lastUsed.Valid {
		k.LastUsedAt = &lastUsed.String
	}
	return &k, nil
}

// MergeStaticKey inserts a static key if it doesn't already exist.
func (s *Store) MergeStaticKey(gatewayID, keyHash string, rateLimit int) error {
	_, err := s.db.Exec(`
		INSERT INTO api_keys (gateway_id, key_hash, device_id, topic, rate_limit)
		VALUES (?, ?, 'static', 'de.cstrube.christiansklaue', ?)
		ON CONFLICT(gateway_id) DO NOTHING
	`, gatewayID, keyHash, rateLimit)
	return err
}

// HashPlaintext returns the sha256 hash in the stored format.
func HashPlaintext(plaintext string) string {
	hash := sha256.Sum256([]byte(plaintext))
	return "sha256:" + hex.EncodeToString(hash[:])
}
