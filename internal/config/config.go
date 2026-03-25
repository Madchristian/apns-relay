package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	APNSKeyID        string
	APNSTeamID       string
	APNSKeyPath      string
	ListenAddr       string
	LogLevel         string
	DefaultRateLimit int
	RegisterRateLimit int
	DBPath           string
	StaticKeysPath   string
	AllowedTopics    []string
}

type StaticKeysFile struct {
	StaticKeys []StaticKey `yaml:"static_keys"`
}

type StaticKey struct {
	ID        string `yaml:"id"`
	KeyHash   string `yaml:"key_hash"`
	RateLimit int    `yaml:"rate_limit"`
}

func Load() (*Config, error) {
	cfg := &Config{
		APNSKeyID:         envOrDefault("APNS_KEY_ID", ""),
		APNSTeamID:        envOrDefault("APNS_TEAM_ID", ""),
		APNSKeyPath:       envOrDefault("APNS_KEY_PATH", "/secrets/apns/AuthKey.p8"),
		ListenAddr:        envOrDefault("LISTEN_ADDR", ":8443"),
		LogLevel:          envOrDefault("LOG_LEVEL", "info"),
		DefaultRateLimit:  envOrDefaultInt("DEFAULT_RATE_LIMIT", 60),
		RegisterRateLimit: envOrDefaultInt("REGISTER_RATE_LIMIT", 5),
		DBPath:            envOrDefault("DB_PATH", "/data/relay.db"),
		StaticKeysPath:    envOrDefault("STATIC_KEYS_PATH", ""),
		AllowedTopics:     strings.Split(envOrDefault("ALLOWED_TOPICS", "de.cstrube.christiansklaue"), ","),
	}

	if cfg.APNSKeyID == "" {
		return nil, fmt.Errorf("APNS_KEY_ID is required")
	}
	if cfg.APNSTeamID == "" {
		return nil, fmt.Errorf("APNS_TEAM_ID is required")
	}

	return cfg, nil
}

func (c *Config) IsTopicAllowed(topic string) bool {
	for _, t := range c.AllowedTopics {
		if strings.TrimSpace(t) == topic {
			return true
		}
	}
	return false
}

func (c *Config) LoadStaticKeys() ([]StaticKey, error) {
	if c.StaticKeysPath == "" {
		return nil, nil
	}

	data, err := os.ReadFile(c.StaticKeysPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read static keys: %w", err)
	}

	var f StaticKeysFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse static keys: %w", err)
	}

	return f.StaticKeys, nil
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envOrDefaultInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
