package api

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/madchristian/apns-relay/internal/store"
)

// AuthMiddleware validates the Bearer token against the key store.
func AuthMiddleware(s *store.Store, logger *slog.Logger, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			writeJSON(w, http.StatusUnauthorized, errorResponse("missing_authorization"))
			return
		}
		token := strings.TrimPrefix(auth, "Bearer ")

		key, err := s.LookupByPlaintext(token)
		if err != nil {
			logger.Error("key lookup failed", "error", err)
			writeJSON(w, http.StatusInternalServerError, errorResponse("internal_error"))
			return
		}
		if key == nil {
			writeJSON(w, http.StatusUnauthorized, errorResponse("invalid_api_key"))
			return
		}

		// Store key info in context via headers (simple approach)
		r.Header.Set("X-Gateway-ID", key.GatewayID)
		r.Header.Set("X-Rate-Limit", strings.TrimSpace(string(rune(key.RateLimit))))

		_ = s.TouchLastUsed(key.GatewayID)

		next(w, r)
	}
}

// IPRateLimiter limits requests per IP address.
type IPRateLimiter struct {
	mu       sync.Mutex
	limiters map[string]*rateLimiterEntry
	rate     rate.Limit
	burst    int
}

type rateLimiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

func NewIPRateLimiter(r rate.Limit, burst int) *IPRateLimiter {
	rl := &IPRateLimiter{
		limiters: make(map[string]*rateLimiterEntry),
		rate:     r,
		burst:    burst,
	}
	go rl.cleanup()
	return rl
}

func (rl *IPRateLimiter) Allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	entry, exists := rl.limiters[ip]
	if !exists {
		entry = &rateLimiterEntry{
			limiter:  rate.NewLimiter(rl.rate, rl.burst),
			lastSeen: time.Now(),
		}
		rl.limiters[ip] = entry
	}
	entry.lastSeen = time.Now()
	return entry.limiter.Allow()
}

func (rl *IPRateLimiter) cleanup() {
	for {
		time.Sleep(10 * time.Minute)
		rl.mu.Lock()
		for ip, entry := range rl.limiters {
			if time.Since(entry.lastSeen) > time.Hour {
				delete(rl.limiters, ip)
			}
		}
		rl.mu.Unlock()
	}
}

// RateLimitMiddleware applies per-IP rate limiting.
func RateLimitMiddleware(limiter *IPRateLimiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if !limiter.Allow(ip) {
			writeJSON(w, http.StatusTooManyRequests, errorResponse("rate_limit_exceeded"))
			return
		}
		next(w, r)
	}
}

// KeyRateLimiter limits requests per API key.
type KeyRateLimiter struct {
	mu       sync.Mutex
	limiters map[string]*rateLimiterEntry
}

func NewKeyRateLimiter() *KeyRateLimiter {
	krl := &KeyRateLimiter{
		limiters: make(map[string]*rateLimiterEntry),
	}
	go krl.cleanup()
	return krl
}

func (krl *KeyRateLimiter) Allow(gatewayID string, perMinute int) bool {
	krl.mu.Lock()
	defer krl.mu.Unlock()

	entry, exists := krl.limiters[gatewayID]
	if !exists {
		r := rate.Limit(float64(perMinute) / 60.0)
		entry = &rateLimiterEntry{
			limiter:  rate.NewLimiter(r, perMinute),
			lastSeen: time.Now(),
		}
		krl.limiters[gatewayID] = entry
	}
	entry.lastSeen = time.Now()
	return entry.limiter.Allow()
}

func (krl *KeyRateLimiter) cleanup() {
	for {
		time.Sleep(10 * time.Minute)
		krl.mu.Lock()
		for id, entry := range krl.limiters {
			if time.Since(entry.lastSeen) > time.Hour {
				delete(krl.limiters, id)
			}
		}
		krl.mu.Unlock()
	}
}

func clientIP(r *http.Request) string {
	// Trust X-Forwarded-For from Traefik
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.SplitN(xff, ",", 2)
		return strings.TrimSpace(parts[0])
	}
	if xri := r.Header.Get("X-Real-Ip"); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
