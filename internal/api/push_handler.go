package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"

	"github.com/madchristian/apns-relay/internal/apns"
	"github.com/madchristian/apns-relay/internal/config"
)

var deviceTokenRegex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

type PushHandler struct {
	client     *apns.Client
	cfg        *config.Config
	keyLimiter *KeyRateLimiter
	logger     *slog.Logger
}

func NewPushHandler(client *apns.Client, cfg *config.Config, keyLimiter *KeyRateLimiter, logger *slog.Logger) *PushHandler {
	return &PushHandler{
		client:     client,
		cfg:        cfg,
		keyLimiter: keyLimiter,
		logger:     logger,
	}
}

func (h *PushHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse("method_not_allowed"))
		return
	}

	gatewayID := r.Header.Get("X-Gateway-ID")
	rateLimitStr := r.Header.Get("X-Rate-Limit")
	rateLimit := h.cfg.DefaultRateLimit
	if n, err := strconv.Atoi(rateLimitStr); err == nil && n > 0 {
		rateLimit = n
	}

	if !h.keyLimiter.Allow(gatewayID, rateLimit) {
		writeJSON(w, http.StatusTooManyRequests, errorResponse("rate_limit_exceeded"))
		return
	}

	var req apns.PushRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse("invalid_json"))
		return
	}

	// Validate device token
	if !deviceTokenRegex.MatchString(req.DeviceToken) {
		writeJSON(w, http.StatusBadRequest, errorResponse("invalid_device_token"))
		return
	}

	// Validate topic
	if !h.cfg.IsTopicAllowed(req.Topic) {
		writeJSON(w, http.StatusForbidden, errorResponse("invalid_topic"))
		return
	}

	// Validate environment
	if req.Environment != "sandbox" && req.Environment != "production" {
		writeJSON(w, http.StatusBadRequest, errorResponse("invalid_environment"))
		return
	}

	// Validate payload size (APNS limit: 4096 bytes)
	if len(req.Payload) > 4096 {
		writeJSON(w, http.StatusBadRequest, errorResponse("payload_too_large"))
		return
	}

	h.logger.Info("push request",
		"gateway_id", gatewayID,
		"device_token", req.DeviceToken[:16]+"...",
		"topic", req.Topic,
		"environment", req.Environment,
	)

	resp, err := h.client.Send(&req)
	if err != nil {
		h.logger.Error("APNS send failed", "error", err, "gateway_id", gatewayID)
		writeJSON(w, http.StatusBadGateway, errorResponse("apns_send_failed"))
		return
	}

	if resp.OK {
		writeJSON(w, http.StatusOK, resp)
	} else {
		writeJSON(w, resp.Status, resp)
	}
}
