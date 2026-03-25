package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/madchristian/apns-relay/internal/config"
	apnscrypto "github.com/madchristian/apns-relay/internal/crypto"
	"github.com/madchristian/apns-relay/internal/store"
)

type RegisterHandler struct {
	store  *store.Store
	cfg    *config.Config
	logger *slog.Logger
}

type registerRequest struct {
	DeviceToken string `json:"device_token"`
	Topic       string `json:"topic"`
	Environment string `json:"environment"`
	GatewayID   string `json:"gateway_id"`
	DeviceID    string `json:"device_id"`
	Signature   string `json:"signature"`
	PublicKey   string `json:"public_key"`
}

type registerResponse struct {
	OK        bool    `json:"ok"`
	APIKey    string  `json:"api_key,omitempty"`
	GatewayID string  `json:"gateway_id,omitempty"`
	RateLimit int     `json:"rate_limit,omitempty"`
	ExpiresAt *string `json:"expires_at"`
}

func NewRegisterHandler(s *store.Store, cfg *config.Config, logger *slog.Logger) *RegisterHandler {
	return &RegisterHandler{
		store:  s,
		cfg:    cfg,
		logger: logger,
	}
}

func (h *RegisterHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		h.handleRegister(w, r)
	case http.MethodDelete:
		h.handleRevoke(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse("method_not_allowed"))
	}
}

func (h *RegisterHandler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse("invalid_json"))
		return
	}

	// Validate device token format
	if !deviceTokenRegex.MatchString(req.DeviceToken) {
		writeJSON(w, http.StatusBadRequest, errorResponseWithStatus("invalid_device_token", 400))
		return
	}

	// Validate topic
	if !h.cfg.IsTopicAllowed(req.Topic) {
		writeJSON(w, http.StatusForbidden, errorResponseWithStatus("invalid_topic", 403))
		return
	}

	// Validate environment
	if req.Environment != "sandbox" && req.Environment != "production" {
		writeJSON(w, http.StatusBadRequest, errorResponse("invalid_environment"))
		return
	}

	// Validate required fields
	if req.GatewayID == "" || req.DeviceID == "" || req.PublicKey == "" || req.Signature == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse("missing_required_fields"))
		return
	}

	// Verify Ed25519 signature: the signature is over the JSON body without the "signature" field
	sigMessage := buildSignatureMessage(req)
	if err := apnscrypto.VerifySignature(req.PublicKey, req.Signature, sigMessage); err != nil {
		h.logger.Warn("signature verification failed",
			"gateway_id", req.GatewayID,
			"error", err,
		)
		writeJSON(w, http.StatusUnauthorized, errorResponseWithStatus("invalid_signature", 401))
		return
	}

	h.logger.Info("register request",
		"gateway_id", req.GatewayID,
		"device_id", req.DeviceID,
		"device_token", req.DeviceToken[:16]+"...",
	)

	plaintext, key, err := h.store.CreateKey(req.GatewayID, req.DeviceID, req.Topic, h.cfg.DefaultRateLimit)
	if err != nil {
		h.logger.Error("create key failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, errorResponse("internal_error"))
		return
	}

	resp := registerResponse{
		OK:        true,
		GatewayID: key.GatewayID,
		RateLimit: key.RateLimit,
		ExpiresAt: nil,
	}

	if plaintext != "" {
		// New key created
		resp.APIKey = plaintext
	}
	// If plaintext is empty, it's an idempotent re-registration — ok but no key returned

	writeJSON(w, http.StatusOK, resp)
}

func (h *RegisterHandler) handleRevoke(w http.ResponseWriter, r *http.Request) {
	// Extract gateway_id from path: DELETE /v1/register/{gateway_id}
	path := strings.TrimPrefix(r.URL.Path, "/v1/register/")
	if path == "" || path == r.URL.Path {
		writeJSON(w, http.StatusBadRequest, errorResponse("missing_gateway_id"))
		return
	}

	// Require valid Bearer token that matches this gateway
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		writeJSON(w, http.StatusUnauthorized, errorResponse("missing_authorization"))
		return
	}
	token := strings.TrimPrefix(auth, "Bearer ")

	key, err := h.store.LookupByPlaintext(token)
	if err != nil || key == nil {
		writeJSON(w, http.StatusUnauthorized, errorResponse("invalid_api_key"))
		return
	}

	if key.GatewayID != path {
		writeJSON(w, http.StatusForbidden, errorResponse("key_gateway_mismatch"))
		return
	}

	if err := h.store.Revoke(path); err != nil {
		h.logger.Error("revoke failed", "error", err, "gateway_id", path)
		writeJSON(w, http.StatusInternalServerError, errorResponse("internal_error"))
		return
	}

	h.logger.Info("key revoked", "gateway_id", path)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

// buildSignatureMessage reconstructs the JSON body without the signature field
// for Ed25519 verification.
func buildSignatureMessage(req registerRequest) []byte {
	msg := map[string]string{
		"device_token": req.DeviceToken,
		"topic":        req.Topic,
		"environment":  req.Environment,
		"gateway_id":   req.GatewayID,
		"device_id":    req.DeviceID,
		"public_key":   req.PublicKey,
	}
	data, _ := json.Marshal(msg)
	return data
}
