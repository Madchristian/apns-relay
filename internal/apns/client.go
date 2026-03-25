package apns

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const (
	ProductionURL = "https://api.push.apple.com"
	SandboxURL    = "https://api.sandbox.push.apple.com"
)

type Client struct {
	token      *TokenProvider
	production *http.Client
	sandbox    *http.Client
	logger     *slog.Logger
}

type PushRequest struct {
	DeviceToken string          `json:"device_token"`
	Topic       string          `json:"topic"`
	Environment string          `json:"environment"`
	Priority    int             `json:"priority"`
	PushType    string          `json:"push_type"`
	Expiration  int             `json:"expiration"`
	CollapseID  string          `json:"collapse_id,omitempty"`
	Payload     json.RawMessage `json:"payload"`
}

type PushResponse struct {
	OK     bool   `json:"ok"`
	APNSID string `json:"apns_id,omitempty"`
	Error  string `json:"error,omitempty"`
	Status int    `json:"status,omitempty"`
}

func NewClient(token *TokenProvider, logger *slog.Logger) *Client {
	return &Client{
		token:      token,
		production: newHTTP2Client(),
		sandbox:    newHTTP2Client(),
		logger:     logger,
	}
}

func (c *Client) Send(req *PushRequest) (*PushResponse, error) {
	baseURL := ProductionURL
	client := c.production
	if req.Environment == "sandbox" {
		baseURL = SandboxURL
		client = c.sandbox
	}

	url := fmt.Sprintf("%s/3/device/%s", baseURL, req.DeviceToken)

	body, err := json.Marshal(req.Payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}

	httpReq, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	token, err := c.token.Token()
	if err != nil {
		return nil, fmt.Errorf("get token: %w", err)
	}

	httpReq.Header.Set("authorization", "bearer "+token)
	httpReq.Header.Set("apns-topic", req.Topic)

	pushType := req.PushType
	if pushType == "" {
		pushType = "alert"
	}
	httpReq.Header.Set("apns-push-type", pushType)

	priority := req.Priority
	if priority == 0 {
		priority = 10
	}
	httpReq.Header.Set("apns-priority", fmt.Sprintf("%d", priority))
	httpReq.Header.Set("apns-expiration", fmt.Sprintf("%d", req.Expiration))

	if req.CollapseID != "" {
		httpReq.Header.Set("apns-collapse-id", req.CollapseID)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("send to APNS: %w", err)
	}
	defer resp.Body.Close()

	apnsID := resp.Header.Get("apns-id")

	if resp.StatusCode == http.StatusOK {
		return &PushResponse{OK: true, APNSID: apnsID}, nil
	}

	respBody, _ := io.ReadAll(resp.Body)
	var apnsErr struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(respBody, &apnsErr); err == nil {
		c.logger.Warn("APNS error",
			"status", resp.StatusCode,
			"reason", apnsErr.Reason,
			"device_token", req.DeviceToken[:16]+"...",
		)
		return &PushResponse{
			OK:     false,
			Error:  apnsErr.Reason,
			Status: resp.StatusCode,
		}, nil
	}

	return &PushResponse{
		OK:     false,
		Error:  "unknown_error",
		Status: resp.StatusCode,
	}, nil
}

var http2TransportPool sync.Pool

func newHTTP2Client() *http.Client {
	transport := &http2.Transport{
		ReadIdleTimeout: 30 * time.Second,
		PingTimeout:     15 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}
}
