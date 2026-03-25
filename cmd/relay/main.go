package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/time/rate"

	"github.com/madchristian/apns-relay/internal/api"
	"github.com/madchristian/apns-relay/internal/apns"
	"github.com/madchristian/apns-relay/internal/config"
	"github.com/madchristian/apns-relay/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	logger.Info("starting APNS relay",
		"listen_addr", cfg.ListenAddr,
		"allowed_topics", cfg.AllowedTopics,
	)

	// Initialize SQLite store
	db, err := store.New(cfg.DBPath)
	if err != nil {
		logger.Error("failed to open database", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	// Merge static keys
	staticKeys, err := cfg.LoadStaticKeys()
	if err != nil {
		logger.Warn("failed to load static keys", "error", err)
	}
	for _, sk := range staticKeys {
		if err := db.MergeStaticKey(sk.ID, sk.KeyHash, sk.RateLimit); err != nil {
			logger.Warn("failed to merge static key", "id", sk.ID, "error", err)
		} else {
			logger.Info("merged static key", "id", sk.ID)
		}
	}

	// Initialize APNS client
	tokenProvider, err := apns.NewTokenProvider(cfg.APNSKeyID, cfg.APNSTeamID, cfg.APNSKeyPath)
	if err != nil {
		logger.Error("failed to initialize APNS token provider", "error", err)
		os.Exit(1)
	}

	apnsClient := apns.NewClient(tokenProvider, logger)

	// Rate limiters
	registerLimiter := api.NewIPRateLimiter(
		rate.Limit(float64(cfg.RegisterRateLimit)/3600.0), // per hour -> per second
		cfg.RegisterRateLimit,
	)
	keyLimiter := api.NewKeyRateLimiter()

	// Handlers
	pushHandler := api.NewPushHandler(apnsClient, cfg, keyLimiter, logger)
	registerHandler := api.NewRegisterHandler(db, cfg, logger)

	// Routes
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", api.HealthHandler)
	mux.Handle("/metrics", promhttp.Handler())

	mux.HandleFunc("/v1/push",
		api.AuthMiddleware(db, logger,
			pushHandler.ServeHTTP,
		),
	)

	mux.HandleFunc("/v1/register",
		api.RateLimitMiddleware(registerLimiter,
			registerHandler.ServeHTTP,
		),
	)

	// Also handle DELETE /v1/register/{gateway_id}
	mux.HandleFunc("/v1/register/",
		registerHandler.ServeHTTP,
	)

	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Graceful shutdown
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("server listening", "addr", cfg.ListenAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("shutdown error", "error", err)
	}

	logger.Info("server stopped")
}
