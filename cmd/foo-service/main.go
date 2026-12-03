package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"

	"example.com/foo-service/internal/certificates"
	"example.com/foo-service/internal/config"
	"example.com/foo-service/internal/oidc"
)

func main() {
	// Keep third-party clients from inheriting settings such as VAULT_ADDR or HTTP_PROXY.
	os.Clearenv()
	configPath := flag.String("config", "/etc/foo-service/config.yaml", "path to YAML configuration")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments")
		os.Exit(2)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	if err := run(*configPath); err != nil {
		logger.Error("service stopped", "error", err)
		os.Exit(1)
	}
}

func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	rootCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	oidcClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
			IdleConnTimeout:   cfg.HTTP.IdleTimeout.Value(),
		},
		Timeout: cfg.OIDC.RequestTimeout.Value(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer oidcClient.CloseIdleConnections()
	auth, err := oidc.New(rootCtx, cfg.OIDC, oidcClient)
	if err != nil {
		return fmt.Errorf("initialize OIDC: %w", err)
	}

	pki, err := certificates.New(rootCtx, cfg.Vault)
	if err != nil {
		return fmt.Errorf("initialize Vault certificates: %w", err)
	}
	defer pki.Close()

	downstreamURL, err := url.Parse(cfg.ExternalService.BaseURL)
	if err != nil {
		return fmt.Errorf("parse external service URL: %w", err)
	}
	app := &application{
		logger:        slog.Default(),
		auth:          auth,
		downstream:    pki.DownstreamHTTPClient(cfg.ExternalService.RequestTimeout.Value()),
		downstreamURL: downstreamURL,
	}
	server := &http.Server{
		Addr: cfg.HTTP.Address, Handler: app.routes(),
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout.Value(),
		ReadTimeout:       cfg.HTTP.ReadTimeout.Value(),
		WriteTimeout:      cfg.HTTP.WriteTimeout.Value(),
		IdleTimeout:       cfg.HTTP.IdleTimeout.Value(),
		TLSConfig:         pki.ServerTLSConfig(cfg.Vault.ServerCertificate.CommonName),
	}

	serveErr := make(chan error, 1)
	go func() {
		slog.Info("starting HTTPS server", "address", cfg.HTTP.Address)
		serveErr <- server.ListenAndServeTLS("", "")
	}()

	select {
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve HTTPS: %w", err)
		}
		return nil
	case <-rootCtx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.HTTP.ShutdownTimeout.Value())
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		_ = server.Close()
		return fmt.Errorf("shut down HTTP server: %w", err)
	}
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve HTTPS: %w", err)
		}
	case <-shutdownCtx.Done():
		return shutdownCtx.Err()
	}
	slog.Info("shutdown complete")
	return nil
}
