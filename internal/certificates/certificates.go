package certificates

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"example.com/foo-service/internal/config"
	"github.com/hashicorp/vault/api"
	"github.com/johanbrandhorst/certify"
	vaultissuer "github.com/johanbrandhorst/certify/issuers/vault"
)

type Provider struct {
	clientCertifier *certify.Certify
	serverCertifier *certify.Certify
	httpClient      *http.Client
	tokenRenewer    *vaultissuer.RenewingToken
}

func New(ctx context.Context, cfg config.VaultConfig) (*Provider, error) {
	tokenBytes, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("read Vault token file: %w", err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return nil, errors.New("Vault token file is empty")
	}

	// Supply an explicit HTTP client and address. DefaultConfig reads VAULT_*
	// environment variables, which this file-configured service must not use.
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConns:        10,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
		},
		Timeout: cfg.RequestTimeout.Value(),
	}
	vaultClient, err := api.NewClient(&api.Config{
		Address:    cfg.Address,
		HttpClient: httpClient,
		Timeout:    cfg.RequestTimeout.Value(),
		MaxRetries: 1,
	})
	if err != nil {
		httpClient.CloseIdleConnections()
		return nil, fmt.Errorf("create Vault API client: %w", err)
	}

	renewer := &vaultissuer.RenewingToken{
		Initial:     token,
		RenewBefore: cfg.TokenRenewBefore.Value(),
		TimeToLive:  cfg.TokenTTL.Value(),
	}
	if err := renewer.SetToken(ctx, vaultClient); err != nil {
		httpClient.CloseIdleConnections()
		return nil, fmt.Errorf("initialize renewable Vault token: %w", err)
	}

	clientCertifier, err := newCertifier(vaultClient, renewer, cfg, cfg.ClientCertificate)
	if err != nil {
		_ = renewer.Close()
		httpClient.CloseIdleConnections()
		return nil, fmt.Errorf("initialize downstream client certificate: %w", err)
	}
	serverCertifier, err := newCertifier(vaultClient, renewer, cfg, cfg.ServerCertificate)
	if err != nil {
		_ = renewer.Close()
		httpClient.CloseIdleConnections()
		return nil, fmt.Errorf("initialize HTTPS server certificate: %w", err)
	}

	provider := &Provider{
		clientCertifier: clientCertifier,
		serverCertifier: serverCertifier,
		httpClient:      httpClient,
		tokenRenewer:    renewer,
	}
	if _, err := clientCertifier.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
		provider.Close()
		return nil, fmt.Errorf("issue initial downstream client certificate: %w", err)
	}
	if _, err := serverCertifier.GetCertificate(&tls.ClientHelloInfo{ServerName: cfg.ServerCertificate.CommonName}); err != nil {
		provider.Close()
		return nil, fmt.Errorf("issue initial HTTPS server certificate: %w", err)
	}
	return provider, nil
}

func newCertifier(vaultClient *api.Client, renewer *vaultissuer.RenewingToken, vaultCfg config.VaultConfig, certCfg config.CertificateConfig) (*certify.Certify, error) {
	ttl, err := time.ParseDuration(certCfg.TTL)
	if err != nil {
		return nil, fmt.Errorf("parse TTL: %w", err)
	}
	renewBefore, err := time.ParseDuration(certCfg.RenewBefore)
	if err != nil {
		return nil, fmt.Errorf("parse renewal threshold: %w", err)
	}

	issuer := vaultissuer.FromClient(vaultClient, certCfg.Role)
	issuer.Mount = vaultCfg.PKIMount
	issuer.TimeToLive = ttl
	issuer.AuthMethod = renewer

	certifier := &certify.Certify{
		CommonName: certCfg.CommonName,
		Issuer:     issuer,
		// Each certificate has an independent in-memory cache and private key.
		Cache:        certify.NewMemCache(),
		RenewBefore:  renewBefore,
		IssueTimeout: vaultCfg.RequestTimeout.Value(),
		CertConfig: &certify.CertConfig{
			SubjectAlternativeNames: []string{certCfg.CommonName},
		},
	}
	return certifier, nil
}

func (p *Provider) ServerTLSConfig(commonName string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != commonName {
				return nil, fmt.Errorf("unexpected TLS server name %q", hello.ServerName)
			}
			return p.serverCertifier.GetCertificate(hello)
		},
		ClientAuth: tls.NoClientCert,
	}
}

// DownstreamHTTPClient presents the Vault-issued client certificate to downstream
// TLS servers that request it. It uses the system trust store to verify servers.
func (p *Provider) DownstreamHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion:           tls.VersionTLS12,
			GetClientCertificate: p.clientCertifier.GetClientCertificate,
		},
		MaxIdleConns:        10,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 || req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
}

func (p *Provider) Close() {
	if p.tokenRenewer != nil {
		_ = p.tokenRenewer.Close()
	}
	if p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
}
