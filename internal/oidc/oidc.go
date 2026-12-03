package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"example.com/foo-service/internal/config"
	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

type providerMetadata struct {
	Issuer           string `json:"issuer"`
	AuthorizationURL string `json:"authorization_endpoint"`
	TokenURL         string `json:"token_endpoint"`
	JWKSURL          string `json:"jwks_uri"`
	UserInfoURL      string `json:"userinfo_endpoint"`
}

// Client implements the relying party side of the OIDC authorization code flow.
type Client struct {
	provider providerMetadata
	http     *http.Client
	oauth    oauth2.Config
	parser   *jwt.Parser
	keys     keyfunc.Keyfunc

	mu      sync.Mutex
	pending map[string]loginAttempt
}

func New(ctx context.Context, cfg config.OIDCConfig, client *http.Client) (*Client, error) {
	provider, err := discover(ctx, cfg.Issuer, client)
	if err != nil {
		return nil, err
	}

	var secret string
	authStyle := oauth2.AuthStyleInParams
	if cfg.ClientSecretFile != "" {
		raw, err := os.ReadFile(cfg.ClientSecretFile)
		if err != nil {
			return nil, fmt.Errorf("read OIDC client secret file: %w", err)
		}
		secret = strings.TrimSpace(string(raw))
		if secret == "" {
			return nil, errors.New("OIDC client secret file is empty")
		}
		authStyle = oauth2.AuthStyleInHeader
	}

	store, err := jwkset.NewStorageFromHTTP(provider.JWKSURL, jwkset.HTTPClientStorageOptions{
		Client:          client,
		Ctx:             ctx,
		HTTPTimeout:     cfg.RequestTimeout.Value(),
		RefreshInterval: cfg.JWKSRefreshInterval.Value(),
		RefreshErrorHandler: func(_ context.Context, err error) {
			slog.Warn("OIDC signing key refresh failed", "error", err)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("load OIDC signing keys: %w", err)
	}
	keys, err := keyfunc.New(keyfunc.Options{
		Storage:      store,
		UseWhitelist: []jwkset.USE{"", jwkset.UseSig},
	})
	if err != nil {
		return nil, fmt.Errorf("initialize OIDC signing keys: %w", err)
	}
	return &Client{
		provider: provider,
		http:     client,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: secret,
			RedirectURL:  cfg.RedirectURL,
			Scopes:       []string{"openid", "profile"},
			Endpoint: oauth2.Endpoint{
				AuthURL:   provider.AuthorizationURL,
				TokenURL:  provider.TokenURL,
				AuthStyle: authStyle,
			},
		},
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
			jwt.WithIssuer(cfg.Issuer),
			jwt.WithAudience(cfg.ClientID),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
		),
		keys:    keys,
		pending: make(map[string]loginAttempt),
	}, nil
}

func discover(ctx context.Context, issuer string, client *http.Client) (providerMetadata, error) {
	var metadata providerMetadata
	discoveryURL := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return metadata, fmt.Errorf("create OIDC discovery request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return metadata, fmt.Errorf("discover OIDC provider: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return metadata, fmt.Errorf("OIDC discovery returned HTTP %d", resp.StatusCode)
	}
	body, err := readDocument(resp.Body)
	if err != nil {
		return metadata, fmt.Errorf("read OIDC discovery document: %w", err)
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		return metadata, fmt.Errorf("decode OIDC discovery document: %w", err)
	}
	if metadata.Issuer != issuer {
		return metadata, errors.New("OIDC discovery issuer differs from configured issuer")
	}
	for name, value := range map[string]string{
		"authorization_endpoint": metadata.AuthorizationURL,
		"token_endpoint":         metadata.TokenURL,
		"jwks_uri":               metadata.JWKSURL,
		"userinfo_endpoint":      metadata.UserInfoURL,
	} {
		endpoint, err := url.Parse(value)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || strings.Contains(value, "#") {
			return metadata, fmt.Errorf("OIDC %s must be an HTTPS URL without userinfo or fragment", name)
		}
	}
	return metadata, nil
}

func readDocument(r io.Reader) ([]byte, error) {
	const maxDocumentSize = 1 << 20
	body, err := io.ReadAll(io.LimitReader(r, maxDocumentSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDocumentSize {
		return nil, errors.New("OIDC document exceeds 1 MiB")
	}
	return body, nil
}
