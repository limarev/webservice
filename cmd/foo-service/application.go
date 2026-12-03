package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"

	"example.com/foo-service/internal/oidc"
)

// application holds the dependencies shared by HTTP handlers.
type application struct {
	logger        *slog.Logger
	auth          *oidc.Client
	downstream    *http.Client
	downstreamURL *url.URL
}

// doExternal sends a request to the configured downstream service using the
// Vault-issued client certificate. It only accepts relative request paths so
// callers cannot accidentally send the client certificate to another host.
func (app *application) doExternal(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	reference, err := url.Parse(path)
	if err != nil || reference.IsAbs() || reference.Host != "" {
		return nil, errors.New("downstream path must be relative")
	}
	target := app.downstreamURL.ResolveReference(reference)
	if target.Scheme != app.downstreamURL.Scheme || target.Host != app.downstreamURL.Host {
		return nil, errors.New("downstream request escaped configured service origin")
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	return app.downstream.Do(req)
}
