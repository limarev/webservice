package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

const (
	loginCookie      = "__Host-oidc-login"
	loginTTL         = 10 * time.Minute
	maxPendingLogins = 4096
)

type loginAttempt struct {
	browserKey string
	nonce      string
	verifier   string
	expires    time.Time
}

func (c *Client) Login(w http.ResponseWriter, r *http.Request) {
	authHeaders(w)
	now := time.Now()
	attempt := loginAttempt{
		browserKey: rand.Text(),
		nonce:      rand.Text(),
		verifier:   oauth2.GenerateVerifier(),
		expires:    now.Add(loginTTL),
	}
	state := rand.Text()

	c.mu.Lock()
	for key, pending := range c.pending {
		if !now.Before(pending.expires) {
			delete(c.pending, key)
		}
	}
	if len(c.pending) >= maxPendingLogins {
		c.mu.Unlock()
		http.Error(w, "Too many pending logins", http.StatusServiceUnavailable)
		return
	}
	c.pending[state] = attempt
	c.mu.Unlock()

	setLoginCookie(w, attempt.browserKey, int(loginTTL.Seconds()))
	target := c.oauth.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", attempt.nonce),
		oauth2.S256ChallengeOption(attempt.verifier))
	http.Redirect(w, r, target, http.StatusFound)
}

func (c *Client) Callback(w http.ResponseWriter, r *http.Request) {
	authHeaders(w)
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(params["state"]) != 1 || params.Get("state") == "" {
		http.Error(w, "Invalid login state", http.StatusBadRequest)
		return
	}
	cookies := r.CookiesNamed(loginCookie)
	if len(cookies) != 1 {
		http.Error(w, "Invalid login state", http.StatusBadRequest)
		return
	}
	attempt, ok := c.consume(params.Get("state"), cookies[0].Value)
	if !ok {
		http.Error(w, "Invalid login state", http.StatusBadRequest)
		return
	}
	setLoginCookie(w, "", -1)
	if issuers, present := params["iss"]; present && (len(issuers) != 1 || issuers[0] != c.provider.Issuer) {
		http.Error(w, "Invalid authorization response issuer", http.StatusBadRequest)
		return
	}
	if params.Has("error") {
		http.Error(w, "Authorization failed", http.StatusUnauthorized)
		return
	}
	if len(params["code"]) != 1 || params.Get("code") == "" {
		http.Error(w, "Missing or invalid authorization code", http.StatusBadRequest)
		return
	}

	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, c.http)
	tokens, err := c.oauth.Exchange(ctx, params.Get("code"), oauth2.VerifierOption(attempt.verifier))
	if err != nil || !strings.EqualFold(tokens.Type(), "Bearer") {
		http.Error(w, "Token exchange failed", http.StatusBadGateway)
		return
	}
	rawIDToken, _ := tokens.Extra("id_token").(string)
	subject, err := c.verifyIDToken(ctx, rawIDToken, attempt.nonce, tokens.AccessToken)
	if err != nil {
		http.Error(w, "Invalid ID token", http.StatusUnauthorized)
		return
	}
	profile, err := c.userInfo(ctx, tokens.AccessToken, subject)
	if err != nil {
		http.Error(w, "UserInfo request failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(profile)
}

func (c *Client) consume(state, browserKey string) (loginAttempt, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	attempt, ok := c.pending[state]
	if !ok || !time.Now().Before(attempt.expires) ||
		subtle.ConstantTimeCompare([]byte(browserKey), []byte(attempt.browserKey)) != 1 {
		return loginAttempt{}, false
	}
	delete(c.pending, state)
	return attempt, true
}

func authHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func setLoginCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: loginCookie, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (c *Client) verifyIDToken(ctx context.Context, raw, nonce, accessToken string) (string, error) {
	var claims struct {
		jwt.RegisteredClaims
		Nonce           string  `json:"nonce"`
		AuthorizedParty string  `json:"azp"`
		AccessTokenHash *string `json:"at_hash"`
	}
	getKey := c.keys.KeyfuncCtx(ctx)
	_, err := c.parser.ParseWithClaims(raw, &claims, func(token *jwt.Token) (any, error) {
		if typ, ok := token.Header["typ"]; ok && typ != "JWT" && typ != "application/jwt" {
			return nil, errors.New("unexpected ID token type")
		}
		if _, ok := token.Header["crit"]; ok {
			return nil, errors.New("unsupported critical JWT headers")
		}
		return getKey(token)
	})
	if err != nil {
		return "", err
	}
	if claims.Subject == "" || claims.IssuedAt == nil || claims.Nonce != nonce {
		return "", errors.New("missing subject or issued-at time, or mismatched nonce")
	}
	// Trust only the client ID configured for this relying party.
	for _, audience := range claims.Audience {
		if audience != c.oauth.ClientID {
			return "", errors.New("untrusted ID token audience")
		}
	}
	if claims.AuthorizedParty != "" && claims.AuthorizedParty != c.oauth.ClientID {
		return "", errors.New("unexpected ID token authorized party")
	}
	if claims.AccessTokenHash != nil {
		hash := sha256.Sum256([]byte(accessToken)) // RS256 uses SHA-256.
		expected := base64.RawURLEncoding.EncodeToString(hash[:len(hash)/2])
		if *claims.AccessTokenHash != expected {
			return "", errors.New("unexpected access token hash")
		}
	}
	return claims.Subject, nil
}

func (c *Client) userInfo(ctx context.Context, accessToken, subject string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.provider.UserInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("UserInfo endpoint returned an unsuccessful response")
	}
	profile, err := readDocument(response.Body)
	if err != nil {
		return nil, err
	}
	// Re-encode the same object used for the subject check.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(profile, &fields); err != nil {
		return nil, err
	}
	var userInfoSubject string
	if err := json.Unmarshal(fields["sub"], &userInfoSubject); err != nil || userInfoSubject != subject {
		return nil, errors.New("UserInfo subject differs from ID token")
	}
	return json.Marshal(fields)
}
