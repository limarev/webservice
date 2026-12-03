package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"example.com/foo-service/internal/config"
	"example.com/foo-service/internal/oidc"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

type oidcTestTransport func(*http.Request) (*http.Response, error)

func (f oidcTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestOIDCAuthorizationCodeFlow(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://oidc.example.test/realm"
	const clientID = "foo-service"
	const redirectURL = "https://service.example.test/auth/callback"
	const accessToken = "opaque-access-token"
	var nonce, challenge, userInfoSubject string
	var badSignature bool
	exchanges := 0

	providerClient := &http.Client{Transport: oidcTestTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		var body any
		switch r.URL.String() {
		case issuer + "/.well-known/openid-configuration":
			body = map[string]string{
				"issuer": issuer, "jwks_uri": issuer + "/keys",
				"authorization_endpoint": issuer + "/authorize",
				"token_endpoint":         issuer + "/token", "userinfo_endpoint": issuer + "/userinfo",
			}
		case issuer + "/keys":
			body = map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "signing-key", "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB",
			}}}
		case issuer + "/token":
			exchanges++
			if err := r.ParseForm(); err != nil {
				return nil, err
			}
			if r.Method != http.MethodPost || r.Form.Get("grant_type") != "authorization_code" ||
				r.Form.Get("code") != "provider-code" || r.Form.Get("client_id") != clientID ||
				r.Form.Get("redirect_uri") != redirectURL ||
				oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != challenge {
				return nil, fmt.Errorf("unexpected token exchange")
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": issuer, "aud": clientID, "sub": "user-123", "nonce": nonce,
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
			})
			token.Header["kid"] = "signing-key"
			raw, err := token.SignedString(key)
			if err != nil {
				return nil, err
			}
			if badSignature {
				signatureStart := strings.LastIndexByte(raw, '.') + 1
				raw = raw[:signatureStart] + base64.RawURLEncoding.EncodeToString(make([]byte, key.Size()))
			}
			body = map[string]string{"access_token": accessToken, "token_type": "Bearer", "id_token": raw}
		case issuer + "/userinfo":
			if r.Header.Get("Authorization") != "Bearer "+accessToken {
				return nil, fmt.Errorf("missing access token")
			}
			body = map[string]string{"sub": userInfoSubject, "name": "Example User"}
		default:
			return nil, fmt.Errorf("unexpected OIDC request %s", r.URL)
		}
		if err := json.NewEncoder(w).Encode(body); err != nil {
			return nil, err
		}
		return w.Result(), nil
	})}

	auth, err := oidc.New(t.Context(), config.OIDCConfig{
		Issuer: issuer, ClientID: clientID, RedirectURL: redirectURL,
		RequestTimeout: config.Duration(5 * time.Second), JWKSRefreshInterval: config.Duration(time.Hour),
	}, providerClient)
	if err != nil {
		t.Fatal(err)
	}
	handler := (&application{logger: slog.Default(), auth: auth}).routes()
	request := func(target string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		return resp
	}

	for _, test := range []struct {
		name                                     string
		wrongNonce, wrongSubject, wrongSignature bool
		want                                     int
	}{
		{name: "valid", want: http.StatusOK},
		{name: "wrong nonce", wrongNonce: true, want: http.StatusUnauthorized},
		{name: "wrong signature", wrongSignature: true, want: http.StatusUnauthorized},
		{name: "wrong UserInfo subject", wrongSubject: true, want: http.StatusBadGateway},
	} {
		t.Run(test.name, func(t *testing.T) {
			login := request("/auth/login", nil)
			target, err := url.Parse(login.Header().Get("Location"))
			if err != nil || login.Code != http.StatusFound || target.Host != "oidc.example.test" || target.Path != "/realm/authorize" {
				t.Fatalf("unexpected authorization redirect: %d %s", login.Code, target)
			}
			params := target.Query()
			state := params.Get("state")
			nonce = params.Get("nonce")
			challenge = params.Get("code_challenge")
			if state == "" || nonce == "" || challenge == "" || params.Get("code_challenge_method") != "S256" ||
				params.Get("response_type") != "code" || params.Get("scope") != "openid profile" {
				t.Fatal("incomplete authorization request")
			}
			cookies := login.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
				t.Fatal("missing secure login cookie")
			}
			cookie := cookies[0]
			callback := "/auth/callback?code=provider-code&state="
			before := exchanges
			if resp := request(callback+"wrong", cookie); resp.Code != http.StatusBadRequest {
				t.Fatalf("wrong state status = %d", resp.Code)
			}
			if resp := request(callback+state, nil); resp.Code != http.StatusBadRequest || exchanges != before {
				t.Fatal("callback attempted token exchange without a valid login cookie")
			}
			if test.wrongNonce {
				nonce += "wrong"
			}
			badSignature = test.wrongSignature
			userInfoSubject = "user-123"
			if test.wrongSubject {
				userInfoSubject = "different-user"
			}
			resp := request(callback+state, cookie)
			if resp.Code != test.want {
				t.Fatalf("callback status = %d, want %d", resp.Code, test.want)
			}
			if test.want == http.StatusOK && (!strings.Contains(resp.Body.String(), "Example User") ||
				strings.Contains(resp.Body.String(), accessToken) || resp.Header().Get("Cache-Control") != "no-store") {
				t.Fatal("unexpected callback response")
			}
			if replay := request(callback+state, cookie); replay.Code != http.StatusBadRequest || exchanges != before+1 {
				t.Fatal("authorization callback was replayed")
			}
		})
	}
}
