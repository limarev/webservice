# Service contract

## Service behavior

`foo-service` is an HTTPS API with two placeholder operations and an OpenID Connect login flow. The external OpenID Provider displays the authentication and consent screens and issues the ID token and access token. The service obtains separate server and client certificates from Vault through `certify`. Each certificate and private key is held in its own in-memory cache.

For calls made by the service to the configured downstream service, the HTTP client presents the Vault-issued client certificate for mTLS. The downstream URL and request timeout come from `external_service` configuration. Calls must use a relative path, and redirects to another origin are not followed. The current `/foo` and `/bar` handlers do not call the downstream service; they are placeholders for application behavior.

## Routes

| Method | Path | Request | Success response |
| --- | --- | --- | --- |
| `POST` | `/foo` | One JSON object, at most 1 MiB | `202 Accepted`, `{"status":"accepted"}` |
| `POST` | `/bar` | One JSON object, at most 1 MiB | `202 Accepted`, `{"status":"accepted"}` |
| `GET` | `/auth/login` | Browser navigation | `302 Found` to the provider's authorization endpoint |
| `GET` | `/auth/callback` | One-time `code`, matching `state`, and the login cookie | `200 OK` with the provider's verified UserInfo JSON |

Requests to `/foo` and `/bar` must have `Content-Type: application/json`. Media type parameters, such as `application/json; charset=utf-8`, are accepted. The JSON body must be exactly one object; arrays, scalar values, `null`, malformed JSON, empty bodies, and trailing JSON values are rejected. The object schema is intentionally unspecified until the route behavior is defined.

## Errors

| Status | Meaning |
| --- | --- |
| `400 Bad Request` | Invalid JSON body or invalid authorization callback parameters, state, or cookie. |
| `401 Unauthorized` | The provider denied authorization or the ID token failed verification. |
| `404 Not Found` | Unknown route. |
| `405 Method Not Allowed` | The route does not support the request method. |
| `413 Content Too Large` | Request body exceeds 1 MiB. |
| `415 Unsupported Media Type` | Content type is missing or is not `application/json`. |
| `502 Bad Gateway` | Token exchange or UserInfo retrieval failed. |
| `503 Service Unavailable` | The number of concurrent pending logins reached the service limit. |

Error responses use `text/plain` as produced by Go's `http.Error`. Success responses use `application/json`.

## Transport and authentication

Inbound HTTPS uses the Vault-issued server certificate from `vault.server_certificate`, including both login routes. The provider calls use HTTPS with the operating system trust store. Business calls to `external_service` use outbound mTLS with `vault.client_certificate`.

1. The browser opens `/auth/login`. The service generates `state`, `nonce`, and a PKCE verifier, binds them to a secure browser cookie, and sends `state`, `nonce`, and the S256 challenge in the redirect URL. A pending login expires after 10 minutes.
2. The provider handles credentials and consent. If the configured redirect URI is on a separate frontend, the frontend forwards `code` and `state` to the service callback through a top-level navigation in the same browser. In a multi-instance deployment, both service requests must reach the same instance because the pending login is stored in process memory.
3. The service checks and consumes the browser-bound state, then exchanges the code with the provider using the original PKCE verifier and configured redirect URI.
4. The service validates the ID token signature (RS256) against the provider's JWKS and checks issuer, audience, validity timestamps, subject, and nonce. It checks `azp` and `at_hash` when present. The service calls UserInfo with the access token and returns the profile only when its `sub` matches the ID token. The response contains the profile, and the provider tokens stay on the server side of the exchange. Authentication completes for this callback request.

The service loads the provider discovery document and initial JWKS at startup. It refreshes JWKS at `oidc.jwks_refresh_interval` and uses the last successfully loaded keys if a refresh fails. `oidc.request_timeout` applies to each provider HTTP request.

## Configuration contract

Configuration is read from the YAML file selected by `-config` (default `/etc/foo-service/config.yaml`). The service does not use environment variables for application configuration.

The contract-relevant settings are:

```yaml
http:
  address: "0.0.0.0:8443"
oidc:
  issuer: "https://login.example.internal/realms/example"
  client_id: "foo-service"
  client_secret_file: "/etc/foo-service/oidc-client-secret"
  redirect_url: "https://foo-service.example.internal:8443/auth/callback"
  request_timeout: 5s
  jwks_refresh_interval: 5m
external_service:
  base_url: "https://api.example.internal"
  request_timeout: 10s
vault:
  address: "https://vault.example.internal:8200"
  pki_mount: "pki"
  client_certificate:
    role: "foo-service-client"
    common_name: "foo-service-client.example.internal"
    ttl: "24h"
    renew_before: "2h"
  server_certificate:
    role: "foo-service-server"
    common_name: "foo-service.example.internal"
    ttl: "24h"
    renew_before: "2h"
```

Additional timeout, token renewal, and certificate lifetime settings are documented in `config.example.yaml`.
