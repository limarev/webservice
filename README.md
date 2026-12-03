# foo-service

`foo-service` is a small HTTPS API written in Go. Its project layout follows the [Snippetbox](https://github.com/muehlburger/snippetbox/) example: executable-specific code is in `cmd/foo-service`, and supporting packages are in `internal`.

The service has two placeholder endpoints, `POST /foo` and `POST /bar`, and implements the OpenID Connect Authorization Code Flow as a relying party. It reads configuration from one YAML file and runs as a systemd service on RHEL 9. It obtains separate server and client certificates through [`certify`](https://github.com/johanbrandhorst/certify). The server certificate serves inbound HTTPS and the client certificate authenticates outbound mTLS calls.

## Project structure

```text
.
├── cmd/foo-service/       # application entry point, routes, handlers
├── internal/certificates/ # Vault PKI and certify setup
├── internal/config/       # YAML loading and validation
├── internal/oidc/         # OIDC login, ID token verification, and UserInfo
├── packaging/             # systemd unit
├── config.example.yaml
├── service.md             # HTTP and transport contract
├── go.mod
└── Makefile
```

The route table is in `cmd/foo-service/routes.go`; handlers are methods on the application type in `cmd/foo-service/handlers.go`. The `internal` packages contain the configuration and certificate setup used by the executable.

The HTTP interface and security behavior are specified in [`service.md`](service.md).

## Configuration

Copy `config.example.yaml` to `/etc/foo-service/config.yaml` and edit it for the deployment. The service does not use environment variables for configuration. The `-config` option selects the YAML file; its default is `/etc/foo-service/config.yaml`.

The example HTTP settings are:

```yaml
http:
  address: "0.0.0.0:8443"
  read_header_timeout: 5s
  read_timeout: 15s
  write_timeout: 30s
  idle_timeout: 60s
  shutdown_timeout: 20s
```

| Setting | Purpose |
| --- | --- |
| `read_header_timeout` | Limits how long the server waits for request headers, including protection from clients that send headers very slowly. |
| `read_timeout` | Limits the time to read the whole request, including its body. It includes time spent reading headers. |
| `write_timeout` | Sets a deadline for writing the response. Since the deadline is set at the start of a request, it also limits handlers that take too long before writing. |
| `idle_timeout` | Limits how long a keep-alive connection can wait for its next request. |
| `shutdown_timeout` | Limits how long graceful shutdown waits for in-flight requests after SIGTERM. |

These are reasonable initial values for a small API with bounded JSON request bodies. They are not universal values; adjust them to match the service's request sizes, client behavior, and response times. The example accepts JSON objects up to 1 MiB.

The YAML decoder rejects unknown fields and extra YAML documents. `external_service.base_url` and `external_service.request_timeout` configure the mTLS client used by downstream calls. Vault settings provide the Vault HTTPS address, token file, PKI mount, separate client/server certificate roles and common names, and certificate and token renewal timings. Keep the configuration and token file readable only by the service account.

### OpenID Connect

Register an OIDC client with the provider using Authorization Code Flow, PKCE S256, the `openid profile` scopes, and an exact HTTPS redirect URI. Set `oidc.issuer`, `oidc.client_id`, and `oidc.redirect_url` to the corresponding values. For a confidential client registered with `client_secret_basic`, set `oidc.client_secret_file` to a file readable by the service account. A public client registered with token endpoint authentication method `none` can omit the file.

Start login with a browser navigation to `GET /auth/login`. The browser displays the provider's login and consent pages. If the provider redirects to a frontend first, have that frontend navigate the same browser to `/auth/callback?code=…&state=…` on the service origin. The callback uses the cookie set at login and returns the verified UserInfo JSON. See [`service.md`](service.md) for the full contract.

## Vault certificates and HTTPS

At startup, the service reads its Vault token from `vault.token_file`, connects to Vault over HTTPS using Go's system certificate pool, and asks `certify`'s Vault issuer for two certificates. `vault.client_certificate` and `vault.server_certificate` each define a Vault role, common name, lifetime, and renewal threshold. On RHEL 9, install the issuing CA for Vault and the downstream service in the system trust store. Each `certify.NewMemCache` holds its certificate and private key in process memory and renews independently as expiry approaches. The service does not write issued certificates or private keys to disk.

The listener serves HTTPS with the server certificate and does not ask incoming callers for a client certificate. The outbound client presents only the separate client certificate to `external_service.base_url` for mTLS. The outbound helper accepts relative paths only and refuses cross-origin redirects, so the client certificate is limited to the configured service origin. Configure the server role for server authentication and the client role for client authentication. The token needs permission to issue both certificates and renew itself. A policy outline for the example mount and roles is:

```hcl
path "pki/sign/foo-service-client" {
  capabilities = ["update"]
}

path "pki/sign/foo-service-server" {
  capabilities = ["update"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}
```

Adjust these paths to match `vault.pki_mount` and the roles configured under `vault.client_certificate` and `vault.server_certificate`. The `certify` package is used for certificate issuance and renewal; see its [documentation](https://pkg.go.dev/github.com/johanbrandhorst/certify).

## HTTP routes

| Method | Path | Behavior |
| --- | --- | --- |
| `POST` | `/foo` | Accepts one JSON object and returns `202 Accepted`. |
| `POST` | `/bar` | Accepts one JSON object and returns `202 Accepted`. |
| `GET` | `/auth/login` | Starts login and redirects to the external OIDC provider. |
| `GET` | `/auth/callback` | Exchanges the authorization code and returns UserInfo. |

Both handlers are stubs. Add route-specific request validation and application behavior in `cmd/foo-service/handlers.go`. Use `app.doExternal` for downstream requests; it uses the Vault client certificate and restricts requests to the configured downstream origin.

## Build and run on RHEL 9

Build with the approved Go toolchain:

```sh
make build
```

Install the binary, configuration, and systemd unit:

```sh
sudo useradd --system --home-dir /nonexistent --shell /sbin/nologin foo-service
sudo install -o root -g root -m 0755 build/foo-service /usr/local/bin/foo-service
sudo install -d -o root -g foo-service -m 0750 /etc/foo-service
sudo install -o root -g foo-service -m 0640 config.example.yaml /etc/foo-service/config.yaml
sudo install -o root -g root -m 0644 packaging/foo-service.service /etc/systemd/system/foo-service.service
sudo systemctl daemon-reload
sudo systemctl enable --now foo-service
```

Install the Vault token at the configured path as `root:foo-service` with mode `0640`. Open the configured port in the firewall and apply the appropriate SELinux port policy for the deployment. systemd restarts the process after a failure and sends SIGTERM for graceful shutdown.
