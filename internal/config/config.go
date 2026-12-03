package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Duration time.Duration

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return errors.New("duration must be a string such as 10s or 2m")
	}
	parsed, err := time.ParseDuration(node.Value)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) Value() time.Duration { return time.Duration(d) }

type Config struct {
	HTTP            HTTPConfig            `yaml:"http"`
	OIDC            OIDCConfig            `yaml:"oidc"`
	ExternalService ExternalServiceConfig `yaml:"external_service"`
	Vault           VaultConfig           `yaml:"vault"`
}

type OIDCConfig struct {
	Issuer              string   `yaml:"issuer"`
	ClientID            string   `yaml:"client_id"`
	ClientSecretFile    string   `yaml:"client_secret_file"`
	RedirectURL         string   `yaml:"redirect_url"`
	RequestTimeout      Duration `yaml:"request_timeout"`
	JWKSRefreshInterval Duration `yaml:"jwks_refresh_interval"`
}

type HTTPConfig struct {
	Address           string   `yaml:"address"`
	ReadHeaderTimeout Duration `yaml:"read_header_timeout"`
	ReadTimeout       Duration `yaml:"read_timeout"`
	WriteTimeout      Duration `yaml:"write_timeout"`
	IdleTimeout       Duration `yaml:"idle_timeout"`
	ShutdownTimeout   Duration `yaml:"shutdown_timeout"`
}

type VaultConfig struct {
	Address           string            `yaml:"address"`
	TokenFile         string            `yaml:"token_file"`
	PKIMount          string            `yaml:"pki_mount"`
	ClientCertificate CertificateConfig `yaml:"client_certificate"`
	ServerCertificate CertificateConfig `yaml:"server_certificate"`
	RequestTimeout    Duration          `yaml:"request_timeout"`
	TokenRenewBefore  Duration          `yaml:"token_renew_before"`
	TokenTTL          Duration          `yaml:"token_ttl"`
}

type CertificateConfig struct {
	Role        string `yaml:"role"`
	CommonName  string `yaml:"common_name"`
	TTL         string `yaml:"ttl"`
	RenewBefore string `yaml:"renew_before"`
}

type ExternalServiceConfig struct {
	BaseURL        string   `yaml:"base_url"`
	RequestTimeout Duration `yaml:"request_timeout"`
}

func Load(path string) (Config, error) {
	var cfg Config
	f, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer f.Close()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return cfg, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return cfg, errors.New("configuration must contain one YAML document")
		}
		return cfg, err
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	var problems []string
	if strings.TrimSpace(c.HTTP.Address) == "" {
		problems = append(problems, "http.address is required")
	}
	for name, d := range map[string]Duration{
		"http.read_header_timeout":   c.HTTP.ReadHeaderTimeout,
		"http.read_timeout":          c.HTTP.ReadTimeout,
		"http.write_timeout":         c.HTTP.WriteTimeout,
		"http.idle_timeout":          c.HTTP.IdleTimeout,
		"http.shutdown_timeout":      c.HTTP.ShutdownTimeout,
		"oidc.request_timeout":       c.OIDC.RequestTimeout,
		"oidc.jwks_refresh_interval": c.OIDC.JWKSRefreshInterval,
	} {
		if d.Value() <= 0 {
			problems = append(problems, name+" must be positive")
		}
	}
	issuer, err := url.Parse(c.OIDC.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.ForceQuery || issuer.RawQuery != "" || strings.Contains(c.OIDC.Issuer, "#") {
		problems = append(problems, "oidc.issuer must be an https URL without userinfo, query, or fragment")
	}
	if strings.TrimSpace(c.OIDC.ClientID) == "" {
		problems = append(problems, "oidc.client_id is required")
	}
	redirect, err := url.Parse(c.OIDC.RedirectURL)
	if err != nil || redirect.Scheme != "https" || redirect.Hostname() == "" || redirect.User != nil || strings.Contains(c.OIDC.RedirectURL, "#") {
		problems = append(problems, "oidc.redirect_url must be an https URL without userinfo or fragment")
	}
	vaultURL, err := url.Parse(c.Vault.Address)
	if err != nil || vaultURL.Scheme != "https" || vaultURL.Host == "" || vaultURL.User != nil || vaultURL.RawQuery != "" || vaultURL.Fragment != "" {
		problems = append(problems, "vault.address must be an https URL without userinfo, query, or fragment")
	}
	for name, value := range map[string]string{
		"external_service.base_url": c.ExternalService.BaseURL,
	} {
		parsed, parseErr := url.Parse(value)
		if strings.TrimSpace(value) == "" || parseErr != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
			problems = append(problems, name+" must be an https URL without userinfo or fragment")
		}
	}
	if c.ExternalService.RequestTimeout.Value() <= 0 {
		problems = append(problems, "external_service.request_timeout must be positive")
	}
	for name, value := range map[string]string{
		"vault.token_file": c.Vault.TokenFile,
		"vault.pki_mount":  c.Vault.PKIMount,
	} {
		if strings.TrimSpace(value) == "" {
			problems = append(problems, name+" is required")
		}
	}
	if !validVaultPath(c.Vault.PKIMount, true) {
		problems = append(problems, "vault.pki_mount may contain only letters, numbers, dashes, underscores, and mount separators")
	}
	problems = append(problems, validateCertificate("vault.client_certificate", c.Vault.ClientCertificate)...)
	problems = append(problems, validateCertificate("vault.server_certificate", c.Vault.ServerCertificate)...)
	if c.Vault.RequestTimeout.Value() <= 0 {
		problems = append(problems, "vault.request_timeout must be positive")
	}
	if c.Vault.TokenRenewBefore.Value() <= 0 || c.Vault.TokenTTL.Value() <= 0 || c.Vault.TokenRenewBefore.Value() >= c.Vault.TokenTTL.Value() {
		problems = append(problems, "vault.token_renew_before must be positive and less than vault.token_ttl")
	}
	if len(problems) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(problems, "; "))
	}
	return nil
}

func validateCertificate(prefix string, c CertificateConfig) []string {
	var problems []string
	if strings.TrimSpace(c.Role) == "" {
		problems = append(problems, prefix+".role is required")
	} else if !validVaultPath(c.Role, false) {
		problems = append(problems, prefix+".role may contain only letters, numbers, dashes, and underscores")
	}
	if strings.TrimSpace(c.CommonName) == "" {
		problems = append(problems, prefix+".common_name is required")
	}
	ttl, ttlErr := time.ParseDuration(c.TTL)
	renew, renewErr := time.ParseDuration(c.RenewBefore)
	if ttlErr != nil || ttl <= 0 {
		problems = append(problems, prefix+".ttl must be a positive duration")
	}
	if renewErr != nil || renew <= 0 || (ttlErr == nil && renew >= ttl) {
		problems = append(problems, prefix+".renew_before must be positive and less than ttl")
	}
	return problems
}

func validVaultPath(value string, allowSlash bool) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || (allowSlash && r == '/') {
			continue
		}
		return false
	}
	return !strings.Contains(value, "//") && !strings.Contains(value, "..")
}
