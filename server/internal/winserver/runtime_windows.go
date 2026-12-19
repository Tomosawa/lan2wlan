package winserver

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/yhan-sun/p2wlan/server/internal/selfhosttls"
	"github.com/yhan-sun/p2wlan/server/internal/serveridentity"
)

func Provision(root string) error {
	_, err := ReadConfig(root)
	if err == nil {
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if _, err := os.Stat(filepath.Join(root, "data", "p2pnet.db")); err == nil {
		return fmt.Errorf("restore the missing settings file before reinstalling over an existing database")
	} else if !os.IsNotExist(err) {
		return err
	}
	// Settings are committed last. If first provisioning was interrupted,
	// there was no runnable configuration and it's safe to regenerate identity.
	control, relay, err := serveridentity.Generate()
	if err != nil {
		return err
	}
	if err := WriteJSON(credentialPath(root, "control"), control); err != nil {
		return err
	}
	if err := WriteJSON(credentialPath(root, "relay"), relay); err != nil {
		return err
	}
	cfg := Config{Settings: DefaultSettings()}
	if err := cfg.SetLoopbackCertificate(); err != nil {
		return err
	}
	return WriteConfig(root, cfg)
}

func (c *Config) SetLoopbackCertificate() error {
	var err error
	c.CertPEM, c.KeyPEM, err = selfhosttls.LocalCertificate("localhost", 365*24*time.Hour)
	if err != nil {
		return err
	}
	return c.CheckCertificate()
}

func (c *Config) CheckCertificate() error {
	pair, err := c.Certificate(time.Now())
	if err != nil {
		return err
	}
	c.CertificateExpires = pair.Leaf.NotAfter.Local().Format("2006-01-02 15:04")
	return nil
}

func credentialPath(root, role string) string {
	return filepath.Join(root, role, "identity.json")
}

func ControlCredentials(root string) (serveridentity.Control, error) {
	var id serveridentity.Control
	err := ReadJSON(credentialPath(root, "control"), &id)
	return id, err
}

func (c Config) SetEnvironment(root, role string) error {
	var values map[string]string
	switch role {
	case "control":
		id, err := ControlCredentials(root)
		if err != nil {
			return err
		}
		registration := "closed"
		if c.RegistrationOpen {
			registration = "open"
		}
		values = map[string]string{
			"CONTROL_BIND":                Loopback(c.HTTPPort),
			"DB_PATH":                     filepath.Join(root, "data", "p2pnet.db"),
			"LOG_UPLOAD_DIR":              filepath.Join(root, "data", "log-uploads"),
			"JWT_SECRET":                  id.JWT,
			"CONTROL_ADMIN_TOKEN":         id.Admin,
			"CONTROL_REGISTRATION_MODE":   registration,
			"RELAY_TICKET_SIGNER_JSON":    id.Signer,
			"RELAY_REVOCATION_FEED_TOKEN": id.Feed,
			"RELAY_CATALOG_JSON":          serveridentity.Catalog(c.RelayEndpoint()),
		}
	case "relay":
		var id serveridentity.Relay
		if err := ReadJSON(credentialPath(root, "relay"), &id); err != nil {
			return err
		}
		udpBind := ""
		if c.UDPRelay {
			udpBind = c.RelayBind()
		}
		values = map[string]string{
			"RELAY_BIND":                     c.RelayBind(),
			"RELAY_UDP_BIND":                 udpBind,
			"RELAY_METRICS_BIND":             Loopback(c.MetricsPort),
			"RELAY_REQUIRE_AUTH":             "true",
			"RELAY_ALLOW_LEGACY_UNAUTH":      "false",
			"RELAY_ALLOW_INSECURE_PLAINTEXT": "false",
			"RELAY_TICKET_KEYRING_JSON":      id.Keyring,
			"RELAY_AUDIENCE":                 serveridentity.Audience,
			"RELAY_REGION":                   serveridentity.Region,
			"RELAY_REVOCATION_FEED_URL":      "http://" + Loopback(c.HTTPPort) + "/api/v1/relay/revocations",
			"RELAY_REVOCATION_FEED_TOKEN":    id.Feed,
			"RELAY_REVOCATION_POLL_INTERVAL": "5s",
			"RELAY_TLS_CERT":                 "",
			"RELAY_TLS_KEY":                  "",
		}
	default:
		return fmt.Errorf("unknown service role %q", role)
	}
	for key, value := range values {
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf("set service setting %s: %w", key, err)
		}
	}
	return nil
}
