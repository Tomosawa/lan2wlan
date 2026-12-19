// Package winserver defines the Windows server's persisted settings and runtime bindings.
package winserver

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const MaxPEM = 256 << 10

type Settings struct {
	Revision           uint64
	Public             bool
	Host               string
	HTTPPort           int
	HTTPSPort          int
	RelayPort          int
	MetricsPort        int
	UDPRelay           bool
	RegistrationOpen   bool
	CertificateExpires string
}

type Config struct {
	Settings
	CertPEM []byte
	KeyPEM  []byte
}

type Edit struct {
	Settings
	CertificateFile string
	PrivateKeyFile  string
}

func DefaultSettings() Settings {
	return Settings{Revision: 1, Host: "localhost", HTTPPort: 18080, HTTPSPort: 443,
		RelayPort: 18081, MetricsPort: 18082, UDPRelay: true, RegistrationOpen: true}
}

func (s Settings) Validate() error {
	ports := []int{s.HTTPPort, s.RelayPort, s.MetricsPort}
	if s.Public {
		ports = append(ports, s.HTTPSPort)
	}
	used := make(map[int]bool, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 || used[port] {
			return errors.New("active ports must be distinct numbers from 1 to 65535")
		}
		used[port] = true
	}
	if !s.Public {
		if s.Host != "localhost" {
			return errors.New("local mode must use localhost")
		}
		return nil
	}
	if ip := net.ParseIP(s.Host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.Equal(net.IPv4bcast) {
			return errors.New("use a server DNS name or a reachable unicast IP")
		}
		return nil
	}
	if !validDNSName(s.Host) {
		return errors.New("use a DNS name or an IP address without a port, scheme, or brackets")
	}
	return nil
}

func validDNSName(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '-') {
				return false
			}
		}
	}
	return true
}

func (c Config) Certificate(now time.Time) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(c.CertPEM, c.KeyPEM)
	if err != nil {
		return nil, errors.New("certificate and unencrypted PEM private key are invalid or do not match")
	}
	if err := pair.Leaf.VerifyHostname(c.Host); err != nil {
		return nil, errors.New("certificate SAN must cover the server name or IP address")
	}
	// Keep the local diagnostics services available if the test certificate has
	// expired. The settings dialog reports its expiry and can regenerate it.
	if c.Public && (now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter)) {
		return nil, errors.New("certificate is outside its validity period")
	}
	if !allowsServerAuth(pair.Leaf) {
		return nil, errors.New("certificate does not permit TLS server authentication")
	}
	return &pair, nil
}

func allowsServerAuth(leaf *x509.Certificate) bool {
	if len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func Loopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func (s Settings) HTTPSBind() string {
	if !s.Public {
		return ""
	}
	return fmt.Sprintf(":%d", s.HTTPSPort)
}

func (s Settings) RelayBind() string {
	if !s.Public {
		return Loopback(s.RelayPort)
	}
	return fmt.Sprintf(":%d", s.RelayPort)
}

func (s Settings) RelayEndpoint() string {
	host := s.Host
	if !s.Public {
		// The test relay binds IPv4 loopback, so advertise the same family.
		host = "127.0.0.1"
	}
	return "tls://" + net.JoinHostPort(host, strconv.Itoa(s.RelayPort))
}
