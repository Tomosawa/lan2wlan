// Package serveridentity generates the matching credentials of a self-hosted server.
package serveridentity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
)

const (
	Audience = "selfhost-relay-1"
	Region   = "selfhost"
)

type Control struct {
	JWT    string
	Admin  string
	Feed   string
	Signer string
}

type Relay struct {
	Feed    string
	Keyring string
}

func Generate() (Control, Relay, error) {
	jwt, admin, feed := secret(), secret(), secret()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Control{}, Relay{}, err
	}
	const kid = "selfhost-1"
	signer, _ := json.Marshal(map[string]any{"active": map[string]string{"kid": kid, "private_key": hex.EncodeToString(priv.Seed())}})
	keyring, _ := json.Marshal(map[string]string{kid: hex.EncodeToString(pub)})
	return Control{JWT: jwt, Admin: admin, Feed: feed, Signer: string(signer)}, Relay{Feed: feed, Keyring: string(keyring)}, nil
}

func secret() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func Catalog(endpoint string) string {
	catalog, _ := json.Marshal([]map[string]string{{"region": Region, "audience": Audience, "endpoint": endpoint}})
	return string(catalog)
}
