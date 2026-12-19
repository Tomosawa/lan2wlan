package api

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yhan-sun/p2wlan/server/auth"
	"github.com/yhan-sun/p2wlan/server/database"
)

type exitTestDevice struct {
	id, credential, seq string
}

type exitHTTPFixture struct {
	db   *database.DB
	auth *auth.Service
	mux  *http.ServeMux
}

func newExitHTTPFixture(t *testing.T) *exitHTTPFixture {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	service := auth.NewService("exit-fixture-not-for-production", db)
	server := NewServer(service, nil, db)
	mux := http.NewServeMux()
	server.RegisterExitRoutes(mux)
	mux.HandleFunc("POST /api/v1/devices", auth.RequireAnyAuth(service, db)(server.RegisterDevice))
	return &exitHTTPFixture{db: db, auth: service, mux: mux}
}

func (f *exitHTTPFixture) request(t *testing.T, d exitTestDevice, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+d.credential)
	if d.seq != "" {
		req.Header.Set(auth.RegistrationSequenceHeader, d.seq)
	}
	res := httptest.NewRecorder()
	f.mux.ServeHTTP(res, req)
	if res.Code != want {
		t.Fatalf("%s %s = %d: %s; want %d", method, path, res.Code, res.Body, want)
	}
	return res
}

func (f *exitHTTPFixture) device(t *testing.T, name, platform string) exitTestDevice {
	t.Helper()
	token, _, err := f.auth.Register(name+"@example.com", "account-password")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"network_id":"default","registration_incarnation":10,"device_name":"` + name + `","public_key":"` + name + `-key","platform":"` + platform + `"}`
	res := f.request(t, exitTestDevice{credential: token}, "POST", "/api/v1/devices", body, 200)
	var registration struct {
		ID  string `json:"node_id"`
		Seq int64  `json:"registration_seq"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &registration); err != nil || registration.ID == "" || registration.Seq < 1 {
		t.Fatalf("invalid registration: %+v %v", registration, err)
	}
	_, credential, err := f.db.CreateDeviceCredential(registration.ID, 3600)
	if err != nil {
		t.Fatal(err)
	}
	return exitTestDevice{registration.ID, credential, strconv.FormatInt(registration.Seq, 10)}
}

func parseExitGrant(t *testing.T, res *httptest.ResponseRecorder) database.ExitGrant {
	t.Helper()
	var grant database.ExitGrant
	if err := json.Unmarshal(res.Body.Bytes(), &grant); err != nil || grant.ID == "" || grant.PeerID == "" || grant.Remaining <= 0 {
		t.Fatalf("invalid grant response: %+v %v", grant, err)
	}
	return grant
}

func TestExitNodesCrossAccountAccessAndRevocation(t *testing.T) {
	f := newExitHTTPFixture(t)
	a, b, c := f.device(t, "exit-a", "windows"), f.device(t, "exit-b", "macos"), f.device(t, "exit-c", "macos")
	const nodes = "/api/v1/exit-nodes"
	const grants = "/api/v1/exit-grants"
	join := nodes + "/" + a.id + "/grants"
	// Distinct accounts are never made peers of each other's personal network.
	if allowed, err := f.db.DevicesMayCommunicate(a.id, b.id); err != nil || allowed {
		t.Fatalf("personal authorization = %v, %v", allowed, err)
	}
	unsupported := f.device(t, "unavailable-exit", "linux")
	f.request(t, unsupported, "PUT", nodes+"/self", `{}`, 403)
	f.request(t, a, "PUT", nodes+"/self", `{}`, 204)
	catalog := f.request(t, b, "GET", nodes, "", 200)
	var result database.ExitCatalog
	if err := json.Unmarshal(catalog.Body.Bytes(), &result); err != nil || len(result.Nodes) != 1 ||
		result.Nodes[0].DeviceID != a.id || result.Nodes[0].RequiresPassword ||
		strings.Contains(catalog.Body.String(), `"public_key"`) || catalog.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected public catalog: %s %v", catalog.Body, err)
	}
	gb := parseExitGrant(t, f.request(t, b, "POST", join, `{}`, 200))
	gc := parseExitGrant(t, f.request(t, c, "POST", join, `{}`, 200))
	if gb.PeerID != a.id || gc.PeerID != a.id || gb.ID == gc.ID {
		t.Fatalf("unexpected grant peers %+v %+v", gb, gc)
	}
	if allowed, err := f.db.DevicesMayCommunicate(b.id, c.id); err != nil || allowed {
		t.Fatalf("clients gained personal authorization: %v, %v", allowed, err)
	}
	f.request(t, c, "DELETE", grants+"/"+gb.ID, "", 404)
	f.request(t, a, "DELETE", grants+"/"+gb.ID, "", 204)
	f.request(t, b, "POST", grants+"/"+gb.ID+"/renew", "", 404)
	f.request(t, c, "POST", grants+"/"+gc.ID+"/renew", "", 200)
	f.request(t, a, "PUT", nodes+"/self", `{"password":"protected-exit"}`, 204)
	f.request(t, c, "POST", grants+"/"+gc.ID+"/renew", "", 404)
	f.request(t, b, "POST", join, `{}`, 403)
	f.request(t, b, "POST", join, `{"password":"wrong"}`, 403)
	gb = parseExitGrant(t, f.request(t, b, "POST", join, `{"password":"protected-exit"}`, 200))
	visible := f.request(t, a, "GET", grants, "", 200)
	if !strings.Contains(visible.Body.String(), gb.ID) || strings.Contains(visible.Body.String(), "protected-exit") {
		t.Fatalf("invalid grant list: %s", visible.Body)
	}
	f.request(t, a, "DELETE", nodes+"/self", "", 204)
	f.request(t, a, "POST", nodes+"/self/renew", "", 404)
	f.request(t, b, "POST", join, `{"password":"protected-exit"}`, 404)
}

func TestExitGrantDiesOnRegistrationReplacement(t *testing.T) {
	f := newExitHTTPFixture(t)
	a, b := f.device(t, "fence-exit-a", "windows"), f.device(t, "fence-exit-b", "macos")
	const nodes = "/api/v1/exit-nodes"
	f.request(t, a, "PUT", nodes+"/self", `{}`, 204)
	g := parseExitGrant(t, f.request(t, b, "POST", nodes+"/"+a.id+"/grants", `{}`, 200))
	if _, err := f.db.Exec("UPDATE devices SET registration_seq=registration_seq+1 WHERE id=?", a.id); err != nil {
		t.Fatal(err)
	}
	f.request(t, a, "POST", nodes+"/self/renew", "", 409)
	if got := f.request(t, b, "GET", nodes, "", 200); strings.Contains(got.Body.String(), a.id) {
		t.Fatalf("obsolete gateway still visible: %s", got.Body)
	}
	f.request(t, b, "POST", "/api/v1/exit-grants/"+g.ID+"/renew", "", 404)
}

func TestExitDirectAddressIsVisibleOnlyToGrantCounterpart(t *testing.T) {
	f := newExitHTTPFixture(t)
	mac := f.device(t, "direct-mac-exit", "macos")
	windows := f.device(t, "direct-windows-client", "windows")
	outsider := f.device(t, "direct-outsider", "windows")
	const nodes = "/api/v1/exit-nodes"
	f.request(t, mac, "PUT", nodes+"/self", `{}`, 204)
	grant := parseExitGrant(t, f.request(t, windows, "POST", nodes+"/"+mac.id+"/grants", `{}`, 200))
	path := "/api/v1/exit-grants/" + grant.ID + "/direct"
	const candidate = "192.0.2.10:25467"
	own := f.request(t, windows, "PUT", path, `{"address":"`+candidate+`"}`, 200)
	if strings.Contains(own.Body.String(), candidate) {
		t.Fatalf("the writer received its own candidate: %s", own.Body)
	}
	peer := f.request(t, mac, "GET", path, "", 200)
	if !strings.Contains(peer.Body.String(), candidate) || peer.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("counterpart did not receive a private candidate: %s", peer.Body)
	}
	f.request(t, outsider, "GET", path, "", 404)
	f.request(t, outsider, "PUT", path, `{"address":"192.0.2.11:25467"}`, 404)
	f.request(t, mac, "DELETE", "/api/v1/exit-grants/"+grant.ID, "", 204)
	f.request(t, windows, "GET", path, "", 404)
}

func TestExitRelayTicketsScopedAndRevoked(t *testing.T) {
	t.Setenv("RELAY_CATALOG_JSON", `[{"region":"test","audience":"relay-test","endpoint":"tls://relay.example.com:18081"}]`)
	t.Setenv("RELAY_TICKET_SIGNER_JSON", `{"active":{"kid":"test-key","private_key":"0101010101010101010101010101010101010101010101010101010101010101"}}`)
	t.Setenv("RELAY_TICKET_SIGNER_KEY_FILE", "")
	t.Setenv("RELAY_REVOCATION_FEED_TOKEN", "exit-test-feed")
	f := newExitHTTPFixture(t)
	a, b, c := f.device(t, "relay-exit-a", "windows"), f.device(t, "relay-exit-b", "macos"), f.device(t, "relay-exit-c", "macos")
	signer, err := auth.LoadSignerFromEnv()
	if err != nil || signer == nil {
		t.Fatalf("fixture signer: %v", err)
	}
	verifier := auth.NewRelayTicketVerifier(map[string]ed25519.PublicKey{signer.ActiveKid(): signer.ActivePublicKey()}, time.Second)
	const nodes = "/api/v1/exit-nodes"
	const grants = "/api/v1/exit-grants/"
	const relay = `{"audience":"relay-test"}`
	f.request(t, a, "PUT", nodes+"/self", `{}`, 204)
	bGrant := parseExitGrant(t, f.request(t, b, "POST", nodes+"/"+a.id+"/grants", `{}`, 200))
	cGrant := parseExitGrant(t, f.request(t, c, "POST", nodes+"/"+a.id+"/grants", `{}`, 200))
	claim := func(d exitTestDevice, grantID string) *auth.RelayTicketClaims {
		t.Helper()
		res := f.request(t, d, "POST", grants+grantID+"/relay-ticket", relay, 200)
		var response struct{ Ticket string }
		if err := json.Unmarshal(res.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		claims, err := verifier.Verify(response.Ticket)
		if err != nil || claims.NetworkID != "exit-v1:"+grantID || claims.NodeID != d.id || claims.ExpiresAt.Unix() > time.Now().Unix()+60 {
			t.Fatalf("unexpected exit claims: %+v, %v", claims, err)
		}
		return claims
	}
	bTicket, aTicket, cTicket := claim(b, bGrant.ID), claim(a, bGrant.ID), claim(c, cGrant.ID)
	f.request(t, c, "POST", grants+bGrant.ID+"/relay-ticket", relay, 404)
	f.request(t, a, "DELETE", grants+bGrant.ID, "", 204)
	f.request(t, b, "POST", grants+bGrant.ID+"/relay-ticket", relay, 404)
	snapshot, err := f.db.RelayRevocationSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	wantRevoked := map[string]bool{aTicket.ID: false, bTicket.ID: false}
	for _, jti := range snapshot.RevokedJTIs {
		if jti == cTicket.ID {
			t.Fatal("another exit grant was revoked")
		}
		if _, ok := wantRevoked[jti]; ok {
			wantRevoked[jti] = true
		}
	}
	if !wantRevoked[aTicket.ID] || !wantRevoked[bTicket.ID] {
		t.Fatal("both grant members' tickets must be revoked")
	}
}
