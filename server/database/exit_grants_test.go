package database

import (
	"errors"
	"testing"
)

func TestExitGrantCommitChecksThePasswordPolicyRevision(t *testing.T) {
	db := roomTestDB(t)
	owner := roomTestUser(t, db, "exit-gateway-owner")
	visitor := roomTestUser(t, db, "exit-gateway-visitor")
	windows, _ := newWakeDevice(t, db, owner, "default", "exit-gateway", false)
	mac, _ := newWakeDevice(t, db, visitor, "default", "exit-client", false)
	if _, err := db.Exec("UPDATE devices SET platform='windows' WHERE id=?", windows.DeviceID); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	gateway := ExitDeviceSession(windows)
	client := ExitDeviceSession(mac)
	if err := db.PublishExitNode(ctx, gateway, "previous-password"); err != nil {
		t.Fatal(err)
	}
	policy, err := db.exitPolicyForJoin(ctx, client, gateway.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PublishExitNode(ctx, gateway, "current-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.commitExitGrant(ctx, client, gateway.DeviceID, policy.revision); !errors.Is(err, ErrExitUnavailable) {
		t.Fatalf("stale password validation committed: %v", err)
	}
	if _, err := db.CreateExitGrant(ctx, client, gateway.DeviceID, "previous-password"); !errors.Is(err, ErrExitPassword) {
		t.Fatalf("previous password still accepted: %v", err)
	}
	if _, err := db.CreateExitGrant(ctx, client, gateway.DeviceID, "current-password"); err != nil {
		t.Fatal(err)
	}
}
