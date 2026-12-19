package database

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
)

const exitDirectTTL = 15

type ExitDirectAddress struct {
	Address   string `json:"address,omitempty"`
	Remaining int64  `json:"remaining_seconds,omitempty"`
}

// ExchangeExitDirectAddress exposes one ephemeral tuple to the other member
// of this grant. Neither the personal network catalog nor Relay sees it.
func (db *DB) ExchangeExitDirectAddress(ctx context.Context, s ExitDeviceSession, id string, address *string) (ExitDirectAddress, error) {
	var tx *sql.Tx
	var err error
	if address == nil {
		tx, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	} else {
		endpoint, parseErr := netip.ParseAddrPort(*address)
		if parseErr != nil || endpoint.Port() == 0 || !endpoint.Addr().IsGlobalUnicast() ||
			endpoint.Addr().Is4In6() || endpoint.Addr().Zone() != "" {
			return ExitDirectAddress{}, ErrExitInvalid
		}
		tx, err = db.beginExitWrite(ctx)
	}
	if err != nil {
		return ExitDirectAddress{}, err
	}
	defer tx.Rollback()
	grant, err := getExitGrant(ctx, tx, s, id)
	if err != nil {
		return ExitDirectAddress{}, err
	}
	if address != nil {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exit_direct_addresses(grant_id,owner_scope,device_id,address,expires_at)
			VALUES(?,?,?,?,unixepoch()+?) ON CONFLICT(grant_id,device_id) DO UPDATE SET
			owner_scope=excluded.owner_scope,address=excluded.address,expires_at=excluded.expires_at`,
			id, id, s.DeviceID, *address, exitDirectTTL); err != nil {
			return ExitDirectAddress{}, err
		}
	}
	var peer ExitDirectAddress
	err = tx.QueryRowContext(ctx, `SELECT address,expires_at-unixepoch() FROM exit_direct_addresses
		WHERE grant_id=? AND owner_scope=? AND device_id=? AND expires_at>unixepoch()`,
		id, id, grant.PeerID).Scan(&peer.Address, &peer.Remaining)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ExitDirectAddress{}, err
	}
	return peer, tx.Commit()
}
