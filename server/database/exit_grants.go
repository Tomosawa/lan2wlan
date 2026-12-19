package database

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// ExitGrant is an authorization snapshot. It does not imply that the tunnel
// has completed its handshake or forwarded any packets.
type ExitGrant struct {
	ID                  string `json:"id"`
	GatewayID           string `json:"gateway_id"`
	ClientID            string `json:"client_id"`
	PeerID              string `json:"peer_id"`
	PeerRegistrationSeq int64  `json:"peer_registration_seq"`
	PeerPublicKey       string `json:"peer_public_key"`
	PeerIdentityKey     string `json:"peer_identity_key"`
	Remaining           int64  `json:"remaining_seconds"`
}

type exitPolicy struct {
	revision     string
	passwordHash string
}

func (db *DB) exitPolicyForJoin(ctx context.Context, s ExitDeviceSession, gatewayID string) (exitPolicy, error) {
	var policy exitPolicy
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return policy, err
	}
	defer tx.Rollback()
	actor, err := loadExitActor(ctx, tx, s)
	if err != nil {
		return policy, err
	}
	if !actor.online || s.DeviceID == gatewayID {
		return policy, ErrExitForbidden
	}
	err = tx.QueryRowContext(ctx, `SELECT revision,password_hash FROM ready_exit_nodes WHERE device_id=?`, gatewayID).
		Scan(&policy.revision, &policy.passwordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return policy, ErrExitUnavailable
	}
	return policy, err
}

func (db *DB) CreateExitGrant(ctx context.Context, s ExitDeviceSession, gatewayID, password string) (ExitGrant, error) {
	if !validExitPassword(password) {
		return ExitGrant{}, ErrExitInvalid
	}
	policy, err := db.exitPolicyForJoin(ctx, s, gatewayID)
	if err != nil {
		return ExitGrant{}, err
	}
	// Password verification is CPU-bound and runs outside the SQLite write
	// transaction. The same policy revision must still be ready at commit.
	if policy.passwordHash != "" && bcrypt.CompareHashAndPassword([]byte(policy.passwordHash), []byte(password)) != nil {
		return ExitGrant{}, ErrExitPassword
	}
	return db.commitExitGrant(ctx, s, gatewayID, policy.revision)
}

func (db *DB) commitExitGrant(ctx context.Context, s ExitDeviceSession, gatewayID, revision string) (ExitGrant, error) {
	tx, err := db.beginExitWrite(ctx)
	if err != nil {
		return ExitGrant{}, err
	}
	defer tx.Rollback()
	actor, err := loadExitActor(ctx, tx, s)
	if err != nil {
		return ExitGrant{}, err
	}
	if !actor.online {
		return ExitGrant{}, ErrExitForbidden
	}
	var ready bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ready_exit_nodes
		WHERE device_id=? AND revision=?)`, gatewayID, revision).Scan(&ready); err != nil {
		return ExitGrant{}, err
	}
	if !ready {
		return ExitGrant{}, ErrExitUnavailable
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM exit_grants g
		JOIN devices d ON d.id=g.client_id AND d.registration_seq=g.client_registration_seq
		JOIN device_credentials c ON c.id=g.client_credential_id AND c.device_id=d.id
		WHERE g.gateway_id=? AND g.gateway_revision=? AND g.client_id!=?
			AND g.expires_at>unixepoch() AND c.revoked=0 AND c.expires_at>unixepoch()`,
		gatewayID, revision, s.DeviceID).Scan(&count); err != nil {
		return ExitGrant{}, err
	}
	if count >= maxExitClients {
		return ExitGrant{}, ErrExitCapacity
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return ExitGrant{}, err
	}
	var grantID string
	err = tx.QueryRowContext(ctx, `INSERT INTO exit_grants
		(id,gateway_id,gateway_revision,client_id,client_credential_id,client_registration_seq,expires_at)
		VALUES(?,?,?,?,?,?,unixepoch()+?)
		ON CONFLICT(client_id) DO UPDATE SET id=CASE
			WHEN exit_grants.gateway_id=excluded.gateway_id
				AND exit_grants.gateway_revision=excluded.gateway_revision
				AND exit_grants.client_credential_id=excluded.client_credential_id
				AND exit_grants.client_registration_seq=excluded.client_registration_seq
				AND exit_grants.expires_at>unixepoch()
			THEN exit_grants.id ELSE excluded.id END,
		gateway_id=excluded.gateway_id,gateway_revision=excluded.gateway_revision,
		client_credential_id=excluded.client_credential_id,
		client_registration_seq=excluded.client_registration_seq,expires_at=excluded.expires_at
		RETURNING id`, id.String(), gatewayID, revision, s.DeviceID, s.CredentialID, s.RegistrationSeq, exitGrantTTL).Scan(&grantID)
	if err != nil {
		return ExitGrant{}, err
	}
	grant, err := getExitGrant(ctx, tx, s, grantID)
	if err != nil {
		return ExitGrant{}, err
	}
	return grant, tx.Commit()
}

const exitGrantProjection = `SELECT id,gateway_id,client_id,
	gateway_seq,gateway_key,gateway_identity,
	client_registration_seq,client_key,client_identity,until_at-unixepoch()
	FROM active_exit_grants`

const exitGrantMembership = `((gateway_id=? AND gateway_credential_id=? AND gateway_seq=?)
	OR (client_id=? AND client_credential_id=? AND client_registration_seq=?))`

type exitGrantRow interface {
	Scan(...any) error
}

func scanExitGrant(row exitGrantRow, ownID string) (ExitGrant, error) {
	var g ExitGrant
	var gatewaySeq, clientSeq int64
	var gatewayKey, clientKey string
	var gatewayIdentity, clientIdentity sql.NullString
	err := row.Scan(&g.ID, &g.GatewayID, &g.ClientID, &gatewaySeq, &gatewayKey, &gatewayIdentity,
		&clientSeq, &clientKey, &clientIdentity, &g.Remaining)
	if errors.Is(err, sql.ErrNoRows) {
		return g, ErrExitUnavailable
	}
	if err != nil {
		return g, err
	}
	if ownID == g.GatewayID {
		g.PeerID, g.PeerRegistrationSeq, g.PeerPublicKey, g.PeerIdentityKey = g.ClientID, clientSeq, clientKey, clientIdentity.String
	} else {
		g.PeerID, g.PeerRegistrationSeq, g.PeerPublicKey, g.PeerIdentityKey = g.GatewayID, gatewaySeq, gatewayKey, gatewayIdentity.String
	}
	return g, nil
}

func getExitGrant(ctx context.Context, tx *sql.Tx, s ExitDeviceSession, id string) (ExitGrant, error) {
	row := tx.QueryRowContext(ctx, exitGrantProjection+` WHERE id=? AND `+exitGrantMembership,
		id, s.DeviceID, s.CredentialID, s.RegistrationSeq, s.DeviceID, s.CredentialID, s.RegistrationSeq)
	return scanExitGrant(row, s.DeviceID)
}

func (db *DB) ListExitGrants(ctx context.Context, s ExitDeviceSession) ([]ExitGrant, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := loadExitActor(ctx, tx, s); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, exitGrantProjection+` WHERE `+exitGrantMembership+
		` ORDER BY id`, s.DeviceID, s.CredentialID, s.RegistrationSeq, s.DeviceID, s.CredentialID, s.RegistrationSeq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	grants := make([]ExitGrant, 0)
	for rows.Next() {
		g, err := scanExitGrant(rows, s.DeviceID)
		if err != nil {
			return nil, err
		}
		grants = append(grants, g)
	}
	return grants, rows.Err()
}

func (db *DB) RenewExitGrant(ctx context.Context, s ExitDeviceSession, id string) (ExitGrant, error) {
	tx, err := db.beginExitWrite(ctx)
	if err != nil {
		return ExitGrant{}, err
	}
	defer tx.Rollback()
	g, err := getExitGrant(ctx, tx, s, id)
	if err != nil {
		return ExitGrant{}, err
	}
	if s.DeviceID != g.ClientID {
		return ExitGrant{}, ErrExitForbidden
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exit_grants SET expires_at=unixepoch()+? WHERE id=?`, exitGrantTTL, id); err != nil {
		return ExitGrant{}, err
	}
	g, err = getExitGrant(ctx, tx, s, id)
	if err != nil {
		return ExitGrant{}, err
	}
	return g, tx.Commit()
}

func (db *DB) RevokeExitGrant(ctx context.Context, s ExitDeviceSession, id string) error {
	tx, err := db.beginExitWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := loadExitActor(ctx, tx, s); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM exit_grants WHERE id=? AND
		((client_id=? AND client_credential_id=? AND client_registration_seq=?) OR
		EXISTS(SELECT 1 FROM exit_nodes x WHERE x.device_id=exit_grants.gateway_id
			AND x.device_id=? AND x.credential_id=? AND x.registration_seq=?))`,
		id, s.DeviceID, s.CredentialID, s.RegistrationSeq, s.DeviceID, s.CredentialID, s.RegistrationSeq)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrExitUnavailable
	}
	return tx.Commit()
}
