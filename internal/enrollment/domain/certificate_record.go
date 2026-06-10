package domain

import (
	"errors"
	"time"
)

var ErrCertificateAlreadyRevoked = errors.New("certificate already revoked")

type CertificateStatus string

const (
	CertificateStatusActive  CertificateStatus = "active"
	CertificateStatusRevoked CertificateStatus = "revoked"
)

type CertificateRecord struct {
	id          string
	employeeID  string
	serial      string
	fingerprint string
	issuedAt    time.Time
	expiresAt   time.Time
	revokedAt   *time.Time
}

func NewCertificateRecord(id, employeeID, serial, fingerprint string, issuedAt, expiresAt time.Time) (*CertificateRecord, error) {
	if id == "" {
		return nil, errors.New("certificate id is required")
	}
	if employeeID == "" {
		return nil, errors.New("employee id is required")
	}
	if serial == "" {
		return nil, errors.New("serial number is required")
	}
	if fingerprint == "" {
		return nil, errors.New("fingerprint is required")
	}
	if expiresAt.Before(issuedAt) || expiresAt.Equal(issuedAt) {
		return nil, errors.New("certificate expiry must be after issue time")
	}

	return &CertificateRecord{
		id:          id,
		employeeID:  employeeID,
		serial:      serial,
		fingerprint: fingerprint,
		issuedAt:    issuedAt,
		expiresAt:   expiresAt,
	}, nil
}

func (c *CertificateRecord) ID() string {
	return c.id
}

func (c *CertificateRecord) EmployeeID() string {
	return c.employeeID
}

func (c *CertificateRecord) SerialNumber() string {
	return c.serial
}

func (c *CertificateRecord) Fingerprint() string {
	return c.fingerprint
}

func (c *CertificateRecord) IssuedAt() time.Time {
	return c.issuedAt
}

func (c *CertificateRecord) ExpiresAt() time.Time {
	return c.expiresAt
}

func (c *CertificateRecord) RevokedAt() *time.Time {
	return c.revokedAt
}

func (c *CertificateRecord) Status() CertificateStatus {
	if c.revokedAt != nil {
		return CertificateStatusRevoked
	}

	return CertificateStatusActive
}

func (c *CertificateRecord) IsRevoked() bool {
	return c.revokedAt != nil
}

func (c *CertificateRecord) Revoke(at time.Time) error {
	if c.revokedAt != nil {
		return ErrCertificateAlreadyRevoked
	}

	revokeTime := at.UTC()
	c.revokedAt = &revokeTime
	return nil
}

func (c *CertificateRecord) Clone() *CertificateRecord {
	clone := *c
	if c.revokedAt != nil {
		copyTime := *c.revokedAt
		clone.revokedAt = &copyTime
	}
	return &clone
}
