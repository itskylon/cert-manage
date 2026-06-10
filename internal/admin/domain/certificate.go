package domain

import (
	"errors"
	"time"
)

type AdminCertificateStatus string

const (
	AdminCertificateStatusActive  AdminCertificateStatus = "active"
	AdminCertificateStatusRevoked AdminCertificateStatus = "revoked"
)

type AdminCertificate struct {
	id          string
	username    string
	serial      string
	fingerprint string
	issuedAt    time.Time
	expiresAt   time.Time
	revokedAt   *time.Time
	certPEM     string
	keyPEM      string
	rootCAPEM   string
	subjectURI  string
}

func NewAdminCertificate(
	id string,
	username string,
	serial string,
	fingerprint string,
	issuedAt time.Time,
	expiresAt time.Time,
	certPEM string,
	keyPEM string,
	rootCAPEM string,
	subjectURI string,
) (*AdminCertificate, error) {
	if id == "" {
		return nil, errors.New("admin certificate id is required")
	}
	if username == "" {
		return nil, errors.New("admin username is required")
	}
	if serial == "" {
		return nil, errors.New("admin certificate serial is required")
	}
	if fingerprint == "" {
		return nil, errors.New("admin certificate fingerprint is required")
	}
	if certPEM == "" || keyPEM == "" || rootCAPEM == "" {
		return nil, errors.New("admin certificate material is required")
	}
	if subjectURI == "" {
		return nil, errors.New("admin certificate subject uri is required")
	}
	if !expiresAt.After(issuedAt) {
		return nil, errors.New("admin certificate expiry must be after issue time")
	}

	return &AdminCertificate{
		id:          id,
		username:    username,
		serial:      serial,
		fingerprint: fingerprint,
		issuedAt:    issuedAt.UTC(),
		expiresAt:   expiresAt.UTC(),
		certPEM:     certPEM,
		keyPEM:      keyPEM,
		rootCAPEM:   rootCAPEM,
		subjectURI:  subjectURI,
	}, nil
}

func (c *AdminCertificate) ID() string {
	return c.id
}

func (c *AdminCertificate) Username() string {
	return c.username
}

func (c *AdminCertificate) SerialNumber() string {
	return c.serial
}

func (c *AdminCertificate) Fingerprint() string {
	return c.fingerprint
}

func (c *AdminCertificate) IssuedAt() time.Time {
	return c.issuedAt
}

func (c *AdminCertificate) ExpiresAt() time.Time {
	return c.expiresAt
}

func (c *AdminCertificate) RevokedAt() *time.Time {
	return c.revokedAt
}

func (c *AdminCertificate) CertificatePEM() string {
	return c.certPEM
}

func (c *AdminCertificate) KeyPEM() string {
	return c.keyPEM
}

func (c *AdminCertificate) RootCAPEM() string {
	return c.rootCAPEM
}

func (c *AdminCertificate) SubjectURI() string {
	return c.subjectURI
}

func (c *AdminCertificate) Status() AdminCertificateStatus {
	if c.revokedAt != nil {
		return AdminCertificateStatusRevoked
	}
	return AdminCertificateStatusActive
}

func (c *AdminCertificate) IsRevoked() bool {
	return c.revokedAt != nil
}

func (c *AdminCertificate) Revoke(at time.Time) error {
	if c.revokedAt != nil {
		return ErrAdminCertificateAlreadyRevoked
	}
	revokeTime := at.UTC()
	c.revokedAt = &revokeTime
	return nil
}

func (c *AdminCertificate) Clone() *AdminCertificate {
	clone := *c
	if c.revokedAt != nil {
		copyTime := *c.revokedAt
		clone.revokedAt = &copyTime
	}
	return &clone
}
