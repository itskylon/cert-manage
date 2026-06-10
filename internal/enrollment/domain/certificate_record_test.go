package domain_test

import (
	"errors"
	"testing"
	"time"

	"certificate-platform/internal/enrollment/domain"
)

func TestCertificateRecordRevocationChangesStatus(t *testing.T) {
	issuedAt := time.Date(2026, 6, 10, 0, 0, 0, 0, time.UTC)
	expiresAt := issuedAt.Add(90 * 24 * time.Hour)

	record, err := domain.NewCertificateRecord(
		"cert-001",
		"emp-001",
		"SERIAL-001",
		"FINGERPRINT-001",
		issuedAt,
		expiresAt,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if record.Status() != domain.CertificateStatusActive {
		t.Fatalf("expected status %q, got %q", domain.CertificateStatusActive, record.Status())
	}

	if err := record.Revoke(issuedAt.Add(time.Hour)); err != nil {
		t.Fatalf("unexpected revoke error: %v", err)
	}

	if record.Status() != domain.CertificateStatusRevoked {
		t.Fatalf("expected status %q, got %q", domain.CertificateStatusRevoked, record.Status())
	}
}

func TestCertificateRecordCannotBeRevokedTwice(t *testing.T) {
	issuedAt := time.Date(2026, 6, 10, 0, 0, 0, 0, time.UTC)
	expiresAt := issuedAt.Add(90 * 24 * time.Hour)

	record, err := domain.NewCertificateRecord(
		"cert-002",
		"emp-002",
		"SERIAL-002",
		"FINGERPRINT-002",
		issuedAt,
		expiresAt,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := record.Revoke(issuedAt.Add(time.Hour)); err != nil {
		t.Fatalf("unexpected first revoke error: %v", err)
	}

	if err := record.Revoke(issuedAt.Add(2 * time.Hour)); !errors.Is(err, domain.ErrCertificateAlreadyRevoked) {
		t.Fatalf("expected ErrCertificateAlreadyRevoked, got %v", err)
	}
}
