package domain_test

import (
	"testing"

	"certificate-platform/internal/access/domain"
)

func TestAccessPolicyAllowsKnownActiveCertificateForActiveEmployee(t *testing.T) {
	policy := domain.CertificateAccessPolicy{}

	decision := policy.Evaluate(domain.AccessInput{
		CertificateKnown:   true,
		CertificateRevoked: false,
		EmployeeActive:     true,
	})

	if !decision.Allowed {
		t.Fatalf("expected access to be allowed, got decision: %+v", decision)
	}
}

func TestAccessPolicyDeniesRevokedOrUnknownCertificates(t *testing.T) {
	policy := domain.CertificateAccessPolicy{}

	revoked := policy.Evaluate(domain.AccessInput{
		CertificateKnown:   true,
		CertificateRevoked: true,
		EmployeeActive:     true,
	})
	if revoked.Allowed || revoked.Reason != domain.ReasonRevokedCertificate {
		t.Fatalf("expected revoked certificate denial, got %+v", revoked)
	}

	unknown := policy.Evaluate(domain.AccessInput{
		CertificateKnown:   false,
		CertificateRevoked: false,
		EmployeeActive:     true,
	})
	if unknown.Allowed || unknown.Reason != domain.ReasonUnknownCertificate {
		t.Fatalf("expected unknown certificate denial, got %+v", unknown)
	}
}

func TestAccessPolicyDeniesInactiveEmployees(t *testing.T) {
	policy := domain.CertificateAccessPolicy{}

	decision := policy.Evaluate(domain.AccessInput{
		CertificateKnown:   true,
		CertificateRevoked: false,
		EmployeeActive:     false,
	})

	if decision.Allowed || decision.Reason != domain.ReasonInactiveEmployee {
		t.Fatalf("expected inactive employee denial, got %+v", decision)
	}
}
