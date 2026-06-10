package pki_test

import (
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"testing"

	"certificate-platform/internal/shared/pki"
)

func TestLocalAuthorityIssuesEmployeeCertificateWithEmployeeIDURI(t *testing.T) {
	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	bundle, err := authority.IssueEmployeeCertificate(pki.EmployeeCertificateRequest{
		EmployeeID: "emp-123",
		FullName:   "Alice Doe",
		Email:      "alice@example.com",
	})
	if err != nil {
		t.Fatalf("unexpected issue error: %v", err)
	}

	cert := mustParseCertificate(t, bundle.CertificatePEM)
	expectedURI := &url.URL{Scheme: "spiffe", Host: "company.local", Path: "/employees/emp-123"}

	if len(cert.URIs) != 1 {
		t.Fatalf("expected one SAN URI, got %d", len(cert.URIs))
	}

	if cert.URIs[0].String() != expectedURI.String() {
		t.Fatalf("expected SAN URI %q, got %q", expectedURI.String(), cert.URIs[0].String())
	}
}

func TestLocalAuthorityIssuesCertificatesThatChainBackToRoot(t *testing.T) {
	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	serverBundle, err := authority.IssueServerCertificate("protected.local")
	if err != nil {
		t.Fatalf("unexpected server issue error: %v", err)
	}

	clientBundle, err := authority.IssueEmployeeCertificate(pki.EmployeeCertificateRequest{
		EmployeeID: "emp-456",
		FullName:   "Bob Doe",
		Email:      "bob@example.com",
	})
	if err != nil {
		t.Fatalf("unexpected client issue error: %v", err)
	}

	rootPool := x509.NewCertPool()
	if ok := rootPool.AppendCertsFromPEM(authority.RootCertPEM()); !ok {
		t.Fatal("expected root CA PEM to be parseable")
	}

	for name, pemBytes := range map[string][]byte{
		"server": serverBundle.CertificatePEM,
		"client": clientBundle.CertificatePEM,
	} {
		cert := mustParseCertificate(t, pemBytes)
		verifyOptions := x509.VerifyOptions{Roots: rootPool}
		if name == "client" {
			verifyOptions.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		if _, err := cert.Verify(verifyOptions); err != nil {
			t.Fatalf("expected %s certificate to verify against root: %v", name, err)
		}
	}
}

func TestLocalAuthoritySerialNumbersDoNotRepeatAcrossInstances(t *testing.T) {
	firstAuthority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected first authority error: %v", err)
	}

	secondAuthority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected second authority error: %v", err)
	}

	firstIssued, err := firstAuthority.IssueEmployeeCertificate(pki.EmployeeCertificateRequest{
		EmployeeID: "emp-001",
		FullName:   "Alice Doe",
		Email:      "alice@example.com",
	})
	if err != nil {
		t.Fatalf("unexpected first issue error: %v", err)
	}

	secondIssued, err := secondAuthority.IssueEmployeeCertificate(pki.EmployeeCertificateRequest{
		EmployeeID: "emp-002",
		FullName:   "Bob Doe",
		Email:      "bob@example.com",
	})
	if err != nil {
		t.Fatalf("unexpected second issue error: %v", err)
	}

	if firstIssued.SerialNumber == secondIssued.SerialNumber {
		t.Fatalf("expected unique serial numbers across authority instances, got duplicate %q", firstIssued.SerialNumber)
	}
}

func mustParseCertificate(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("expected PEM certificate block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}

	return cert
}
