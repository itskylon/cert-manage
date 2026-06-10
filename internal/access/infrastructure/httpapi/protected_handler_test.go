package httpapi_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	accessapplication "certificate-platform/internal/access/application"
	accesshttp "certificate-platform/internal/access/infrastructure/httpapi"
	enrollmentapplication "certificate-platform/internal/enrollment/application"
	"certificate-platform/internal/enrollment/infrastructure/memory"
	"certificate-platform/internal/shared/pki"
)

func TestProtectedHandlerRequiresAuthorizedCertificate(t *testing.T) {
	handler, cert := newProtectedHandlerFixture(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
	}

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.Code)
	}
}

func TestProtectedHandlerRejectsRequestsWithoutTLSCertificate(t *testing.T) {
	handler, _ := newProtectedHandlerFixture(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.Code)
	}
}

func TestMTLSServerConfigRejectsMissingClientCertificate(t *testing.T) {
	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	serverBundle, err := authority.IssueServerCertificate("protected.local")
	if err != nil {
		t.Fatalf("unexpected issue error: %v", err)
	}

	serverCert, err := tls.X509KeyPair(serverBundle.CertificatePEM, serverBundle.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("unexpected key pair error: %v", err)
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = accesshttp.NewMutualTLSServerConfig(serverCert, authority.RootPool())
	server.StartTLS()
	defer server.Close()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    authority.RootPool(),
				ServerName: "protected.local",
			},
		},
	}

	if _, err := client.Get(server.URL); err == nil {
		t.Fatal("expected TLS handshake failure without client certificate")
	}
}

func newProtectedHandlerFixture(t *testing.T) (http.Handler, *x509.Certificate) {
	t.Helper()

	employeeRepo := memory.NewEmployeeRepository()
	certificateRepo := memory.NewCertificateRepository()
	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	enrollmentService := enrollmentapplication.NewService(
		employeeRepo,
		certificateRepo,
		authority,
		fakeClock{now: time.Date(2026, 6, 10, 9, 0, 0, 0, time.UTC)},
	)

	if _, err := enrollmentService.RegisterEmployee(context.Background(), enrollmentapplication.RegisterEmployeeCommand{
		EmployeeID: "emp-300",
		FullName:   "Protected User",
		Email:      "protected@example.com",
	}); err != nil {
		t.Fatalf("unexpected register error: %v", err)
	}

	issued, err := enrollmentService.IssueEmployeeCertificate(context.Background(), enrollmentapplication.IssueEmployeeCertificateCommand{
		EmployeeID: "emp-300",
	})
	if err != nil {
		t.Fatalf("unexpected issue error: %v", err)
	}

	cert := mustParseCertificate(t, []byte(issued.CertificatePEM))
	handler := accesshttp.NewProtectedHandler(accessapplication.NewService(employeeRepo, certificateRepo))
	return handler, cert
}

func mustParseCertificate(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("expected PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}

	return cert
}

type fakeClock struct {
	now time.Time
}

func (f fakeClock) Now() time.Time {
	return f.now
}
