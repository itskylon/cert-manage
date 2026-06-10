package httpapi_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"certificate-platform/internal/admin/application"
	"certificate-platform/internal/admin/infrastructure/httpapi"
	"certificate-platform/internal/admin/infrastructure/memory"
	enrollmentmemory "certificate-platform/internal/enrollment/infrastructure/memory"
	"certificate-platform/internal/shared/pki"
)

func TestAdminHandlerRequiresCertificateAndPasswordForLogin(t *testing.T) {
	handler, cert, fingerprint := newAdminHandlerFixture(t)

	loginBody := map[string]string{
		"username": "root-admin",
		"password": "change-me-now",
		"locale":   "en-US",
	}

	req := newJSONRequest(t, http.MethodPost, "/api/admin/auth/login", loginBody)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
	}
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d with body %s", resp.Code, resp.Body.String())
	}

	cookie := resp.Result().Cookies()[0]
	meReq := httptest.NewRequest(http.MethodGet, "/api/admin/auth/me", nil)
	meReq.AddCookie(cookie)
	meReq.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
	}
	meResp := httptest.NewRecorder()
	handler.ServeHTTP(meResp, meReq)
	if meResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for me endpoint, got %d body=%s", meResp.Code, meResp.Body.String())
	}

	var mePayload map[string]any
	if err := json.Unmarshal(meResp.Body.Bytes(), &mePayload); err != nil {
		t.Fatalf("unexpected json error: %v", err)
	}
	if mePayload["username"] != "root-admin" {
		t.Fatalf("expected username root-admin, got %v", mePayload["username"])
	}
	if mePayload["certificate_fingerprint"] != fingerprint {
		t.Fatalf("expected fingerprint %s, got %v", fingerprint, mePayload["certificate_fingerprint"])
	}
}

func TestAdminDownloadEndpointUsesLocalizedFilename(t *testing.T) {
	handler, cert, _ := newAdminHandlerFixture(t)

	loginReq := newJSONRequest(t, http.MethodPost, "/api/admin/auth/login", map[string]string{
		"username": "root-admin",
		"password": "change-me-now",
		"locale":   "zh-CN",
	})
	loginReq.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
	}
	loginResp := httptest.NewRecorder()
	handler.ServeHTTP(loginResp, loginReq)
	if loginResp.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d body=%s", loginResp.Code, loginResp.Body.String())
	}
	cookie := loginResp.Result().Cookies()[0]

	downloadReq := httptest.NewRequest(http.MethodGet, "/api/admin/certificates/admin/root-admin/download?locale=zh-CN", nil)
	downloadReq.AddCookie(cookie)
	downloadReq.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
	}
	downloadResp := httptest.NewRecorder()
	handler.ServeHTTP(downloadResp, downloadReq)

	if downloadResp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", downloadResp.Code, downloadResp.Body.String())
	}
	if got := downloadResp.Header().Get("Content-Disposition"); got != `attachment; filename="管理员证书-root-admin.zip"` {
		t.Fatalf("expected localized content disposition, got %s", got)
	}

	zr, err := zip.NewReader(bytes.NewReader(downloadResp.Body.Bytes()), int64(downloadResp.Body.Len()))
	if err != nil {
		t.Fatalf("unexpected zip error: %v", err)
	}
	if len(zr.File) == 0 {
		t.Fatal("expected zip entries")
	}
}

func newAdminHandlerFixture(t *testing.T) (http.Handler, *x509.Certificate, string) {
	t.Helper()

	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	service := application.NewService(
		memory.NewAdminAccountRepository(),
		memory.NewRoleRepository(),
		memory.NewAdminCertificateRepository(),
		memory.NewAuditRepository(),
		enrollmentmemory.NewEmployeeRepository(),
		enrollmentmemory.NewCertificateRepository(),
		authority,
		fakeClock{now: time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)},
	)

	bootstrap, err := service.BootstrapDefaultSuperAdmin(context.Background(), application.BootstrapDefaultSuperAdminCommand{
		Username:    "root-admin",
		Password:    "change-me-now",
		DisplayName: "Root Admin",
		Email:       "root@example.com",
		Locale:      "en-US",
	})
	if err != nil {
		t.Fatalf("unexpected bootstrap error: %v", err)
	}

	cert := mustParseCertificate(t, []byte(bootstrap.CertificatePEM))
	handler := httpapi.NewHandler(service, "test-secret")
	return handler, cert, bootstrap.CertificateFingerprint
}

func newJSONRequest(t *testing.T, method, path string, body any) *http.Request {
	t.Helper()

	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("unexpected marshal error: %v", err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(encoded))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func mustParseCertificate(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("expected pem block")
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
