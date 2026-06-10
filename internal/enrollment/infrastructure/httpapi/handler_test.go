package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"certificate-platform/internal/enrollment/application"
	"certificate-platform/internal/enrollment/infrastructure/httpapi"
	"certificate-platform/internal/enrollment/infrastructure/memory"
	"certificate-platform/internal/shared/pki"
)

func TestEnrollmentHandlerRegistersEmployeesAndIssuesCertificates(t *testing.T) {
	handler := newEnrollmentHandler(t)

	registerBody := map[string]string{
		"employee_id": "emp-200",
		"full_name":   "Handler User",
		"email":       "handler@example.com",
	}
	registerResp := performJSONRequest(t, handler, http.MethodPost, "/employees", registerBody)
	if registerResp.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", registerResp.Code)
	}

	issueResp := performJSONRequest(t, handler, http.MethodPost, "/certificates", map[string]string{
		"employee_id": "emp-200",
	})
	if issueResp.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", issueResp.Code)
	}

	var payload map[string]any
	if err := json.Unmarshal(issueResp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unexpected JSON error: %v", err)
	}

	if payload["fingerprint"] == "" {
		t.Fatalf("expected fingerprint in payload, got %v", payload)
	}
	certificatePEM, ok := payload["certificate_pem"].(string)
	if !ok || len(certificatePEM) == 0 {
		t.Fatalf("expected certificate_pem string in payload, got %T", payload["certificate_pem"])
	}
	if len(certificatePEM) < len("-----BEGIN CERTIFICATE-----") || certificatePEM[:len("-----BEGIN CERTIFICATE-----")] != "-----BEGIN CERTIFICATE-----" {
		t.Fatalf("expected PEM certificate payload, got %q", certificatePEM)
	}
}

func TestEnrollmentHandlerRevokesCertificates(t *testing.T) {
	handler := newEnrollmentHandler(t)

	performJSONRequest(t, handler, http.MethodPost, "/employees", map[string]string{
		"employee_id": "emp-201",
		"full_name":   "Revoke User",
		"email":       "revoke@example.com",
	})

	issueResp := performJSONRequest(t, handler, http.MethodPost, "/certificates", map[string]string{
		"employee_id": "emp-201",
	})
	if issueResp.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", issueResp.Code)
	}

	var issued map[string]any
	if err := json.Unmarshal(issueResp.Body.Bytes(), &issued); err != nil {
		t.Fatalf("unexpected JSON error: %v", err)
	}

	revokeResp := performJSONRequest(t, handler, http.MethodPost, "/certificates/revoke", map[string]string{
		"fingerprint": issued["fingerprint"].(string),
	})
	if revokeResp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", revokeResp.Code)
	}
}

func newEnrollmentHandler(t *testing.T) http.Handler {
	t.Helper()

	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	service := application.NewService(
		memory.NewEmployeeRepository(),
		memory.NewCertificateRepository(),
		authority,
		fakeClock{now: time.Date(2026, 6, 10, 9, 0, 0, 0, time.UTC)},
	)

	return httpapi.NewHandler(service, authority.RootCertPEM())
}

func performJSONRequest(t *testing.T, handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()

	var encoded []byte
	var err error
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			t.Fatalf("unexpected marshal error: %v", err)
		}
	}

	req := httptest.NewRequest(method, path, bytes.NewReader(encoded))
	req.Header.Set("Content-Type", "application/json")

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	return resp
}

type fakeClock struct {
	now time.Time
}

func (f fakeClock) Now() time.Time {
	return f.now
}

var _ = context.Background
