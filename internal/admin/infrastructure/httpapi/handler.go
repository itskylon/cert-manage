package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"certificate-platform/internal/admin/application"
	enrollmentapplication "certificate-platform/internal/enrollment/application"
	"certificate-platform/internal/shared/kernel"
	"certificate-platform/internal/shared/pki"
)

const sessionCookieName = "cert_platform_admin_session"

type HandlerOption func(*Handler)

type Handler struct {
	service       *application.Service
	enrollment    *enrollmentapplication.Service
	sessionSecret []byte
	mux           *http.ServeMux
}

func NewHandler(service *application.Service, sessionSecret string, options ...HandlerOption) http.Handler {
	handler := &Handler{
		service:       service,
		sessionSecret: []byte(sessionSecret),
		mux:           http.NewServeMux(),
	}
	for _, option := range options {
		option(handler)
	}

	handler.mux.HandleFunc("/api/admin/auth/login", handler.handleLogin)
	handler.mux.HandleFunc("/api/admin/auth/logout", handler.handleLogout)
	handler.mux.HandleFunc("/api/admin/auth/me", handler.handleCurrentSession)
	handler.mux.HandleFunc("/api/admin/dashboard", handler.handleDashboard)
	handler.mux.HandleFunc("/api/admin/employees", handler.handleEmployees)
	handler.mux.HandleFunc("/api/admin/employees/", handler.handleEmployeeActions)
	handler.mux.HandleFunc("/api/admin/certificates", handler.handleCertificates)
	handler.mux.HandleFunc("/api/admin/certificates/revoke", handler.handleCertificateRevocation)
	handler.mux.HandleFunc("/api/admin/roles", handler.handleRoles)
	handler.mux.HandleFunc("/api/admin/audit-logs", handler.handleAuditLogs)
	handler.mux.HandleFunc("/api/admin/certificates/admin/", handler.handleAdminCertificateDownload)
	return handler
}

func WithEnrollmentService(service *enrollmentapplication.Service) HandlerOption {
	return func(handler *Handler) {
		handler.enrollment = service
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Locale   string `json:"locale"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	fingerprint, err := clientFingerprint(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err)
		return
	}

	session, err := h.service.Login(r.Context(), application.LoginCommand{
		Username:               payload.Username,
		Password:               payload.Password,
		CertificateFingerprint: fingerprint,
		Locale:                 payload.Locale,
	})
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	token, err := h.issueSessionToken(session)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((12 * time.Hour).Seconds()),
	})
	writeJSON(w, http.StatusOK, session)
}

func (h *Handler) handleCurrentSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	session, err := h.requireSession(r)
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}
	writeJSON(w, http.StatusOK, session)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if h.enrollment == nil {
		writeError(w, http.StatusNotImplemented, errors.New("enrollment service not configured"))
		return
	}
	session, err := h.requirePermission(r, "dashboard:read")
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	employees, err := h.enrollment.ListEmployees(r.Context(), enrollmentapplication.ListEmployeesQuery{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	employeeCerts, err := h.enrollment.ListCertificates(r.Context(), enrollmentapplication.ListCertificatesQuery{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	adminCerts, err := h.service.ListAdminCertificates(r.Context(), "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	auditLogs, err := h.service.ListAuditEntries(r.Context(), session.Locale)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	stats := map[string]int{
		"employees_total":          len(employees),
		"employees_active":         countByEmployeeStatus(employees, "active"),
		"employees_suspended":      countByEmployeeStatus(employees, "suspended"),
		"employee_certificates":    len(employeeCerts),
		"employee_certificates_on": countByCertificateStatus(employeeCerts, "active"),
		"admin_certificates":       len(adminCerts),
		"admin_certificates_on":    countByAdminCertificateStatus(adminCerts, "active"),
		"audit_events":             len(auditLogs),
	}
	writeJSON(w, http.StatusOK, map[string]any{"stats": stats})
}

func (h *Handler) handleEmployees(w http.ResponseWriter, r *http.Request) {
	if h.enrollment == nil {
		writeError(w, http.StatusNotImplemented, errors.New("enrollment service not configured"))
		return
	}

	switch r.Method {
	case http.MethodGet:
		if _, err := h.requirePermission(r, "employee:read"); err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		items, err := h.enrollment.ListEmployees(r.Context(), enrollmentapplication.ListEmployeesQuery{
			Query:  r.URL.Query().Get("query"),
			Status: r.URL.Query().Get("status"),
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case http.MethodPost:
		if _, err := h.requirePermission(r, "employee:create"); err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		var payload struct {
			EmployeeID string `json:"employee_id"`
			FullName   string `json:"full_name"`
			Email      string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		item, err := h.enrollment.RegisterEmployee(r.Context(), enrollmentapplication.RegisterEmployeeCommand{
			EmployeeID: payload.EmployeeID,
			FullName:   payload.FullName,
			Email:      payload.Email,
		})
		if err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		writeJSON(w, http.StatusCreated, item)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleEmployeeActions(w http.ResponseWriter, r *http.Request) {
	if h.enrollment == nil {
		writeError(w, http.StatusNotImplemented, errors.New("enrollment service not configured"))
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/api/admin/employees/")
	employeeID, action, ok := strings.Cut(path, "/")
	if !ok || employeeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("employee path is invalid"))
		return
	}

	switch {
	case action == "certificates" && r.Method == http.MethodPost:
		if _, err := h.requirePermission(r, "certificate:issue"); err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		record, err := h.enrollment.IssueEmployeeCertificate(r.Context(), enrollmentapplication.IssueEmployeeCertificateCommand{
			EmployeeID: employeeID,
		})
		if err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		writeJSON(w, http.StatusCreated, record)
	case action == "suspend" && r.Method == http.MethodPost:
		if _, err := h.requirePermission(r, "employee:suspend"); err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		if err := h.enrollment.SuspendEmployee(r.Context(), employeeID); err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"employee_id": employeeID, "status": "suspended"})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = "employee"
	}
	if _, err := h.requirePermission(r, "certificate:read"); err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	switch scope {
	case "employee":
		if h.enrollment == nil {
			writeError(w, http.StatusNotImplemented, errors.New("enrollment service not configured"))
			return
		}
		items, err := h.enrollment.ListCertificates(r.Context(), enrollmentapplication.ListCertificatesQuery{
			EmployeeID: r.URL.Query().Get("employee_id"),
			Status:     r.URL.Query().Get("status"),
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"scope": scope, "items": items})
	case "admin":
		items, err := h.service.ListAdminCertificates(r.Context(), r.URL.Query().Get("username"))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"scope": scope, "items": items})
	default:
		writeError(w, http.StatusBadRequest, errors.New("unknown certificate scope"))
	}
}

func (h *Handler) handleCertificateRevocation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	session, err := h.requirePermission(r, "certificate:revoke")
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	var payload struct {
		Scope       string `json:"scope"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if payload.Scope == "" {
		payload.Scope = "employee"
	}

	switch payload.Scope {
	case "employee":
		if h.enrollment == nil {
			writeError(w, http.StatusNotImplemented, errors.New("enrollment service not configured"))
			return
		}
		item, err := h.enrollment.RevokeCertificate(r.Context(), enrollmentapplication.RevokeCertificateCommand{
			Fingerprint: payload.Fingerprint,
		})
		if err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	case "admin":
		item, err := h.service.RevokeAdminCertificate(r.Context(), application.RevokeAdminCertificateCommand{
			Fingerprint: payload.Fingerprint,
			Actor:       session.Username,
		})
		if err != nil {
			writeError(w, statusForError(err), err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	default:
		writeError(w, http.StatusBadRequest, errors.New("unknown certificate scope"))
	}
}

func (h *Handler) handleRoles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, err := h.requirePermission(r, "rbac:read"); err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	result, err := h.service.ListRoles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": result})
}

func (h *Handler) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	session, err := h.requirePermission(r, "audit:read")
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	entries, err := h.service.ListAuditEntries(r.Context(), session.Locale)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": entries})
}

func (h *Handler) handleAdminCertificateDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	if _, err := h.requirePermission(r, "certificate:download"); err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/api/admin/certificates/admin/")
	username, _, _ := strings.Cut(path, "/")
	if username == "" {
		writeError(w, http.StatusBadRequest, errors.New("admin username is required"))
		return
	}

	bundle, err := h.service.BuildLatestAdminCertificateDownload(r.Context(), username, r.URL.Query().Get("locale"))
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", bundle.FileName))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bundle.ZipBytes)
}

func (h *Handler) requireSession(r *http.Request) (application.SessionDTO, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return application.SessionDTO{}, application.ErrInvalidCredentials
	}

	claims, err := h.parseSessionToken(cookie.Value)
	if err != nil {
		return application.SessionDTO{}, application.ErrInvalidCredentials
	}
	if claims.ExpiresAt.Before(time.Now().UTC()) {
		return application.SessionDTO{}, application.ErrInvalidCredentials
	}

	fingerprint, err := clientFingerprint(r)
	if err != nil {
		return application.SessionDTO{}, err
	}
	if claims.CertificateFingerprint != fingerprint {
		return application.SessionDTO{}, application.ErrInvalidCredentials
	}

	return h.service.GetSession(r.Context(), claims.Username, claims.CertificateFingerprint, claims.Locale)
}

func (h *Handler) requirePermission(r *http.Request, permission string) (application.SessionDTO, error) {
	session, err := h.requireSession(r)
	if err != nil {
		return application.SessionDTO{}, err
	}
	for _, granted := range session.Permissions {
		if granted == permission {
			return session, nil
		}
	}
	return application.SessionDTO{}, application.ErrPermissionDenied
}

type sessionClaims struct {
	Username               string    `json:"username"`
	CertificateFingerprint string    `json:"certificate_fingerprint"`
	Locale                 string    `json:"locale"`
	ExpiresAt              time.Time `json:"expires_at"`
}

func (h *Handler) issueSessionToken(session application.SessionDTO) (string, error) {
	claims := sessionClaims{
		Username:               session.Username,
		CertificateFingerprint: session.CertificateFingerprint,
		Locale:                 session.Locale,
		ExpiresAt:              time.Now().UTC().Add(12 * time.Hour),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal session claims: %w", err)
	}
	signature := signSession(h.sessionSecret, payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + signature, nil
}

func (h *Handler) parseSessionToken(token string) (sessionClaims, error) {
	payloadPart, signaturePart, ok := strings.Cut(token, ".")
	if !ok {
		return sessionClaims{}, errors.New("invalid session token")
	}

	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return sessionClaims{}, fmt.Errorf("decode session payload: %w", err)
	}
	expected := signSession(h.sessionSecret, payload)
	if !hmac.Equal([]byte(expected), []byte(signaturePart)) {
		return sessionClaims{}, errors.New("invalid session signature")
	}

	var claims sessionClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return sessionClaims{}, fmt.Errorf("unmarshal session claims: %w", err)
	}
	return claims, nil
}

func signSession(secret, payload []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func clientFingerprint(r *http.Request) (string, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", application.ErrClientCertificateGap
	}
	return pki.FingerprintSHA256(r.TLS.PeerCertificates[0]), nil
}

func statusForError(err error) int {
	switch {
	case errors.Is(err, application.ErrClientCertificateGap):
		return http.StatusUnauthorized
	case errors.Is(err, application.ErrInvalidCredentials):
		return http.StatusUnauthorized
	case errors.Is(err, application.ErrAdminDisabled):
		return http.StatusForbidden
	case errors.Is(err, application.ErrPermissionDenied):
		return http.StatusForbidden
	case errors.Is(err, kernel.ErrNotFound):
		return http.StatusNotFound
	default:
		return http.StatusBadRequest
	}
}

func countByEmployeeStatus(items []enrollmentapplication.EmployeeDTO, status string) int {
	total := 0
	for _, item := range items {
		if item.Status == status {
			total++
		}
	}
	return total
}

func countByCertificateStatus(items []enrollmentapplication.CertificateRecordDTO, status string) int {
	total := 0
	for _, item := range items {
		if item.Status == status {
			total++
		}
	}
	return total
}

func countByAdminCertificateStatus(items []application.AdminCertificateDTO, status string) int {
	total := 0
	for _, item := range items {
		if item.Status == status {
			total++
		}
	}
	return total
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
