package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"certificate-platform/internal/enrollment/application"
	enrollmentdomain "certificate-platform/internal/enrollment/domain"
	"certificate-platform/internal/shared/kernel"
)

type Handler struct {
	service   *application.Service
	rootCAPEM []byte
	mux       *http.ServeMux
}

func NewHandler(service *application.Service, rootCAPEM []byte) http.Handler {
	handler := &Handler{
		service:   service,
		rootCAPEM: append([]byte(nil), rootCAPEM...),
		mux:       http.NewServeMux(),
	}

	handler.mux.HandleFunc("/employees", handler.handleEmployees)
	handler.mux.HandleFunc("/certificates", handler.handleCertificates)
	handler.mux.HandleFunc("/certificates/revoke", handler.handleCertificateRevocation)
	handler.mux.HandleFunc("/ca/root", handler.handleRootCA)
	return handler
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleEmployees(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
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

	employee, err := h.service.RegisterEmployee(r.Context(), application.RegisterEmployeeCommand{
		EmployeeID: payload.EmployeeID,
		FullName:   payload.FullName,
		Email:      payload.Email,
	})
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	writeJSON(w, http.StatusCreated, employee)
}

func (h *Handler) handleCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var payload struct {
		EmployeeID string `json:"employee_id"`
	}

	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	result, err := h.service.IssueEmployeeCertificate(r.Context(), application.IssueEmployeeCertificateCommand{
		EmployeeID: payload.EmployeeID,
	})
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	writeJSON(w, http.StatusCreated, result)
}

func (h *Handler) handleCertificateRevocation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var payload struct {
		Fingerprint string `json:"fingerprint"`
	}

	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	record, err := h.service.RevokeCertificate(r.Context(), application.RevokeCertificateCommand{
		Fingerprint: payload.Fingerprint,
	})
	if err != nil {
		writeError(w, statusForError(err), err)
		return
	}

	writeJSON(w, http.StatusOK, record)
}

func (h *Handler) handleRootCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"root_ca_pem": string(h.rootCAPEM),
	})
}

func statusForError(err error) int {
	switch {
	case errors.Is(err, kernel.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, enrollmentdomain.ErrEmployeeNotEligible):
		return http.StatusConflict
	case errors.Is(err, enrollmentdomain.ErrCertificateAlreadyRevoked):
		return http.StatusConflict
	default:
		return http.StatusBadRequest
	}
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{
		"error": err.Error(),
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
