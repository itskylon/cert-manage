package httpapi

import (
	"net/http"

	"certificate-platform/internal/access/application"
	"certificate-platform/internal/shared/pki"
)

func NewProtectedHandler(service *application.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "client certificate required",
			})
			return
		}

		fingerprint := pki.FingerprintSHA256(r.TLS.PeerCertificates[0])
		result, err := service.Authorize(r.Context(), application.AuthorizeCertificateCommand{
			Fingerprint: fingerprint,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": err.Error(),
			})
			return
		}

		if !result.Allowed {
			writeJSON(w, http.StatusForbidden, result)
			return
		}

		writeJSON(w, http.StatusOK, map[string]string{
			"message":     "client certificate accepted",
			"employee_id": result.EmployeeID,
			"full_name":   result.FullName,
		})
	})
}
