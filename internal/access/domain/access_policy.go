package domain

const (
	ReasonAllowed             = "allowed"
	ReasonUnknownCertificate  = "unknown_certificate"
	ReasonRevokedCertificate  = "revoked_certificate"
	ReasonInactiveEmployee    = "inactive_employee"
	ReasonEmployeeUnavailable = "employee_not_found"
)

type AccessInput struct {
	CertificateKnown   bool
	CertificateRevoked bool
	EmployeeActive     bool
}

type AccessDecision struct {
	Allowed bool
	Reason  string
}

type CertificateAccessPolicy struct{}

func (CertificateAccessPolicy) Evaluate(input AccessInput) AccessDecision {
	if !input.CertificateKnown {
		return AccessDecision{Allowed: false, Reason: ReasonUnknownCertificate}
	}
	if input.CertificateRevoked {
		return AccessDecision{Allowed: false, Reason: ReasonRevokedCertificate}
	}
	if !input.EmployeeActive {
		return AccessDecision{Allowed: false, Reason: ReasonInactiveEmployee}
	}

	return AccessDecision{Allowed: true, Reason: ReasonAllowed}
}
