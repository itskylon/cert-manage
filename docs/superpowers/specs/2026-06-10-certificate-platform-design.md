# Certificate Platform Design

## Goal

Build a Go-based system that can issue employee client certificates and protect a company website with mutual TLS, while keeping the code organized with clear Domain-Driven Design boundaries.

## Scope

The initial implementation is a local, runnable skeleton that demonstrates:

- employee registration for certificate issuance
- internal certificate authority issuance
- certificate revocation at the business layer
- a protected website that requires a client certificate
- application-layer authorization that maps a client certificate to an active employee

The implementation intentionally avoids:

- production database integration
- external CA integration
- OCSP/CRL publishing to third-party infrastructure
- MDM integration
- UI flows beyond simple HTTP JSON endpoints

## Bounded Contexts

### Enrollment Context

Responsible for managing employee identity inside this service boundary and issuing client certificates.

Core concepts:

- `Employee`
- `EnrollmentRequest`
- `IssuedCertificate`
- `CertificateAuthority`

Key rules:

- only active employees can receive a certificate
- each issued certificate must be linked to exactly one employee
- the certificate subject and SAN data must carry a stable employee identifier
- the service records issuance metadata for later access checks and revocation

### Access Context

Responsible for deciding whether a presented client certificate is allowed to access the protected site.

Core concepts:

- `PresentedCertificate`
- `AccessDecision`
- `CertificateStatus`

Key rules:

- the TLS layer must require and verify a client certificate chain against the trusted CA
- the application layer must still check whether the certificate is known to the system
- revoked certificates must be denied even if the TLS handshake succeeds
- inactive employees must be denied even if their certificate is otherwise valid

## Tactical DDD Design

### Aggregates

#### Employee

Aggregate root for employee lifecycle and eligibility for certificate issuance.

State:

- employee ID
- full name
- email
- employment status

Behavior:

- activate
- suspend
- terminate
- check issuance eligibility

#### CertificateRecord

Aggregate root for the certificate lifecycle known to the business.

State:

- certificate ID
- employee ID
- serial number
- fingerprint
- issuance time
- expiration time
- revocation status

Behavior:

- mark revoked
- validate active status
- expose immutable audit metadata

### Domain Services

- `CertificateIssuer`: coordinates certificate creation using an abstract CA gateway
- `CertificateAccessPolicy`: evaluates whether a presented certificate is allowed

### Repositories

- `EmployeeRepository`
- `CertificateRepository`

The first implementation uses in-memory repositories to keep the project runnable without external dependencies.

## Application Layer

Use cases:

- `RegisterEmployee`
- `IssueEmployeeCertificate`
- `RevokeCertificate`
- `AuthorizeCertificateAccess`

The application layer translates HTTP requests into domain operations and shapes the output for handlers.

## Infrastructure Layer

### PKI

An internal CA adapter built on Go's standard library will:

- create a root CA for local development
- issue client certificates for employees
- issue a server certificate for the protected site

### HTTP

Two HTTP servers will be exposed:

- `enrollment-api`: admin-style JSON API for registering employees, issuing certificates, and revoking them
- `protected-site`: HTTPS server requiring client certificates

### TLS

The protected site will:

- use `RequireAndVerifyClientCert`
- trust only the local root CA
- pass the verified certificate to the access application service

## Project Layout

```text
cmd/
  enrollment-api/
  protected-site/
internal/
  enrollment/
    domain/
    application/
    infrastructure/
  access/
    domain/
    application/
  shared/
    kernel/
    pki/
    httpx/
test/
```

## Data Flow

1. Admin registers an employee.
2. Admin requests certificate issuance for that employee.
3. The enrollment application validates the employee and creates a certificate record.
4. The PKI adapter issues a client certificate embedding the employee ID in SAN URI form.
5. A client uses the certificate to connect to the protected site over TLS.
6. The TLS layer verifies the certificate chain.
7. The access application service resolves the certificate fingerprint/serial against the repository.
8. The service allows or denies the request based on certificate status and employee status.

## Testing Strategy

- domain tests for employee eligibility and certificate lifecycle
- application tests for issuance and authorization flows
- integration-style tests for HTTP handlers where useful
- smoke test to prove the protected site TLS config requires client certificates

## Non-Goals For This Iteration

- persistent storage
- distributed deployment
- full audit export
- real browser/client packaging
- automatic renewal workflows

## Acceptance Criteria

- `go test ./...` passes
- a developer can run the API and protected site locally
- certificate issuance produces PEM artifacts for a client and server
- a request without a trusted client certificate cannot access the protected site
- a revoked certificate is denied by the application layer
