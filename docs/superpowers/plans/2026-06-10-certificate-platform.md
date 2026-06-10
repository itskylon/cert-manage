# Certificate Platform Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a runnable Go DDD skeleton that issues employee client certificates and protects a website with mutual TLS.

**Architecture:** Use two bounded contexts, `enrollment` and `access`, with in-memory repositories and a standard-library PKI adapter. Keep the TLS handshake strict at the transport layer and perform business authorization in the application layer after certificate verification succeeds.

**Tech Stack:** Go 1.26, net/http, crypto/tls, crypto/x509, standard library only

---

### Task 1: Initialize module and shared layout

**Files:**
- Create: `go.mod`
- Create: `internal/shared/kernel/errors.go`
- Create: `internal/shared/kernel/time.go`

- [ ] **Step 1: Write the failing test**

```go
package kernel_test

import "testing"

func TestSharedKernelPlaceholder(t *testing.T) {
	t.Fatal("shared kernel package not implemented")
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./...`
Expected: FAIL because the shared kernel scaffolding does not exist yet.

- [ ] **Step 3: Write minimal implementation**

Create the module and minimal shared helpers for domain-safe errors and clock abstraction.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./...`
Expected: PASS for the shared kernel placeholder and compile of the new module.

### Task 2: Add enrollment domain tests and model

**Files:**
- Create: `internal/enrollment/domain/employee.go`
- Create: `internal/enrollment/domain/certificate_record.go`
- Create: `internal/enrollment/domain/repository.go`
- Create: `internal/enrollment/domain/employee_test.go`
- Create: `internal/enrollment/domain/certificate_record_test.go`

- [ ] **Step 1: Write the failing tests**

Add tests for:
- active employees are eligible for certificate issuance
- suspended or terminated employees are not eligible
- revoking a certificate changes its status and blocks re-revocation

- [ ] **Step 2: Run test to verify they fail**

Run: `go test ./internal/enrollment/domain -v`
Expected: FAIL because the domain types do not exist yet.

- [ ] **Step 3: Write minimal implementation**

Implement focused aggregates with explicit constructors and guard clauses.

- [ ] **Step 4: Run test to verify they pass**

Run: `go test ./internal/enrollment/domain -v`
Expected: PASS

### Task 3: Add access policy tests and model

**Files:**
- Create: `internal/access/domain/access_policy.go`
- Create: `internal/access/domain/access_policy_test.go`

- [ ] **Step 1: Write the failing tests**

Add tests for:
- known active certificate and active employee are allowed
- revoked certificate is denied
- inactive employee is denied
- unknown certificate is denied

- [ ] **Step 2: Run test to verify they fail**

Run: `go test ./internal/access/domain -v`
Expected: FAIL because the policy and DTOs do not exist yet.

- [ ] **Step 3: Write minimal implementation**

Implement an explicit access decision model and domain service.

- [ ] **Step 4: Run test to verify they pass**

Run: `go test ./internal/access/domain -v`
Expected: PASS

### Task 4: Add PKI adapter tests and implementation

**Files:**
- Create: `internal/shared/pki/authority.go`
- Create: `internal/shared/pki/authority_test.go`

- [ ] **Step 1: Write the failing tests**

Add tests for:
- local CA bootstraps root and server materials
- issued employee certificate contains the employee ID SAN URI
- issued certificates chain back to the trusted root

- [ ] **Step 2: Run test to verify they fail**

Run: `go test ./internal/shared/pki -v`
Expected: FAIL because the authority is not implemented.

- [ ] **Step 3: Write minimal implementation**

Implement a local CA using `crypto/x509` and `crypto/ecdsa`.

- [ ] **Step 4: Run test to verify they pass**

Run: `go test ./internal/shared/pki -v`
Expected: PASS

### Task 5: Add enrollment application tests and services

**Files:**
- Create: `internal/enrollment/application/service.go`
- Create: `internal/enrollment/application/service_test.go`
- Create: `internal/enrollment/infrastructure/memory/repositories.go`

- [ ] **Step 1: Write the failing tests**

Add tests for:
- register employee persists a new aggregate
- issue certificate creates a certificate record and PEM bundle
- issuing for inactive employee fails
- revoke certificate updates repository state

- [ ] **Step 2: Run test to verify they fail**

Run: `go test ./internal/enrollment/application -v`
Expected: FAIL because the services and repositories do not exist.

- [ ] **Step 3: Write minimal implementation**

Implement use cases against repository and CA interfaces.

- [ ] **Step 4: Run test to verify they pass**

Run: `go test ./internal/enrollment/application -v`
Expected: PASS

### Task 6: Add access application tests and service

**Files:**
- Create: `internal/access/application/service.go`
- Create: `internal/access/application/service_test.go`

- [ ] **Step 1: Write the failing tests**

Add tests for:
- authorization returns employee identity for an allowed certificate
- authorization returns structured denial for revoked or unknown certificates

- [ ] **Step 2: Run test to verify they fail**

Run: `go test ./internal/access/application -v`
Expected: FAIL because the application service does not exist.

- [ ] **Step 3: Write minimal implementation**

Implement authorization orchestration over the access policy and enrollment repositories.

- [ ] **Step 4: Run test to verify they pass**

Run: `go test ./internal/access/application -v`
Expected: PASS

### Task 7: Add HTTP handler tests and implementation

**Files:**
- Create: `internal/enrollment/infrastructure/httpapi/handler.go`
- Create: `internal/enrollment/infrastructure/httpapi/handler_test.go`
- Create: `internal/access/infrastructure/httpapi/protected_handler.go`
- Create: `internal/access/infrastructure/httpapi/protected_handler_test.go`

- [ ] **Step 1: Write the failing tests**

Add tests for:
- employee registration endpoint returns created payload
- certificate issuance endpoint returns PEM bundle
- protected endpoint returns 401/403 when access is denied
- protected endpoint returns employee identity when allowed

- [ ] **Step 2: Run test to verify they fail**

Run: `go test ./internal/... -v`
Expected: FAIL because the handlers are missing.

- [ ] **Step 3: Write minimal implementation**

Implement JSON handlers and the protected site handler that reads `r.TLS.PeerCertificates`.

- [ ] **Step 4: Run test to verify they pass**

Run: `go test ./internal/... -v`
Expected: PASS

### Task 8: Add runnable commands and smoke verification

**Files:**
- Create: `cmd/enrollment-api/main.go`
- Create: `cmd/protected-site/main.go`
- Create: `README.md`

- [ ] **Step 1: Write the failing smoke test or command expectation**

Define the expected boot flow:
- enrollment API starts on HTTP with seeded local CA
- protected site starts on HTTPS with client certificate requirement
- README documents how to issue a client certificate and call the site

- [ ] **Step 2: Run verification to show it is incomplete**

Run: `go test ./...`
Expected: either compile failure or missing command wiring before the final implementation.

- [ ] **Step 3: Write minimal implementation**

Wire the composition root for both commands and document local usage.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./...`
Expected: PASS

- [ ] **Step 5: Run smoke checks**

Run:

```bash
go test ./...
go build ./cmd/enrollment-api
go build ./cmd/protected-site
```

Expected:
- tests pass
- both binaries build successfully

## Self-Review

- Spec coverage: the plan covers enrollment, issuance, revocation, TLS protection, application authorization, runnable commands, and developer documentation.
- Placeholder scan: no `TODO`, `TBD`, or implicit "add tests later" wording remains in the task descriptions.
- Type consistency: the plan consistently uses `Employee`, `CertificateRecord`, `CertificateAuthority`, `AuthorizeCertificateAccess`, and repository abstractions across contexts.
