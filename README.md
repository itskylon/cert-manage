# Certificate Platform

This project is a Go + DDD skeleton for three related capabilities:

- issuing employee client certificates
- protecting a company website with mutual TLS
- running an admin backoffice secured by admin client certificates + username/password MFA

The code is split into two bounded contexts:

- `internal/enrollment`: employee registration, certificate issuance, certificate revocation
- `internal/access`: certificate-based authorization for the protected website
- `internal/admin`: admin accounts, RBAC roles, admin certificate lifecycle, audit logs, admin backoffice API

The initial implementation stays deliberately small:

- `database/sql` plus the official Go MySQL driver
- MySQL-backed repositories
- local root CA and leaf certificate issuance
- bilingual admin API + React/Vite backoffice
- one runnable process exposing enrollment, protected site, and admin backoffice

## Start MySQL

Copy the example config first:

```bash
cp .env.example .env
```

The project includes a local MySQL service:

```bash
docker compose up -d
```

Default database settings:

- host: `127.0.0.1`
- port: `3306`
- database: `certificate_platform`
- user: `cert_user`
- password: `cert_password`

The app builds its default DSN from those values. You can override it with:

```bash
export CERT_PLATFORM_MYSQL_DSN='cert_user:cert_password@tcp(127.0.0.1:3306)/certificate_platform?parseTime=true&charset=utf8mb4&collation=utf8mb4_general_ci'
```

`LoadConfig()` now auto-loads the current working directory's `.env` file. Explicit shell environment variables still win over `.env`.

You can also override the artifact directory:

```bash
export CERT_PLATFORM_RUNTIME_DIR='work/runtime'
```

If `:8080` or `:8443` is already occupied, override the listen addresses:

```bash
export CERT_PLATFORM_ENROLLMENT_ADDR=':18080'
export CERT_PLATFORM_PROTECTED_ADDR=':18443'
export CERT_PLATFORM_ADMIN_ADDR=':19443'
```

Bootstrap the first super admin from env:

```bash
export CERT_PLATFORM_BOOTSTRAP_ADMIN_USERNAME='root-admin'
export CERT_PLATFORM_BOOTSTRAP_ADMIN_PASSWORD='change-me-now'
export CERT_PLATFORM_BOOTSTRAP_ADMIN_DISPLAY_NAME='Root Admin'
export CERT_PLATFORM_BOOTSTRAP_ADMIN_EMAIL='root@example.com'
export CERT_PLATFORM_BOOTSTRAP_ADMIN_LOCALE='zh-CN'
```

## Run App

With the new Makefile, the common commands are:

```bash
make mysql-up
make test
make build
make run
```

You can still run the app directly:

```bash
go run ./cmd/cert-platform
```

This starts:

- enrollment API on `http://localhost:8080`
- protected site on `https://localhost:8443`
- admin backoffice API on `https://localhost:9443`

If you see `bind: address already in use`, it means another process is already listening on one of those ports. In my local verification, this happened when an older `cert-plat` process was still running.

Startup also writes TLS artifacts to `work/runtime/`:

- `root-ca.pem`
- `server-cert.pem`
- `server-key.pem`
- `admin-root-ca.pem`
- `admin-server-cert.pem`
- `admin-server-key.pem`
- `bootstrap-admin-cert.pem`
- `bootstrap-admin-key.pem`

## Register an employee

```bash
curl -s http://localhost:8080/employees \
  -H 'Content-Type: application/json' \
  -d '{
    "employee_id": "emp-001",
    "full_name": "Alice Doe",
    "email": "alice@example.com"
  }'
```

## Issue a client certificate

```bash
curl -s http://localhost:8080/certificates \
  -H 'Content-Type: application/json' \
  -d '{
    "employee_id": "emp-001"
  }'
```

The response contains:

- `certificate_pem`
- `key_pem`
- `root_ca_pem`
- `fingerprint`
- `serial_number`
- `subject_uri`

The PEM fields are now plain text strings, so you can write them directly to files:

```bash
curl -s http://localhost:8080/certificates \
  -H 'Content-Type: application/json' \
  -d '{"employee_id":"emp-001"}' > work/runtime/employee-bundle.json

jq -r '.certificate_pem' work/runtime/employee-bundle.json > work/runtime/employee-cert.pem
jq -r '.key_pem' work/runtime/employee-bundle.json > work/runtime/employee-key.pem
jq -r '.root_ca_pem' work/runtime/employee-bundle.json > work/runtime/root-ca.pem
```

## Access the protected site

```bash
curl --cert work/runtime/employee-cert.pem \
  --key work/runtime/employee-key.pem \
  --cacert work/runtime/root-ca.pem \
  https://localhost:8443
```

Expected response:

```json
{
  "employee_id": "emp-001",
  "full_name": "Alice Doe",
  "message": "client certificate accepted"
}
```

## Revoke a certificate

```bash
curl -s http://localhost:8080/certificates/revoke \
  -H 'Content-Type: application/json' \
  -d '{
    "fingerprint": "PUT_THE_ISSUED_FINGERPRINT_HERE"
  }'
```

After revocation, the TLS handshake still succeeds because the certificate chains to the trusted CA, but the application denies access based on the domain record.

## Test

```bash
go test ./...
go build ./cmd/cert-platform
```

## Admin Backoffice API

Admin login requires both:

- an admin client certificate trusted by `admin-root-ca.pem`
- admin username/password

Login example:

```bash
curl --cert work/runtime/bootstrap-admin-cert.pem \
  --key work/runtime/bootstrap-admin-key.pem \
  --cacert work/runtime/admin-root-ca.pem \
  -c work/runtime/admin.cookies \
  -H 'Content-Type: application/json' \
  -d '{
    "username": "root-admin",
    "password": "change-me-now",
    "locale": "zh-CN"
  }' \
  https://localhost:9443/api/admin/auth/login
```

Common admin endpoints:

- `GET /api/admin/auth/me`
- `GET /api/admin/dashboard`
- `GET /api/admin/employees?query=&status=`
- `POST /api/admin/employees`
- `POST /api/admin/employees/{employee_id}/certificates`
- `POST /api/admin/employees/{employee_id}/suspend`
- `GET /api/admin/certificates?scope=employee|admin`
- `POST /api/admin/certificates/revoke`
- `GET /api/admin/audit-logs`
- `GET /api/admin/roles`
- `GET /api/admin/certificates/admin/{username}/download?locale=zh-CN`

## Admin Web UI

The bilingual admin UI lives in `web/admin-console`.

Install and start it:

```bash
make admin-web-install
make admin-web-dev
```

The Vite dev server defaults to `http://127.0.0.1:5173`.

For local development it proxies `/api/admin/*` to `https://localhost:9443` and can automatically present the bootstrap admin certificate. If your runtime files are elsewhere, override:

```bash
export ADMIN_API_TARGET='https://localhost:9443'
export ADMIN_DEV_CERT='/absolute/path/to/bootstrap-admin-cert.pem'
export ADMIN_DEV_KEY='/absolute/path/to/bootstrap-admin-key.pem'
export ADMIN_DEV_CA='/absolute/path/to/admin-root-ca.pem'
```
