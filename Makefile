ifneq (,$(wildcard .env))
include .env
export
endif

GO ?= go
APP := ./cmd/cert-platform
BIN_DIR := bin
BIN := $(BIN_DIR)/cert-platform

.PHONY: mysql-up mysql-down mysql-logs run test build clean-runtime admin-web-install admin-web-dev admin-web-build

mysql-up:
	docker compose up -d

mysql-down:
	docker compose down

mysql-logs:
	docker compose logs -f mysql

run:
	$(GO) run $(APP)

test:
	$(GO) test ./...

build:
	mkdir -p $(BIN_DIR)
	$(GO) build -o $(BIN) $(APP)

clean-runtime:
	rm -f work/runtime/test-*.json work/runtime/test-*.pem work/runtime/employee-*.pem work/runtime/employee-bundle.json

admin-web-install:
	cd web/admin-console && npm install

admin-web-dev:
	cd web/admin-console && npm run dev

admin-web-build:
	cd web/admin-console && npm run build
