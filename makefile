LOCAL_BIN := $(CURDIR)/bin

# Локальный golangci-lint из bin/, если установлен через `make install-deps`, иначе из PATH.
GOLANGCI := $(shell test -x $(LOCAL_BIN)/golangci-lint && echo $(LOCAL_BIN)/golangci-lint || echo golangci-lint)
GOVULNCHECK := $(shell test -x $(LOCAL_BIN)/govulncheck && echo $(LOCAL_BIN)/govulncheck || echo govulncheck)

# Платформенные файлы (_linux.go, _darwin.go) проверяются, только когда собираются под свою ОС.
GOOSES := darwin linux

# Песочница для ручных проверок: `env HOME=$(DEV_HOME) ./bin/rpwd ...` не трогает настоящее хранилище.
DEV_HOME := /tmp/rpwd-home

.DEFAULT_GOAL := help

.PHONY: help install-deps fmt fix lint vet check vuln test build dev-reset

help: ## список целей
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

install-deps: ## поставить golangci-lint и govulncheck в bin/
	GOBIN=$(LOCAL_BIN) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
	GOBIN=$(LOCAL_BIN) go install golang.org/x/vuln/cmd/govulncheck@latest

fmt: ## отформатировать код (gofmt + gci)
	$(GOLANGCI) fmt ./...

fix: fmt ## fmt + автоисправления линтеров под все ОС, затем отчёт по оставшемуся
	@for os in $(GOOSES); do \
		echo "==> fix GOOS=$$os"; \
		GOOS=$$os $(GOLANGCI) run --fix ./... >/dev/null 2>&1 || true; \
	done
	@$(MAKE) --no-print-directory lint

lint: ## линтеры под все ОС (без изменений в коде)
	@status=0; for os in $(GOOSES); do \
		echo "==> lint GOOS=$$os"; \
		GOOS=$$os $(GOLANGCI) run --color always ./... || status=1; \
	done; exit $$status

vet: ## go vet под все ОС
	@status=0; for os in $(GOOSES); do \
		echo "==> vet GOOS=$$os"; \
		GOOS=$$os go vet ./... || status=1; \
	done; exit $$status

vuln: ## проверка зависимостей на известные уязвимости
	$(GOVULNCHECK) ./...

test: ## тесты с race detector
	go test -race ./...

build: ## собрать бинарник в bin/
	go build -o $(LOCAL_BIN)/ ./cmd/rpwd

check: fix vet ## всё разом: fmt, fix, lint, vet

dev-reset: ## удалить тестовое хранилище из /tmp/rpwd-home (настоящее не трогает)
	rm -rf $(DEV_HOME)
