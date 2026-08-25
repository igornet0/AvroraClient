.PHONY: help build run client identity bootstrap auth-setup status test \
	ui ui-build ui-open clean reset

CLIENT_HOME    ?= $(HOME)/.avrora
CONTROL_SERVER ?= 127.0.0.1:7432
TOKEN          ?=
USB            ?=
ARGS           ?=

CLIENT_BIN := target/debug/avrora-client
TAURI_DIR  := crates/data-client-tauri
ROOT       := $(abspath ..)
DIST_UI    ?= $(ROOT)/dist/client-ui

help:
	@echo "Avrora Client — DataClient"
	@echo ""
	@echo "  make build                 Build avrora-client CLI"
	@echo "  make run ARGS='…'          Run CLI (e.g. ARGS='status')"
	@echo "  make identity              identity init → $(CLIENT_HOME)"
	@echo "  make bootstrap TOKEN=AVR-… Enroll against $(CONTROL_SERVER)"
	@echo "  make auth-setup            Access Key + TOTP setup"
	@echo "  make run ARGS='setup …'    identity + bootstrap + 2FA"
	@echo "  make run ARGS='reset --yes' Wipe AVRORA_CLIENT_HOME"
	@echo "  make status                DB status"
	@echo "  make test                  cargo test proto/client/core"
	@echo "  make ui                    Tauri UI (dev / hot reload)"
	@echo "  make ui-build              Release Tauri app → $(DIST_UI)"
	@echo "  make ui-open               Open built .app (macOS) or run binary"
	@echo "  make reset                 Wipe client home + cargo/npm artifacts"
	@echo ""
	@echo "Env: CLIENT_HOME, CONTROL_SERVER, AVRORA_CLIENT_HOME, AVRORA_SERVER_BIN"
	@echo "Install: ../scripts/build/install-client.sh --ui"

build:
	cargo build -p avrora-client

run client: build
	@mkdir -p "$(CLIENT_HOME)"
	AVRORA_CLIENT_HOME="$(CLIENT_HOME)" $(CLIENT_BIN) $(ARGS)

identity: build
	@$(MAKE) run ARGS='identity init'

bootstrap: build
	@test -n "$(TOKEN)" || (echo "usage: make bootstrap TOKEN=AVR-…" >&2; exit 1)
	@$(MAKE) run ARGS="bootstrap --server $(CONTROL_SERVER) --token $(TOKEN)"

auth-setup: build
	@$(MAKE) run ARGS='auth setup --server $(CONTROL_SERVER)'

status: build
	@$(MAKE) run ARGS='status --server $(CONTROL_SERVER)'

test:
	cargo test -p avrora-proto -p avrora-client -p data-client-core

ui:
	@npm --prefix "$(TAURI_DIR)/ui" install
	cd "$(TAURI_DIR)" && cargo tauri dev

ui-build:
	@DIST="$(DIST_UI)" "$(ROOT)/scripts/build/build-client-ui.sh"

ui-open:
	@APP=""; \
	case "$$(uname -s)" in \
		Darwin) \
			APP=$$(find "$(DIST_UI)/macos" -maxdepth 1 -name '*.app' -print -quit 2>/dev/null); \
			if [ -z "$$APP" ]; then $(MAKE) ui-build; APP=$$(find "$(DIST_UI)/macos" -maxdepth 1 -name '*.app' -print -quit 2>/dev/null); fi; \
			test -n "$$APP" || (echo "no .app in $(DIST_UI)/macos" >&2; exit 1); \
			open "$$APP"; \
			;; \
		Linux) \
			BIN=$$(find "$(DIST_UI)" -type f -perm -111 \( -name 'avrora' -o -name 'Avrora' -o -name 'data-client-tauri' \) 2>/dev/null | head -n1); \
			if [ -z "$$BIN" ]; then $(MAKE) ui-build; BIN=$$(find "$(DIST_UI)" -type f -perm -111 \( -name 'avrora' -o -name 'Avrora' -o -name 'data-client-tauri' \) 2>/dev/null | head -n1); fi; \
			test -n "$$BIN" || (echo "no runnable binary under $(DIST_UI)" >&2; exit 1); \
			"$$BIN"; \
			;; \
		*) echo "open the installer under $(DIST_UI) for this OS" >&2; exit 1 ;; \
	esac

clean:
	cargo clean
	rm -rf "$(TAURI_DIR)/ui/node_modules" "$(TAURI_DIR)/ui/dist"

reset: clean
	@if [ -n "$(CLIENT_HOME)" ] && [ "$(CLIENT_HOME)" != "/" ] && [ "$(CLIENT_HOME)" != "$$HOME" ]; then \
		rm -rf "$(CLIENT_HOME)"; \
		echo "removed $(CLIENT_HOME)"; \
	else \
		echo "skip CLIENT_HOME (unsafe path): $(CLIENT_HOME)" >&2; \
	fi
	@rm -rf "$(TAURI_DIR)/gen"
	@echo "reset: done. Next start will re-init client state."
