# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man
CARGO ?= cargo
GH ?= gh
CONTAINER ?= $(if $(filter Darwin,$(shell uname -s)),container,docker)
PLATFORMS ?=
INSTALL ?= install

.PHONY: all help check ci clippy package publish update install uninstall clean

all: ## Build the workspace
	$(CARGO) build

help: ## Show this help
	@awk -F ':[^#]*## ?' '/^[a-z_-]+:[^#]*##/{printf "  make %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

check: ## Build the workspace and lint with clippy
	$(CARGO) build
	$(CARGO) clippy --workspace --all-targets

ci: ## Run the local CI checks (in a Linux container on macOS)
	CARGO="$(CARGO)" CONTAINER="$(CONTAINER)" ./scripts/ci.sh

clippy: ## Lint with clippy
	$(CARGO) clippy --workspace --all-targets

package: ## Build tpm2sh release artifacts from HEAD (PLATFORMS selects targets)
	CARGO="$(CARGO)" CONTAINER="$(CONTAINER)" PLATFORMS="$(PLATFORMS)" ./scripts/package.sh

publish: ## Publish verified artifacts to GitHub (GH_REPO=OWNER/REPO)
	CARGO="$(CARGO)" GH="$(GH)" PLATFORMS="$(PLATFORMS)" ./scripts/publish.sh "$$VERSION"

update: ## Update Cargo.lock
	$(CARGO) update

install: ## Install tpm2sh and its manual page
	$(CARGO) build --release -p tpm2sh
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)/man1"
	$(INSTALL) -m 755 target/release/tpm2sh "$(DESTDIR)$(BINDIR)/tpm2sh"
	$(INSTALL) -m 644 crates/sh/tpm2sh.1 "$(DESTDIR)$(MANDIR)/man1/tpm2sh.1"

uninstall: ## Remove tpm2sh and its manual page
	$(RM) "$(DESTDIR)$(BINDIR)/tpm2sh"
	$(RM) "$(DESTDIR)$(MANDIR)/man1/tpm2sh.1"

clean: ## Remove build artifacts
	$(CARGO) clean
