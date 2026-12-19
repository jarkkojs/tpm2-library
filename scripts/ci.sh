#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

CARGO="${CARGO:-cargo}"
IMAGE="${IMAGE:-tpm2-library-linux-test:local}"

die() {
	printf '%s\n' "$1" >&2
	exit 1
}

require_command() {
	command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

# Exercise the Linux device and keyring code on macOS hosts.
run_in_container() {
	local CONTAINER=${CONTAINER:-container}
	require_command "$CONTAINER"
	printf '==> %s build %s\n' "$CONTAINER" "$IMAGE"
	"$CONTAINER" build -t "$IMAGE" -f scripts/Containerfile.linux-test scripts
	mkdir -p target/container/registry
	printf '==> %s run %s scripts/ci.sh\n' "$CONTAINER" "$IMAGE"
	"$CONTAINER" run --rm \
		-v "$repo_root:/src" \
		-v "$repo_root/target/container/registry:/usr/local/cargo/registry" \
		-w /src \
		-e CARGO_TARGET_DIR=/src/target/container \
		"$IMAGE" ./scripts/ci.sh
}

finish_ci() {
	if [[ ${CI_PACKAGE:-} == 1 ]]; then
		./scripts/package.sh
	fi
	printf 'local CI passed\n'
}

require_command git

repo_root="$(git rev-parse --show-toplevel 2>/dev/null)" \
	|| die "not inside a Git repository"
cd "$repo_root"

case "$(uname -s)" in
	Linux) ;;
	Darwin) run_in_container; finish_ci; exit 0 ;;
	*) die "unsupported host: $(uname -s)" ;;
esac

require_command "$CARGO"

printf '==> README line length\n'
awk 'length > 80 { print FILENAME ":" FNR ": line exceeds 80 columns"; bad = 1 }
	END { exit bad }' README.md crates/*/README.md

printf '==> cargo build\n'
$CARGO build --workspace --locked

printf '==> protocol wire models\n'
$CARGO test -p tpm2-protocol --locked --test message --test return_code

printf '==> tpm2sh emulator selftest\n'
$CARGO run --locked -p tpm2sh --features selftest -- selftest --seed 0x1234

printf '==> cargo clippy\n'
$CARGO clippy --workspace --all-targets --locked --features tpm2sh/selftest

printf '==> cargo fmt --check\n'
$CARGO fmt --check

printf '==> cargo doc\n'
RUSTDOCFLAGS="${RUSTDOCFLAGS:-} -D warnings" \
	$CARGO doc --workspace --all-features --no-deps --locked

printf '==> cargo test --doc\n'
$CARGO test --workspace --all-features --doc --locked

if [[ -n "${CI_MSRV:-}" ]]; then
	version="$(sed -n 's/^rust-version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml)"
	[[ -n "$version" ]] || die "no rust-version in Cargo.toml"
	printf '==> MSRV cargo +%s\n' "$version"
	require_command rustup
	rustup toolchain install "$version"
	cargo +"$version" build --workspace --locked
	cargo +"$version" test -p tpm2-protocol --locked --test message --test return_code
fi

finish_ci
