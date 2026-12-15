#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

if [[ ${1:-} != --build ]]; then
	src=$1
	out=$2
	CONTAINER=${CONTAINER:-docker}
	command -v "$CONTAINER" >/dev/null
	image=tpm2sh-package-windows:local
	"$CONTAINER" build --platform linux/amd64 -t "$image" \
		-f "$src/scripts/Containerfile.package-windows" "$src/scripts"
	"$CONTAINER" run --rm --platform linux/amd64 --memory 4G \
		-u "$(id -u):$(id -g)" -v "$src:/src:ro" -v "$out:/out" -w /src \
		-e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
		"$image" bash scripts/package-windows.sh --build
	exit 0
fi

for tool in cargo x86_64-w64-mingw32-objdump zip; do command -v "$tool" >/dev/null; done
target=x86_64-pc-windows-gnu
cargo clippy --locked --target "$target" --workspace --all-targets \
	--features tpm2sh/selftest
cargo build --locked --target "$target" --release -p tpm2sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bundle=$work/tpm2sh
mkdir "$bundle"
cp README.md crates/sh/LICENSE crates/protocol/LICENSE-{Apache-2.0,MIT} "$bundle/"
cp /opt/mingw/LICENSE.txt "$bundle/LICENSE-OpenSSL.txt"
cp "$CARGO_TARGET_DIR/$target/release/tpm2sh.exe" "$bundle/"

imports() {
	x86_64-w64-mingw32-objdump -p "$@" | awk '/DLL Name:/ {print tolower($3)}'
}

cd "$bundle"
deps=$(imports tpm2sh.exe)
for name in ssl crypto; do
	dll=$(grep -Ex "lib$name-3(-x64)?\.dll" <<< "$deps")
	cp "/opt/mingw/bin/$dll" .
done
deps=$(imports tpm2sh.exe ./*.dll)
if grep -Fxq zlib1.dll <<< "$deps"; then
	cp /opt/mingw/bin/zlib1.dll .
	cp /opt/mingw/LICENSE-zlib.txt .
fi
deps=$(imports tpm2sh.exe ./*.dll)
while IFS= read -r dll; do
	if [[ -f /opt/mingw/bin/$dll && ! -f $dll ]]; then
		echo "Unbundled MinGW dependency: $dll" >&2
		exit 1
	fi
done <<< "$deps"
cd "$work"
zip -qr /out/tpm2sh-win32-x64.zip tpm2sh
