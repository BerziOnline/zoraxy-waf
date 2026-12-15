#!/bin/sh
# Builds the release files the Zoraxy plugin store downloads, one per Linux
# platform Zoraxy lists, named <last part of the plugin id>_<os>_<arch> (.exe on
# Windows), plus zoraxy-waf-plugin (Linux amd64, the name used by manual
# installs) and SHA256SUMS. Usage: tools/build-release.sh [output-dir]
set -eu
out=${1:-dist}
id=$(sed -n 's/^ *"id": *"\([^"]*\)".*/\1/p' .introspect)
name=${id##*.}
[ -n "$name" ] || { echo ".introspect has no id" >&2; exit 1; }
mkdir -p "$out"
# Linux only for now: the community state lock (internal/community/store.go)
# uses flock, which Windows does not have.
for t in linux_amd64 linux_386 linux_arm linux_arm64 linux_mipsle linux_riscv64; do
	os=${t%%_*}
	arch=${t#*_}
	f="$out/${name}_$t"
	[ "$os" = windows ] && f="$f.exe"
	# GOARM=6 like Zoraxy's own build, so older Raspberry Pi boards run it too.
	GOARM=6 CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -tags no_fs_access -o "$f" .
done
cp "$out/${name}_linux_amd64" "$out/zoraxy-waf-plugin"
(cd "$out" && sha256sum -- * | grep -v ' SHA256SUMS$' > SHA256SUMS)
cat "$out/SHA256SUMS"
