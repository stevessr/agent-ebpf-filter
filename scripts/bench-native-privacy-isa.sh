#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../backend"
if [[ "$(go env GOARCH)" != amd64 ]]; then
  echo "This matrix requires an amd64 Go host" >&2
  exit 1
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
go version
for level in v1 v2 v3 v4; do
  echo "=== GOAMD64=$level ==="
  GOAMD64="$level" go test -c -o "$tmp/native-$level" ./internal/domainforwardproxy
  # Do not execute incompatible instructions. Go's runtime rejects unsupported
  # minimum ISA levels before package initialization. Propagate any failure.
  "$tmp/native-$level" -test.run 'TestNative(AccumParity|Inference)' \
    -test.bench '^BenchmarkNative(Accum32|InferenceJSON)$' \
    -test.benchmem -test.count=3 -test.benchtime=100ms
done
GOAMD64=v1 go test -tags purego ./internal/domainforwardproxy -run '^TestNativeAccumParity$'
