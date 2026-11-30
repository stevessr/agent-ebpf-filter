#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../backend"
if [[ "$(go env GOARCH)" != arm64 || "$(uname -m)" != aarch64 ]]; then
  echo "Run on native Linux ARM64; cross-compiled/emulated timings are not comparable" >&2
  exit 1
fi
export CGO_ENABLED=0
go version
lscpu
for level in v8.0 v8.0,lse; do
  if [[ "$level" == v8.0,lse ]] && ! grep -m1 '^Features' /proc/cpuinfo | grep -qw atomics; then
    echo "Skipping LSE: CPU does not advertise atomics"
    continue
  fi
  echo "=== GOARM64=$level ==="
  GOARM64="$level" go test ./internal/domainforwardproxy -run '^TestNative(AccumParity|BucketParity|Inference)' -count=1
  GOARM64="$level" go test ./internal/domainforwardproxy -run '^$' -bench '^BenchmarkNative(Accum32|Bucket|InferenceJSON)$' -benchmem -count=5 -benchtime=200ms
done
GOARM64=v8.0 go test -tags purego ./internal/domainforwardproxy -run '^TestNative(AccumParity|BucketParity|Inference)' -count=1
GOARM64=v8.0 go test -tags purego ./internal/domainforwardproxy -run '^$' -bench '^BenchmarkNative(Accum32|Bucket|InferenceJSON)$' -benchmem -count=5 -benchtime=200ms
