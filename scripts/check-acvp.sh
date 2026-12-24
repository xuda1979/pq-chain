#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
ACVP_DIR=$(mktemp -d)
export ACVP_DIR
trap 'rm -rf "$ACVP_DIR"' EXIT
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204
(
  cd "$ACVP_DIR"
  for file in prompt.json expectedResults.json; do
    curl --fail --silent --show-error --retry 2 "$base/$file" -o "$file"
  done
  sha256sum -c - <<'SUMS'
c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb  prompt.json
09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013  expectedResults.json
SUMS
)
go test -count=1 -tags acvp -run '^TestMLDSAReferenceVectors$' ./crypto
