#!/bin/sh
set -eu

OMC="${OMC:-$HOME/canon/omega-mv/seed/out/omc}"
SHA256_OM="${SHA256_OM:-$HOME/canon/omega-mv/seed/ng/sha256.om}"
PINNED_OMC_SHA="28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072"

GOT_SHA=$(sha256sum "$OMC" | awk '{print $1}')
if [ "$GOT_SHA" != "$PINNED_OMC_SHA" ]; then
  echo "ERROR: omc sha256 mismatch: got $GOT_SHA expected $PINNED_OMC_SHA" >&2
  exit 2
fi

mkdir -p bin

echo "[omega-shield] compiling bin/omega-shield (production wire-speed L4/L7 DFA + SHA-256 chain + execpure CLI)"
{
  printf 'om2\n'
  cat om/shield_hot.om \
      "$SHA256_OM" \
      om/shield_state.om \
      om/shield_dfa.om \
      om/shield_chain.om \
      om/shield_execpure.om \
      om/shield_fmt.om \
      om/shield_cli.om
} | "$OMC" > bin/omega-shield.tmp
chmod +x bin/omega-shield.tmp
mv -f bin/omega-shield.tmp bin/omega-shield

echo "[omega-shield] compiling bin/shield-bench (200k-pkt + ReDoS + execpure benchmark runner)"
{
  printf 'om2\n'
  cat om/shield_hot.om \
      "$SHA256_OM" \
      om/shield_state.om \
      om/shield_dfa.om \
      om/shield_chain.om \
      om/shield_execpure.om \
      om/shield_fmt.om \
      om/shield_main.om
} | "$OMC" > bin/shield-bench.tmp
chmod +x bin/shield-bench.tmp
mv -f bin/shield-bench.tmp bin/shield-bench

echo "[omega-shield] compiling bin/shield-gate (negative/refusal security verification gate)"
{
  printf 'om2\n'
  cat om/shield_hot.om \
      "$SHA256_OM" \
      om/shield_state.om \
      om/shield_dfa.om \
      om/shield_chain.om \
      om/shield_execpure.om \
      om/shield_gate.om
} | "$OMC" > bin/shield-gate.tmp
chmod +x bin/shield-gate.tmp
mv -f bin/shield-gate.tmp bin/shield-gate

ls -la bin/omega-shield bin/shield-bench bin/shield-gate
sha256sum bin/omega-shield bin/shield-bench bin/shield-gate
