#!/bin/sh
# Two passes of the tri-leg gate. The script does not reimplement the rule.
# A loss must print signer=0 and broadcast=0. A clearing plan may sign the
# decision hash. Neither pass broadcasts.
set -eu
cd "$(dirname "$0")/.."
if [ ! -x target/debug/skye ]; then
    cargo build -p skye --bin skye
fi
export SKYE_APPROVER_A="${SKYE_APPROVER_A:-alice}"
export SKYE_APPROVER_B="${SKYE_APPROVER_B:-bob}"
export SKYE_NOTIONAL_ATOMIC="${SKYE_NOTIONAL_ATOMIC:-1000}"
export SKYE_BUY_FEE="${SKYE_BUY_FEE:-10}"
export SKYE_SELL_FEE="${SKYE_SELL_FEE:-10}"
export SKYE_SETTLE_FEE="${SKYE_SETTLE_FEE:-10}"
export SKYE_SOLANA_NET="${SKYE_SOLANA_NET:-devnet}"
export SKYE_ETHEREUM_NET="${SKYE_ETHEREUM_NET:-sepolia}"
export SKYE_BITCOIN_NET="${SKYE_BITCOIN_NET:-signet}"
export SKYE_ARB_PROBE="${SKYE_ARB_PROBE:-yes}"
export SKYE_ARB_SIGN="${SKYE_ARB_SIGN:-yes}"
if [ -z "${SKYE_SIGNER_PASSPHRASE:-}" ]; then
  echo "SKYE_SIGNER_PASSPHRASE is required when SKYE_ARB_SIGN=yes; this script does not invent one" >&2
  exit 2
fi

echo "usdc-quote"
./target/debug/skye usdc-quote
echo "ata"
./target/debug/skye ata-balance
echo "loss"
SKYE_CAP_ATOMIC=5000 SKYE_GROSS_ATOMIC=500 ./target/debug/skye --arb
echo "clear"
SKYE_CAP_ATOMIC=1000 SKYE_GROSS_ATOMIC=1200 ./target/debug/skye --arb
