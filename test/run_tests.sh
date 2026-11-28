#!/bin/sh
# SealReceipt test suite - run INSIDE QNX 8.0, in the directory that holds
# seald, sealcheck, sealverify and fixtures/.
# Prints one PASS/FAIL line per case and exits non-zero if any case fails.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
FX=$ROOT/fixtures
LEDGER=$ROOT/ledger.jsonl
PASS=0; FAIL=0

say()  { printf '%s\n' "$*"; }
ok()   { PASS=$((PASS+1)); say "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); say "FAIL: $1"; }

# Oversized fixture is generated on the target (no need to ship 1.5 MiB).
dd if=/dev/zero of=$FX/big.bin bs=1024 count=1536 2>/dev/null

sudo slay seald 2>/dev/null; slay seald 2>/dev/null; sleep 1
rm -f "$LEDGER"
# The daemon owns a path under /dev, which QNX reserves for privileged
# processes, so it runs under sudo (passwordless on the quickstart image).
sudo ./seald $FX/manifest.txt "$LEDGER" > $ROOT/seald.log 2>&1 &
i=0
while [ $i -lt 60 ]; do
    [ -e /dev/sealreceipt ] && break
    sleep 1; i=$((i+1))
done
if [ ! -e /dev/sealreceipt ]; then
    bad "daemon did not create /dev/sealreceipt"
    say "RESULT: $PASS passed, $FAIL failed"
    exit 1
fi
ok "daemon up, /dev/sealreceipt exists"

check() { # name path want_exit want_verdict
    out=$(./sealcheck "$2" 2>/dev/null); rc=$?
    if [ $rc -eq $3 ] && printf '%s' "$out" | grep -q "\"verdict\":\"$4\""; then
        ok "$1 -> $4 (exit $rc)"
    else
        bad "$1 -> want $4/$3, got exit $rc: $out"
    fi
}

check "genuine artifact"  $FX/good.bin     0 SEALED
check "tampered artifact" $FX/tampered.bin 2 MISMATCH
check "unlisted artifact" $FX/mystery.bin  3 UNLISTED
check "oversized file"    $FX/big.bin      4 POLICY_FAIL

out=$(./sealcheck $FX/does-not-exist.bin 2>/dev/null); rc=$?
if [ $rc -eq 1 ] && printf '%s' "$out" | grep -q '"verdict":"ERROR"'; then
    ok "missing file -> ERROR (exit 1)"
else
    bad "missing file -> want ERROR/1, got exit $rc: $out"
fi

if ./sealverify "$LEDGER" | grep -q "chain OK, 5 receipts"; then
    ok "ledger chain verifies (5 receipts)"
else
    bad "ledger chain verification"
fi

cp "$LEDGER" $ROOT/ledger-tampered.jsonl
sed -i 's/good.bin/good.bim/' $ROOT/ledger-tampered.jsonl
if ./sealverify $ROOT/ledger-tampered.jsonl > /dev/null 2>&1; then
    bad "tampered ledger was NOT detected"
else
    ok "tampered ledger detected by sealverify"
fi

say "RESULT: $PASS passed, $FAIL failed"
sudo slay seald 2>/dev/null
[ $FAIL -eq 0 ]
