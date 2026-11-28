# SealReceipt — on-target evidence

All runs below happened on the QNX 8.0 QEMU quickstart image
(QNX SDP 8.0, non-commercial licence), booted under QEMU 8.2.2 with a
virtio network device. Target identity, from the target itself:

```
$ uname -a
QNX qnxqemu 8.0.0 2026/06/05-16:26:03EDT x86pc x86_64
```

## Test suite (test/run_tests.sh), run on the target, 2026-11-28

```
PASS: daemon up, /dev/sealreceipt exists
PASS: genuine artifact -> SEALED (exit 0)
PASS: tampered artifact -> MISMATCH (exit 2)
PASS: unlisted artifact -> UNLISTED (exit 3)
PASS: oversized file -> POLICY_FAIL (exit 4)
PASS: missing file -> ERROR (exit 1)
PASS: ledger chain verifies (5 receipts)
PASS: tampered ledger detected by sealverify
RESULT: 8 passed, 0 failed
```

## Sample receipt (first live check, issued by seald on the target)

```json
{"seq":1,"ts":"2026-11-28T06:54:38Z","artifact":"good.bin","sha256":"fb3aebf726b60138fe1f65b694417fa307ced7f2accfefddc318d0a03164212f","size":67,"verdict":"SEALED","latency_us":4301,"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"983b74b092eabab2788e6e839d05d81c708a8d14f7c582d4a4f1aec55e694d95"}
```

## Ledger cross-check

The ledger written by the daemon on the target during the test run is
preserved as `evidence-ledger.jsonl` (5 receipts: SEALED, MISMATCH,
UNLISTED, POLICY_FAIL, ERROR). It was audited independently on a Linux
host with the host build of the auditor:

```
$ ./sealverify-host evidence-ledger.jsonl
sealverify: chain OK, 5 receipts verified, head 8081e32fec500f23cf62de0db979522ac42a2d68c4e4d8d30950565308d1fec0
```

## Notes from the bring-up

- The daemon must run as root to own a path under /dev (QNX reserves the
  public namespace for privileged processes, like the system's own
  drivers). Clients need no privilege; the device is mode 0666.
- The daemon serves requests with the thread-pool dispatch pattern from
  the QNX Programmer's Guide.
- Latency figures are from the emulated target and are indicative only.
