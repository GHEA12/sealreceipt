**SealReceipt**

An on-target attestation desk for QNX 8.0. Before a QNX system trusts a piece of software, SealReceipt checks it and issues a tamper-evident receipt.

**What it does**

A small daemon, `seald`, runs on the QNX target as a native resource manager at `/dev/sealreceipt`. A client sends it the path of an artifact. The daemon then:

1. Applies policy: no path traversal, and nothing over a 1 MiB size cap is accepted.
2. Computes the artifact's SHA-256 digest and exact size.
3. Compares both against a manifest of known-good artifacts.
4. Measures how long the verification took, using the QNX cycle counter.
5. Appends a receipt to a hash-chained ledger and returns the receipt to the client.

Each receipt names the artifact, its digest and size, the verdict, the measured latency, and the hash of the previous receipt. Editing any earlier ledger line breaks every later hash, so the ledger is self-auditing: `sealverify` recomputes the chain and reports the first broken link.

**Verdicts**

- `SEALED` — digest and size match the manifest exactly.
- `MISMATCH` — the artifact is listed, but its bytes or size differ. Something changed it.
- `UNLISTED` — the artifact is not in the manifest at all.
- `POLICY_FAIL` — rejected before trust checks: oversized, or a suspicious path.
- `ERROR` — the artifact could not be read.

**Why QNX**

SealReceipt is built on the parts of QNX that make it QNX:

- The daemon is a **resource manager**: clients talk to `/dev/sealreceipt` with ordinary `open` / `write` / `read`, and every request travels as **QNX message passing** (MsgSend / MsgReceive) under the hood.
- Verification latency is measured with **ClockCycles()** against the kernel's cycles-per-second, because on a real-time system "it checked out" is only half the answer; the other half is "and it took 41 microseconds".
- Everything is one self-contained C codebase with its own SHA-256 implementation. No crypto library, no runtime dependencies.

**Build**

You need the QNX Software Development Platform 8.0 (free for non-commercial use via QNX Everywhere).

```
source <sdp>/qnxsdp-env.sh
make
```

This produces three QNX x86_64 binaries: `seald`, `sealcheck`, `sealverify`. `make host` additionally builds `sealverify-host` with the system C compiler, so a ledger copied off the target can be audited on any machine.

**Run**

On the target (for example the QNX 8.0 QEMU quickstart image):

```
sudo ./seald fixtures/manifest.txt ledger.jsonl &
./sealcheck fixtures/good.bin
./sealverify ledger.jsonl
```

The daemon runs as root because it owns a path under `/dev`, which QNX reserves for privileged processes, exactly like the system's own device drivers. Clients need no privilege: `/dev/sealreceipt` is world-readable and writable.

`sealcheck` prints the receipt as one JSON line and encodes the verdict in its exit code: 0 SEALED, 2 MISMATCH, 3 UNLISTED, 4 POLICY_FAIL, 1 ERROR.

**Tests**

`test/run_tests.sh` runs the full suite on the target: it starts the daemon, checks a genuine artifact, a tampered one, an unlisted one, an oversized one and a missing one, verifies the resulting 5-receipt chain, then tampers with a copy of the ledger and confirms the tampering is detected. Expected result: 8 passed, 0 failed.

**Layout**

- `src/seald.c` — the resource manager daemon.
- `src/sealcheck.c` — the command-line client.
- `src/sealverify.c` — the ledger auditor.
- `src/core.c` / `src/core.h` — manifest handling, checks, chain hashing.
- `src/sha256.c` / `src/sha256.h` — SHA-256 written from FIPS 180-4.
- `fixtures/` — demo artifacts and the demo manifest.
- `test/run_tests.sh` — the on-target test suite.

**License**

MIT. See `LICENSE`.
