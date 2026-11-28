/* core.h - SealReceipt verification core, shared by seald and sealverify.
 * Pure C + POSIX file IO only, so the same logic runs on the host and QNX. */
#ifndef SEAL_CORE_H
#define SEAL_CORE_H

#include <stddef.h>
#include <stdint.h>

#define SEAL_MAX_ARTIFACT_BYTES (1024ULL * 1024ULL)  /* policy cap: 1 MiB */
#define SEAL_NAME_MAX 128
#define SEAL_MANIFEST_MAX 256

typedef struct {
    char     name[SEAL_NAME_MAX];
    char     sha256[65];
    uint64_t size;
} seal_manifest_entry;

typedef struct {
    seal_manifest_entry entries[SEAL_MANIFEST_MAX];
    int count;
} seal_manifest;

/* Load a manifest file: one "name sha256hex size" entry per line,
 * blank lines and '#' comments ignored. Returns 0 on success. */
int seal_manifest_load(const char *path, seal_manifest *mf);

/* Find an entry by artifact basename, or NULL. */
const seal_manifest_entry *seal_manifest_find(const seal_manifest *mf,
                                              const char *basename);

/* Hash a file with SHA-256 (streaming). On success returns 0 and fills
 * hex_out (65 bytes) and size_out. */
int seal_hash_file(const char *path, char hex_out[65], uint64_t *size_out);

/* Verdict codes, printed verbatim into receipts. */
#define SEAL_VERDICT_SEALED      "SEALED"
#define SEAL_VERDICT_MISMATCH    "MISMATCH"
#define SEAL_VERDICT_UNLISTED    "UNLISTED"
#define SEAL_VERDICT_POLICY_FAIL "POLICY_FAIL"
#define SEAL_VERDICT_ERROR       "ERROR"

/* Run the full check set for one artifact path against a manifest.
 * Fills verdict, digest and size. latency_us may be NULL. Returns 0 when a
 * verdict was produced (including negative verdicts), -1 on bad input. */
int seal_check(const seal_manifest *mf, const char *path,
               const char **verdict, char digest_hex[65], uint64_t *size_out);

/* Receipt chain: receipt hash = SHA256 hex of the string
 *   prev_hash "|" seq "|" artifact "|" digest "|" size "|" verdict
 * Genesis prev_hash is 64 '0' characters. */
void seal_chain_hash(const char *prev_hash, long seq, const char *artifact,
                     const char *digest_hex, uint64_t size, const char *verdict,
                     char out_hex[65]);

#endif
