/* sealverify.c - SealReceipt ledger auditor.
 *
 * Recomputes the receipt hash chain in a seald ledger and reports the
 * first broken link, if any. Runs anywhere (host or QNX): it only needs
 * the ledger file. Exit code 0 = chain intact, 1 = broken or unreadable.
 *
 * Usage: sealverify <ledger-file>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "core.h"

static int extract_str(const char *line, const char *key, char *out,
                       size_t outsz) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char *p = strstr(line, pat);
    if (!p) return -1;
    p += strlen(pat);
    const char *e = strchr(p, '"');
    if (!e || (size_t)(e - p) >= outsz) return -1;
    memcpy(out, p, (size_t)(e - p));
    out[e - p] = '\0';
    return 0;
}

static int extract_num(const char *line, const char *key, char *out,
                       size_t outsz) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\":", key);
    const char *p = strstr(line, pat);
    if (!p) return -1;
    p += strlen(pat);
    size_t i = 0;
    while (p[i] && p[i] != ',' && p[i] != '}' && i < outsz - 1) {
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
    return i > 0 ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: sealverify <ledger-file>\n");
        return 1;
    }
    FILE *f = fopen(argv[1], "r");
    if (!f) {
        perror("sealverify: open");
        return 1;
    }
    char prev[65] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    char line[2048];
    long expect_seq = 0, checked = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] != '{') continue;
        expect_seq++;
        char seqbuf[32], artifact[SEAL_NAME_MAX], digest[65], sizebuf[32],
             verdict[32], rprev[65], rhash[65];
        if (extract_num(line, "seq", seqbuf, sizeof seqbuf) != 0 ||
            extract_str(line, "artifact", artifact, sizeof artifact) != 0 ||
            extract_str(line, "sha256", digest, sizeof digest) != 0 ||
            extract_num(line, "size", sizebuf, sizeof sizebuf) != 0 ||
            extract_str(line, "verdict", verdict, sizeof verdict) != 0 ||
            extract_str(line, "prev", rprev, sizeof rprev) != 0 ||
            extract_str(line, "hash", rhash, sizeof rhash) != 0) {
            printf("sealverify: line %ld is not a well-formed receipt\n",
                   expect_seq);
            fclose(f);
            return 1;
        }
        long seq = strtol(seqbuf, NULL, 10);
        uint64_t size = strtoull(sizebuf, NULL, 10);
        if (seq != expect_seq) {
            printf("sealverify: BROKEN at line %ld: seq is %ld\n",
                   expect_seq, seq);
            fclose(f);
            return 1;
        }
        if (strcmp(rprev, prev) != 0) {
            printf("sealverify: BROKEN at seq %ld: prev link does not match "
                   "the previous receipt hash\n", seq);
            fclose(f);
            return 1;
        }
        char want[65];
        seal_chain_hash(prev, seq, artifact, digest, size, verdict, want);
        if (strcmp(want, rhash) != 0) {
            printf("sealverify: BROKEN at seq %ld: receipt hash mismatch "
                   "(content was altered after issue)\n", seq);
            fclose(f);
            return 1;
        }
        strcpy(prev, rhash);
        checked++;
    }
    fclose(f);
    printf("sealverify: chain OK, %ld receipts verified, head %s\n",
           checked, prev);
    return 0;
}
