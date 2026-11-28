/* core.c - SealReceipt verification core. See core.h. */
#include "core.h"
#include "sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int seal_manifest_load(const char *path, seal_manifest *mf) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    mf->count = 0;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == '\0') continue;
        if (mf->count >= SEAL_MANIFEST_MAX) break;
        seal_manifest_entry *e = &mf->entries[mf->count];
        char sizbuf[32];
        if (sscanf(p, "%127s %64s %31s", e->name, e->sha256, sizbuf) != 3) continue;
        if (strlen(e->sha256) != 64) continue;
        e->size = strtoull(sizbuf, NULL, 10);
        mf->count++;
    }
    fclose(f);
    return 0;
}

const seal_manifest_entry *seal_manifest_find(const seal_manifest *mf,
                                              const char *basename) {
    for (int i = 0; i < mf->count; i++)
        if (strcmp(mf->entries[i].name, basename) == 0) return &mf->entries[i];
    return NULL;
}

int seal_hash_file(const char *path, char hex_out[65], uint64_t *size_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    SHA256_CTX ctx;
    sha256_init(&ctx);
    uint8_t buf[8192];
    uint64_t total = 0;
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
        sha256_update(&ctx, buf, n);
        total += n;
    }
    int err = ferror(f);
    fclose(f);
    if (err) return -1;
    uint8_t digest[32];
    sha256_final(&ctx, digest);
    sha256_hex(digest, hex_out);
    if (size_out) *size_out = total;
    return 0;
}

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

int seal_check(const seal_manifest *mf, const char *path,
               const char **verdict, char digest_hex[65], uint64_t *size_out) {
    if (!mf || !path || !verdict) return -1;
    const char *name = base_name(path);

    /* Policy first: no path tricks, nothing oversized gets hashed forever. */
    if (strstr(path, "..") != NULL || name[0] == '\0' ||
        strlen(name) >= SEAL_NAME_MAX) {
        *verdict = SEAL_VERDICT_POLICY_FAIL;
        strcpy(digest_hex, "0000000000000000000000000000000000000000000000000000000000000000");
        if (size_out) *size_out = 0;
        return 0;
    }

    uint64_t size = 0;
    if (seal_hash_file(path, digest_hex, &size) != 0) {
        *verdict = SEAL_VERDICT_ERROR;
        strcpy(digest_hex, "0000000000000000000000000000000000000000000000000000000000000000");
        if (size_out) *size_out = 0;
        return 0;
    }
    if (size_out) *size_out = size;

    if (size > SEAL_MAX_ARTIFACT_BYTES) {
        *verdict = SEAL_VERDICT_POLICY_FAIL;
        return 0;
    }

    const seal_manifest_entry *e = seal_manifest_find(mf, name);
    if (!e) {
        *verdict = SEAL_VERDICT_UNLISTED;
        return 0;
    }
    if (e->size != size || strcmp(e->sha256, digest_hex) != 0) {
        *verdict = SEAL_VERDICT_MISMATCH;
        return 0;
    }
    *verdict = SEAL_VERDICT_SEALED;
    return 0;
}

void seal_chain_hash(const char *prev_hash, long seq, const char *artifact,
                     const char *digest_hex, uint64_t size, const char *verdict,
                     char out_hex[65]) {
    char buf[1024];
    int n = snprintf(buf, sizeof buf, "%s|%ld|%s|%s|%llu|%s",
                     prev_hash, seq, artifact, digest_hex,
                     (unsigned long long)size, verdict);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof buf) n = (int)sizeof buf - 1;
    uint8_t digest[32];
    sha256_once(buf, (size_t)n, digest);
    sha256_hex(digest, out_hex);
}
