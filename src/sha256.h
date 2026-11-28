/* sha256.h - SHA-256 (FIPS 180-4), public interface. Part of SealReceipt. */
#ifndef SEAL_SHA256_H
#define SEAL_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    uint32_t datalen;
} SHA256_CTX;

void sha256_init(SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len);
void sha256_final(SHA256_CTX *ctx, uint8_t hash[32]);

/* Convenience: hash a memory buffer in one shot. */
void sha256_once(const void *data, size_t len, uint8_t hash[32]);

/* Render a 32-byte digest as 64 lowercase hex chars + NUL. */
void sha256_hex(const uint8_t hash[32], char out[65]);

#endif
