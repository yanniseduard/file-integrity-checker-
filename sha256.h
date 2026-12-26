/*
 * SHA-256: turns any data into a 32-byte "fingerprint" (a hash).
 */

#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>  /* size_t */
#include <stdint.h>  /* uint8_t, uint32_t, uint64_t: numbers of an exact size */

#define SHA256_SIZE 32   /* a SHA-256 hash is always 32 bytes */

typedef struct {
    uint32_t state[8];    /* the hash so far */
    uint8_t block[64];    /* data waiting to be processed */
    size_t block_used;    /* how many bytes of block are filled */
    uint64_t total_bytes; /* how much data we have seen in total */
} Sha256;

/* Use them in this order: start once, add as often as needed, finish once. */
void sha256_start(Sha256 *s);
void sha256_add(Sha256 *s, const uint8_t *data, size_t size);
void sha256_finish(Sha256 *s, uint8_t hash[SHA256_SIZE]);

#endif
