/*
 * SHA-256, following the public standard FIPS 180-4.
 *
 * You do not need to understand this file to use it. Start with
 * file_checker.c and come back here when you are curious.
 *
 * In real products, use a well-tested library instead of your own copy.
 */

#include <string.h>  /* memcpy */

#include "sha256.h"

/* Fixed numbers from the standard. */
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* Moves the bits to the right. Bits that fall off come back on the left. */
static uint32_t rotate_right(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

/* Mixes one full 64-byte block into the hash. */
static void process_block(Sha256 *s)
{
    uint32_t w[64];
    uint32_t a = s->state[0], b = s->state[1];
    uint32_t c = s->state[2], d = s->state[3];
    uint32_t e = s->state[4], f = s->state[5];
    uint32_t g = s->state[6], h = s->state[7];
    int i;

    /* Join every 4 bytes into one 32-bit number. */
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)s->block[i * 4] << 24)
             | ((uint32_t)s->block[i * 4 + 1] << 16)
             | ((uint32_t)s->block[i * 4 + 2] << 8)
             | (uint32_t)s->block[i * 4 + 3];
    }

    /* Stretch those 16 numbers into 64. */
    for (i = 16; i < 64; i++) {
        uint32_t x = w[i - 15], y = w[i - 2];
        uint32_t s0 = rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3);
        uint32_t s1 = rotate_right(y, 17) ^ rotate_right(y, 19) ^ (y >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    /* Mix them in, 64 rounds. */
    for (i = 0; i < 64; i++) {
        uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + choose + K[i] + w[i];
        uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    s->state[0] += a;
    s->state[1] += b;
    s->state[2] += c;
    s->state[3] += d;
    s->state[4] += e;
    s->state[5] += f;
    s->state[6] += g;
    s->state[7] += h;
}

void sha256_start(Sha256 *s)
{
    /* The starting values also come from the standard. */
    static const uint32_t start[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    memcpy(s->state, start, sizeof(start));
    s->block_used = 0;
    s->total_bytes = 0;
}

void sha256_add(Sha256 *s, const uint8_t *data, size_t size)
{
    size_t i;

    for (i = 0; i < size; i++) {
        s->block[s->block_used] = data[i];
        s->block_used++;

        if (s->block_used == 64) {
            process_block(s);
            s->block_used = 0;
        }
    }
    s->total_bytes += size;
}

void sha256_finish(Sha256 *s, uint8_t hash[SHA256_SIZE])
{
    uint64_t total_bits = s->total_bytes * 8;
    uint8_t one = 0x80, zero = 0;
    uint8_t length[8];
    int i;

    /* The data must end with a 1 bit, then zeros, then its own length. */
    sha256_add(s, &one, 1);
    while (s->block_used != 56) {
        sha256_add(s, &zero, 1);
    }
    for (i = 0; i < 8; i++) {
        length[i] = (uint8_t)(total_bits >> (56 - 8 * i));
    }
    sha256_add(s, length, 8);

    /* Split the eight 32-bit numbers back into 32 bytes. */
    for (i = 0; i < SHA256_SIZE; i++) {
        hash[i] = (uint8_t)(s->state[i / 4] >> (24 - 8 * (i % 4)));
    }
}
