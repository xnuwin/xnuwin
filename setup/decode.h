// Decoders xnuwin-setup needs on a plain Windows: no zlib, no liblzma there.
#pragma once
#include <stdint.h>
#include <stddef.h>

// RFC 1951 deflate (raw): 0, *out_len bytes written; -1 on bad or truncated data
int inflate_raw(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len);
// RFC 1950 zlib (2-byte header, deflate, Adler-32 not checked)
int inflate_zlib(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len);

// One .xz stream whose first block holds out_len bytes, LZMA2 only (pbzx chunks): 0 or -1
int xz_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);
