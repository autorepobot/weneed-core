// Copyright 2026 Weneed contributors. SPDX-License-Identifier: Apache-2.0
// Private Windows TLS 1.2 path. Include after struct aead_aes_gcm_ctx in e_aes.c.
#ifndef WENEED_VAES256_TLS12_H
#define WENEED_VAES256_TLS12_H

#if defined(WENEED_TLS12_VAES256_64) && defined(BORINGSSL_PREFIX) && \
    defined(_MSC_VER) && defined(_M_X64) && !defined(__clang__) && \
    !defined(BORINGSSL_FIPS) && !defined(OPENSSL_NO_ASM) && !defined(OPENSSL_SMALL)
#define WENEED_VAES256_TLS12_ACTIVE 1

#define weneed_v256_gmult BORINGSSL_ADD_PREFIX(BORINGSSL_PREFIX, weneed_v256_gmult)
#define weneed_v256_ghash BORINGSSL_ADD_PREFIX(BORINGSSL_PREFIX, weneed_v256_ghash)
#define weneed_v256_decrypt BORINGSSL_ADD_PREFIX(BORINGSSL_PREFIX, weneed_v256_decrypt)
void weneed_v256_gmult(uint8_t Xi[16], const u128 table[16]);
void weneed_v256_ghash(uint8_t Xi[16], const u128 table[16],
                      const uint8_t *in, size_t len);
void weneed_v256_decrypt(const uint8_t *in, uint8_t *out, size_t len,
                        const AES_KEY *key, uint8_t iv[16],
                        const u128 table[16], uint8_t Xi[16]);

static int weneed_gcm_v256_eligible(const struct aead_aes_gcm_ctx *ctx,
                                  size_t key_len) {
  return !FIPS_mode() && CRYPTO_is_FXSR_capable() &&
         CRYPTO_is_PCLMUL_capable() && CRYPTO_is_AESNI_capable() &&
         CRYPTO_is_AVX_capable() && CRYPTO_is_AVX2_capable() &&
         CRYPTO_is_VAES_capable() && CRYPTO_is_VPCLMULQDQ_capable() &&
         ctx->gcm_key.block == aes_hw_encrypt_wrapper &&
         ctx->ctr == aes_hw_ctr32_encrypt_blocks_wrapper &&
         ctx->gcm_key.gmult == gcm_gmult_avx &&
         ctx->gcm_key.ghash == gcm_ghash_avx &&
         ctx->gcm_key.use_hw_gcm_crypt == 1 &&
         ((key_len == 16 && ctx->ks.ks.rounds == 9) ||
          (key_len == 32 && ctx->ks.ks.rounds == 13));
}

static void weneed_gcm_v256_retable(u128 target[16], const u128 source[16]) {
  uint8_t *d = (uint8_t *)target;
  const uint8_t *s = (const uint8_t *)source;
  // H8..H1, followed by half-XOR order 8,6,7,5,4,2,3,1.
  // The original AVX table's final salt pair is already reversed.
  OPENSSL_memcpy(d, s + 160, 16);
  OPENSSL_memcpy(d + 16, s + 144, 16);
  OPENSSL_memcpy(d + 32, s + 112, 16);
  OPENSSL_memcpy(d + 48, s + 96, 16);
  OPENSSL_memcpy(d + 64, s + 64, 16);
  OPENSSL_memcpy(d + 80, s + 48, 16);
  OPENSSL_memcpy(d + 96, s + 16, 16);
  OPENSSL_memcpy(d + 112, s, 16);
  OPENSSL_memcpy(d + 128, s + 176, 8);
  OPENSSL_memcpy(d + 136, s + 136, 8);
  OPENSSL_memcpy(d + 144, s + 184, 8);
  OPENSSL_memcpy(d + 152, s + 128, 8);
  OPENSSL_memcpy(d + 160, s + 88, 8);
  OPENSSL_memcpy(d + 168, s + 40, 8);
  OPENSSL_memcpy(d + 176, s + 80, 8);
  OPENSSL_memcpy(d + 184, s + 32, 8);
  OPENSSL_memset(d + 192, 0, 64);
}

// Called only after the outer TLS12 callback proves nonce12/AAD13/64B/tag16.
// It preserves the formal G12D stack-copy clearing contract and key layout.
static int weneed_gcm_v256_open64(const struct aead_aes_gcm_ctx *ctx,
                                uint8_t *out, const uint8_t nonce[12],
                                const uint8_t in[64], const uint8_t tag[16],
                                const uint8_t aad[13]) {
  GCM128_CONTEXT gcm;
  OPENSSL_memset(&gcm, 0, offsetof(GCM128_CONTEXT, gcm_key));
  OPENSSL_memset((uint8_t *)&gcm + offsetof(GCM128_CONTEXT, mres), 0,
                 sizeof(gcm) - offsetof(GCM128_CONTEXT, mres));
  weneed_gcm_v256_retable(gcm.gcm_key.Htable, ctx->gcm_key.Htable);
  OPENSSL_memset((uint8_t *)&gcm.gcm_key + sizeof(gcm.gcm_key.Htable), 0,
                 sizeof(gcm.gcm_key) - sizeof(gcm.gcm_key.Htable));
  gcm.gcm_key.block = ctx->gcm_key.block;
  gcm.gcm_key.gmult = weneed_v256_gmult;
  gcm.gcm_key.ghash = weneed_v256_ghash;
  CRYPTO_gcm128_setiv(&gcm, &ctx->ks.ks, nonce, 12);
  OPENSSL_memcpy(gcm.Xi, aad, 13);
  gcm.len.aad = 13;
  weneed_v256_gmult(gcm.Xi, gcm.gcm_key.Htable);
  weneed_v256_decrypt(in, out, 64, &ctx->ks.ks, gcm.Yi,
                      gcm.gcm_key.Htable, gcm.Xi);
  CRYPTO_store_u32_be(gcm.Yi + 12, CRYPTO_load_u32_be(gcm.Yi + 12) + 4);
  gcm.len.msg = 64;
  if (!CRYPTO_gcm128_finish(&gcm, tag, 16)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
    return 0;
  }
  return 1;
}
// Called only after the outer TLS12 callback proves nonce12/AAD13/1024B/tag16.
// It preserves the formal G12D stack-copy clearing contract and key layout.
static int weneed_gcm_v256_open1024(const struct aead_aes_gcm_ctx *ctx,
                                uint8_t *out, const uint8_t nonce[12],
                                const uint8_t in[1024], const uint8_t tag[16],
                                const uint8_t aad[13]) {
  GCM128_CONTEXT gcm;
  OPENSSL_memset(&gcm, 0, offsetof(GCM128_CONTEXT, gcm_key));
  OPENSSL_memset((uint8_t *)&gcm + offsetof(GCM128_CONTEXT, mres), 0,
                 sizeof(gcm) - offsetof(GCM128_CONTEXT, mres));
  weneed_gcm_v256_retable(gcm.gcm_key.Htable, ctx->gcm_key.Htable);
  OPENSSL_memset((uint8_t *)&gcm.gcm_key + sizeof(gcm.gcm_key.Htable), 0,
                 sizeof(gcm.gcm_key) - sizeof(gcm.gcm_key.Htable));
  gcm.gcm_key.block = ctx->gcm_key.block;
  gcm.gcm_key.gmult = weneed_v256_gmult;
  gcm.gcm_key.ghash = weneed_v256_ghash;
  CRYPTO_gcm128_setiv(&gcm, &ctx->ks.ks, nonce, 12);
  OPENSSL_memcpy(gcm.Xi, aad, 13);
  gcm.len.aad = 13;
  weneed_v256_gmult(gcm.Xi, gcm.gcm_key.Htable);
  weneed_v256_decrypt(in, out, 1024, &ctx->ks.ks, gcm.Yi,
                      gcm.gcm_key.Htable, gcm.Xi);
  CRYPTO_store_u32_be(gcm.Yi + 12, CRYPTO_load_u32_be(gcm.Yi + 12) + 64);
  gcm.len.msg = 1024;
  if (!CRYPTO_gcm128_finish(&gcm, tag, 16)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
    return 0;
  }
  return 1;
}
// Called only after the outer TLS12 callback proves nonce12/AAD13/16384B/tag16.
// It preserves the formal G12D stack-copy clearing contract and key layout.
static int weneed_gcm_v256_open16384(const struct aead_aes_gcm_ctx *ctx,
                                uint8_t *out, const uint8_t nonce[12],
                                const uint8_t in[16384], const uint8_t tag[16],
                                const uint8_t aad[13]) {
  GCM128_CONTEXT gcm;
  OPENSSL_memset(&gcm, 0, offsetof(GCM128_CONTEXT, gcm_key));
  OPENSSL_memset((uint8_t *)&gcm + offsetof(GCM128_CONTEXT, mres), 0,
                 sizeof(gcm) - offsetof(GCM128_CONTEXT, mres));
  weneed_gcm_v256_retable(gcm.gcm_key.Htable, ctx->gcm_key.Htable);
  OPENSSL_memset((uint8_t *)&gcm.gcm_key + sizeof(gcm.gcm_key.Htable), 0,
                 sizeof(gcm.gcm_key) - sizeof(gcm.gcm_key.Htable));
  gcm.gcm_key.block = ctx->gcm_key.block;
  gcm.gcm_key.gmult = weneed_v256_gmult;
  gcm.gcm_key.ghash = weneed_v256_ghash;
  CRYPTO_gcm128_setiv(&gcm, &ctx->ks.ks, nonce, 12);
  OPENSSL_memcpy(gcm.Xi, aad, 13);
  gcm.len.aad = 13;
  weneed_v256_gmult(gcm.Xi, gcm.gcm_key.Htable);
  weneed_v256_decrypt(in, out, 16384, &ctx->ks.ks, gcm.Yi,
                      gcm.gcm_key.Htable, gcm.Xi);
  CRYPTO_store_u32_be(gcm.Yi + 12, CRYPTO_load_u32_be(gcm.Yi + 12) + 1024);
  gcm.len.msg = 16384;
  if (!CRYPTO_gcm128_finish(&gcm, tag, 16)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
    return 0;
  }
  return 1;
}
#endif  // WENEED_VAES256_TLS12_ACTIVE
#endif  // WENEED_VAES256_TLS12_H
