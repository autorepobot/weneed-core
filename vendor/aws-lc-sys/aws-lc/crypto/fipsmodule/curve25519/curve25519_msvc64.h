// Private byte ABI for the native MSVC x64 cc-builder only.
// Copyright (c) 2026 Weneed Proxy contributors. SPDX-License-Identifier: ISC
#ifndef WENEED_CURVE25519_MSVC64_H
#define WENEED_CURVE25519_MSVC64_H
#include <openssl/base.h>
#if defined(WENEED_X25519_MSVC64) && defined(_MSC_VER) && \
    defined(_M_X64) && !defined(__clang__) && !defined(BORINGSSL_FIPS) && \
    !defined(OPENSSL_NO_ASM)
#define WENEED_X25519_MSVC64_ACTIVE 1
#if defined(BORINGSSL_PREFIX)
#define weneed_x25519_scalar_mult_msvc64 \
  BORINGSSL_ADD_PREFIX(BORINGSSL_PREFIX, weneed_x25519_scalar_mult_msvc64)
#endif
#if defined(__cplusplus)
extern "C" {
#endif
void weneed_x25519_scalar_mult_msvc64(uint8_t out[32], const uint8_t key[32],
                                   const uint8_t peer[32]);
#if defined(__cplusplus)
}
#endif
#endif
#endif
