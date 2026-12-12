// Private experimental byte ABI. ISC; derived from the R115 private ABI.
#ifndef WENEED_KEYGEN_FIXED51_H
#define WENEED_KEYGEN_FIXED51_H
#include <openssl/base.h>
#if defined(WENEED_KEYGEN_FIXED51) && defined(_MSC_VER) && defined(_M_X64) && !defined(__clang__) && !defined(BORINGSSL_FIPS) && !defined(OPENSSL_NO_ASM) && !defined(OPENSSL_SMALL)
#define WENEED_KEYGEN_FIXED51_ACTIVE 1
#endif
#if defined(BORINGSSL_PREFIX)
#define weneed_x25519_public_fixed51 BORINGSSL_ADD_PREFIX(BORINGSSL_PREFIX, weneed_x25519_public_fixed51)
#define weneed_x25519_public_fixed51_active BORINGSSL_ADD_PREFIX(BORINGSSL_PREFIX, weneed_x25519_public_fixed51_active)
#endif
#ifdef __cplusplus
extern "C" {
#endif
void weneed_x25519_public_fixed51(uint8_t out[32], const uint8_t key[32]);
int weneed_x25519_public_fixed51_active(void);
#ifdef __cplusplus
}
#endif
#endif
