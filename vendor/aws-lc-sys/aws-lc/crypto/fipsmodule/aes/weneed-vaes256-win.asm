; Weneed private namespace wrapper. SPDX-License-Identifier: Apache-2.0
; The included generated BoringSSL assembly is preserved byte-for-byte.
%include "openssl/boringssl_prefix_symbols_nasm.inc"
%xdefine gcm_init_vpclmulqdq_avx2 BORINGSSL_PREFIX %+ _weneed_v256_init
%xdefine gcm_gmult_vpclmulqdq_avx2 BORINGSSL_PREFIX %+ _weneed_v256_gmult
%xdefine gcm_ghash_vpclmulqdq_avx2 BORINGSSL_PREFIX %+ _weneed_v256_ghash
%xdefine aes_gcm_enc_update_vaes_avx2 BORINGSSL_PREFIX %+ _weneed_v256_encrypt
%xdefine aes_gcm_dec_update_vaes_avx2 BORINGSSL_PREFIX %+ _weneed_v256_decrypt
; All five aliases above are fully expanded. Do not invoke the upstream
; BoringSSL namespace include inside this private translation unit.
%undef BORINGSSL_PREFIX
%include "weneed-vaes256-upstream.asm"
