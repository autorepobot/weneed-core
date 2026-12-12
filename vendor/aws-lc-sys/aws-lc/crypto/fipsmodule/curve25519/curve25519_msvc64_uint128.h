// Private native MSVC arithmetic. Unsigned operations are modulo 2^128.
// Copyright (c) 2026 Weneed Proxy contributors. SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <intrin.h>
struct MsvcU128 {
  uint64_t lo, hi;
  MsvcU128() = default;
  __forceinline MsvcU128(uint64_t value) : lo(value), hi(0) {}
  __forceinline MsvcU128(uint64_t low, uint64_t high) : lo(low), hi(high) {}
  __forceinline explicit operator uint64_t() const { return lo; }
};
static_assert(sizeof(MsvcU128) == 16, "two words");
__forceinline MsvcU128 operator+(MsvcU128 a, MsvcU128 b) {
  MsvcU128 r;
  unsigned char carry = _addcarry_u64(0, a.lo, b.lo, &r.lo);
  (void)_addcarry_u64(carry, a.hi, b.hi, &r.hi);
  return r;
}
__forceinline MsvcU128 operator*(MsvcU128 a, uint64_t b) {
  MsvcU128 r;
  r.lo = _umul128(a.lo, b, &r.hi);
  r.hi += a.hi * b;
  return r;
}
__forceinline MsvcU128 operator>>(MsvcU128 a, unsigned n) {
  // n is public; all arithmetic-body calls use constant 51.
  if (n == 0) return a;
  if (n < 64) return MsvcU128(__shiftright128(a.lo, a.hi, (unsigned char)n), a.hi >> n);
  if (n < 128) return MsvcU128(a.hi >> (n - 64), 0);
  return MsvcU128(0, 0);
}
__forceinline uint64_t operator&(MsvcU128 a, uint64_t mask) { return a.lo & mask; }
