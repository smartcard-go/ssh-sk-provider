#ifndef SMARTCARD_GO_SSH_SK_BRIDGE_H
#define SMARTCARD_GO_SSH_SK_BRIDGE_H

#include "include/sk-api.h"

#ifdef _WIN32
#define SK_EXPORT __declspec(dllexport)
#else
#define SK_EXPORT __attribute__((visibility("default")))
#endif

/* Helpers for allocating OpenSSH-freeable C structures from Go. */
struct sk_enroll_response *sk_alloc_enroll_response(void);
void sk_free_enroll_response(struct sk_enroll_response *r);
struct sk_sign_response *sk_alloc_sign_response(void);
void sk_free_sign_response(struct sk_sign_response *r);
struct sk_resident_key **sk_alloc_rk_array(size_t n);
struct sk_resident_key *sk_alloc_rk(void);
void sk_rk_array_set(struct sk_resident_key **arr, size_t idx, struct sk_resident_key *rk);
void sk_free_rk_array(struct sk_resident_key **arr, size_t n);
struct sk_option *sk_option_at(struct sk_option **opts, size_t idx);
void *sk_c_dup_bytes(const void *src, size_t n);

#endif /* SMARTCARD_GO_SSH_SK_BRIDGE_H */
