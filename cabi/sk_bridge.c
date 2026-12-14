#include "sk_bridge.h"

#include <stdlib.h>
#include <string.h>

extern uint32_t go_sk_api_version(void);
extern int go_sk_enroll(uint32_t alg, const uint8_t *challenge, size_t challenge_len,
    const char *application, uint8_t flags, const char *pin,
    struct sk_option **options, struct sk_enroll_response **enroll_response);
extern int go_sk_sign(uint32_t alg, const uint8_t *data, size_t data_len,
    const char *application, const uint8_t *key_handle, size_t key_handle_len,
    uint8_t flags, const char *pin, struct sk_option **options,
    struct sk_sign_response **sign_response);
extern int go_sk_load_resident_keys(const char *pin, struct sk_option **options,
    struct sk_resident_key ***rks, size_t *nrks);

SK_EXPORT uint32_t sk_api_version(void) {
    return go_sk_api_version();
}

SK_EXPORT int sk_enroll(uint32_t alg, const uint8_t *challenge, size_t challenge_len,
    const char *application, uint8_t flags, const char *pin,
    struct sk_option **options, struct sk_enroll_response **enroll_response) {
    return go_sk_enroll(alg, challenge, challenge_len, application, flags, pin, options, enroll_response);
}

SK_EXPORT int sk_sign(uint32_t alg, const uint8_t *data, size_t data_len,
    const char *application, const uint8_t *key_handle, size_t key_handle_len,
    uint8_t flags, const char *pin, struct sk_option **options,
    struct sk_sign_response **sign_response) {
    return go_sk_sign(alg, data, data_len, application, key_handle, key_handle_len, flags, pin, options, sign_response);
}

SK_EXPORT int sk_load_resident_keys(const char *pin, struct sk_option **options,
    struct sk_resident_key ***rks, size_t *nrks) {
    return go_sk_load_resident_keys(pin, options, rks, nrks);
}

struct sk_enroll_response *sk_alloc_enroll_response(void) {
    return (struct sk_enroll_response *)calloc(1, sizeof(struct sk_enroll_response));
}

void sk_free_enroll_response(struct sk_enroll_response *r) {
    if (!r) return;
    free(r->public_key);
    free(r->key_handle);
    free(r->signature);
    free(r->attestation_cert);
    free(r->authdata);
    free(r);
}

struct sk_sign_response *sk_alloc_sign_response(void) {
    return (struct sk_sign_response *)calloc(1, sizeof(struct sk_sign_response));
}

void sk_free_sign_response(struct sk_sign_response *r) {
    if (!r) return;
    free(r->sig_r);
    free(r->sig_s);
    free(r);
}

struct sk_resident_key **sk_alloc_rk_array(size_t n) {
    if (n == 0) return NULL;
    return (struct sk_resident_key **)calloc(n, sizeof(struct sk_resident_key *));
}

struct sk_resident_key *sk_alloc_rk(void) {
    return (struct sk_resident_key *)calloc(1, sizeof(struct sk_resident_key));
}

void sk_rk_array_set(struct sk_resident_key **arr, size_t idx, struct sk_resident_key *rk) {
    arr[idx] = rk;
}

void sk_free_rk_array(struct sk_resident_key **arr, size_t n) {
    if (!arr) return;
    for (size_t i = 0; i < n; i++) {
        struct sk_resident_key *rk = arr[i];
        if (!rk) continue;
        free(rk->application);
        free(rk->key.public_key);
        free(rk->key.key_handle);
        free(rk->key.signature);
        free(rk->key.attestation_cert);
        free(rk->key.authdata);
        free(rk->user_id);
        free(rk);
    }
    free(arr);
}

struct sk_option *sk_option_at(struct sk_option **opts, size_t idx) {
    if (!opts) return NULL;
    return opts[idx];
}

void *sk_c_dup_bytes(const void *src, size_t n) {
    if (!src || n == 0) return NULL;
    void *dst = malloc(n);
    if (!dst) return NULL;
    memcpy(dst, src, n);
    return dst;
}
