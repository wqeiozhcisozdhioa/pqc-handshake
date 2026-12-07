#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#ifndef TARGET_ALGORITHM
#error TARGET_ALGORITHM required
#endif
#ifdef REFERENCE_BACKEND
#ifndef GENERIC_REFERENCE
#ifndef PARAMETER_509
#define ntru_keypair PQCLEAN_NTRUHPS2048677_CLEAN_crypto_kem_keypair
#define ntru_enc PQCLEAN_NTRUHPS2048677_CLEAN_crypto_kem_enc
#define ntru_dec PQCLEAN_NTRUHPS2048677_CLEAN_crypto_kem_dec
#else
#define ntru_keypair PQCLEAN_NTRUHPS2048509_CLEAN_crypto_kem_keypair
#define ntru_enc PQCLEAN_NTRUHPS2048509_CLEAN_crypto_kem_enc
#define ntru_dec PQCLEAN_NTRUHPS2048509_CLEAN_crypto_kem_dec
#endif
#endif
#define DISPATCH_PREFIX "REFERENCE_EXTENSION_DISPATCH="
#else
#define DISPATCH_PREFIX "NEON_EXTENSION_DISPATCH="
#endif
extern int ntru_keypair(unsigned char *, unsigned char *);
extern int ntru_enc(unsigned char *, unsigned char *, const unsigned char *);
extern int ntru_dec(unsigned char *, const unsigned char *, const unsigned char *);
static OQS_STATUS keypair(uint8_t *pk, uint8_t *sk) {
    return ntru_keypair(pk, sk) == 0 ? OQS_SUCCESS : OQS_ERROR;
}
static OQS_STATUS encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    return ntru_enc(ct, ss, pk) == 0 ? OQS_SUCCESS : OQS_ERROR;
}
static OQS_STATUS decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return ntru_dec(ss, ct, sk) == 0 ? OQS_SUCCESS : OQS_ERROR;
}
OQS_KEM *OQS_KEM_new(const char *name) {
    OQS_KEM *(*original)(const char *) = dlsym(RTLD_NEXT, "OQS_KEM_new");
    if (!original) abort();
    OQS_KEM *kem = original(name);
    if (kem && strcmp(name, TARGET_ALGORITHM) == 0) {
        kem->keypair = keypair;
        kem->encaps = encaps;
        kem->decaps = decaps;
        fprintf(stderr, DISPATCH_PREFIX "%s\n", name);
    }
    return kem;
}
