/* Finite deterministic equivalence and cross-decapsulation checks, not a
 * complete security review or full official KAT-suite certification. */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include "fips202.h"
static uint64_t trial, counter;
static void deterministic_rng(uint8_t *out, size_t n) {
    uint8_t input[16];
    for (unsigned j = 0; j < 8; j++) {
        input[j] = (uint8_t)(trial >> (8*j));
        input[8+j] = (uint8_t)(counter >> (8*j));
    }
    counter++;
    shake256(out, n, input, sizeof(input));
}
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL trial=%llu line=%d\n",(unsigned long long)trial,__LINE__); return 1; } } while(0)
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    OQS_init();
    OQS_KEM *k = OQS_KEM_new(argv[1]);
    CHECK(k);
    void *lib = dlopen(argv[2], RTLD_NOW|RTLD_LOCAL);
    if (!lib) { fprintf(stderr,"%s\n",dlerror()); return 1; }
    int (*keypair)(uint8_t *,uint8_t *) = dlsym(lib,"ntru_keypair");
    int (*enc)(uint8_t *,uint8_t *,const uint8_t *) = dlsym(lib,"ntru_enc");
    int (*dec)(uint8_t *,const uint8_t *,const uint8_t *) = dlsym(lib,"ntru_dec");
    CHECK(keypair && enc && dec);
    uint8_t *pk=calloc(1,k->length_public_key), *pk2=calloc(1,k->length_public_key);
    uint8_t *sk=calloc(1,k->length_secret_key), *sk2=calloc(1,k->length_secret_key);
    uint8_t *ct=calloc(1,k->length_ciphertext), *ct2=calloc(1,k->length_ciphertext);
    uint8_t ss[32], ss2[32], recovered[32], recovered2[32];
    CHECK(pk && pk2 && sk && sk2 && ct && ct2 && k->length_shared_secret==32);
    OQS_randombytes_custom_algorithm(deterministic_rng);
    for (trial=0; trial<100; trial++) {
        counter=0; CHECK(OQS_KEM_keypair(k,pk,sk)==OQS_SUCCESS);
        counter=0; CHECK(keypair(pk2,sk2)==0);
        CHECK(!memcmp(pk,pk2,k->length_public_key));
        CHECK(!memcmp(sk,sk2,k->length_secret_key));
        counter=1000; CHECK(OQS_KEM_encaps(k,ct,ss,pk)==OQS_SUCCESS);
        counter=1000; CHECK(enc(ct2,ss2,pk2)==0);
        CHECK(!memcmp(ct,ct2,k->length_ciphertext) && !memcmp(ss,ss2,32));
        CHECK(OQS_KEM_decaps(k,recovered,ct2,sk)==OQS_SUCCESS);
        CHECK(dec(recovered2,ct,sk2)==0);
        CHECK(!memcmp(ss,recovered,32) && !memcmp(ss,recovered2,32));
        ct[trial%k->length_ciphertext] ^= 1;
        CHECK(OQS_KEM_decaps(k,recovered,ct,sk)==OQS_SUCCESS);
        CHECK(dec(recovered2,ct,sk2)==0);
        CHECK(!memcmp(recovered,recovered2,32));
    }
    printf("PASS %s trials=100 keypair/encapsulation-byte-equivalence cross-decapsulation invalid-ciphertext-agreement\n",argv[1]);
    free(pk);free(pk2);free(sk);free(sk2);free(ct);free(ct2);
    OQS_KEM_free(k);dlclose(lib);OQS_destroy();return 0;
}
