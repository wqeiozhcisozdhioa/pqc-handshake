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
    if (argc != 3 && argc != 4) return 2;
    int cross_only = argc == 4 && strcmp(argv[3],"--cross-only")==0;
    OQS_init();
    OQS_KEM *k = OQS_KEM_new(argv[1]);
    CHECK(k);
    void *lib = dlopen(argv[2], RTLD_NOW|RTLD_LOCAL);
    if (!lib) { fprintf(stderr,"%s\n",dlerror()); return 1; }
    int (*keypair)(uint8_t *,uint8_t *) = dlsym(lib,"ntru_keypair");
    int (*enc)(uint8_t *,uint8_t *,const uint8_t *) = dlsym(lib,"ntru_enc");
    int (*dec)(uint8_t *,const uint8_t *,const uint8_t *) = dlsym(lib,"ntru_dec");
    if (!keypair && strstr(argv[1],"NTRU-HPS-2048-")) {
        char prefix[100],symbol[150];
        snprintf(prefix,sizeof(prefix),"PQCLEAN_NTRUHPS2048%s_CLEAN_crypto_kem_",strstr(argv[1],"509")?"509":"677");
        snprintf(symbol,sizeof(symbol),"%skeypair",prefix);keypair=dlsym(lib,symbol);
        snprintf(symbol,sizeof(symbol),"%senc",prefix);enc=dlsym(lib,symbol);
        snprintf(symbol,sizeof(symbol),"%sdec",prefix);dec=dlsym(lib,symbol);
    }
    CHECK(keypair && enc && dec);
    uint8_t *pk=calloc(1,k->length_public_key), *pk2=calloc(1,k->length_public_key);
    uint8_t *sk=calloc(1,k->length_secret_key), *sk2=calloc(1,k->length_secret_key);
    uint8_t *ct=calloc(1,k->length_ciphertext), *ct2=calloc(1,k->length_ciphertext);
    uint8_t ss[32], ss2[32], recovered[32], recovered2[32];
    CHECK(pk && pk2 && sk && sk2 && ct && ct2 && k->length_shared_secret<=32);
    OQS_randombytes_custom_algorithm(deterministic_rng);
    for (trial=0; trial<100; trial++) {
        counter=0; CHECK(OQS_KEM_keypair(k,pk,sk)==OQS_SUCCESS);
        counter=0; CHECK(keypair(pk2,sk2)==0);
        if (!cross_only) {
            CHECK(!memcmp(pk,pk2,k->length_public_key));
            CHECK(!memcmp(sk,sk2,k->length_secret_key));
        }
        counter=1000; CHECK(OQS_KEM_encaps(k,ct,ss,pk)==OQS_SUCCESS);
        counter=1000; CHECK(enc(ct2,ss2,pk2)==0);
        if (!cross_only) CHECK(!memcmp(ct,ct2,k->length_ciphertext) && !memcmp(ss,ss2,k->length_shared_secret));
        CHECK(OQS_KEM_decaps(k,recovered,ct2,sk2)==OQS_SUCCESS);
        CHECK(dec(recovered2,ct,sk)==0);
        CHECK(!memcmp(ss2,recovered,k->length_shared_secret) && !memcmp(ss,recovered2,k->length_shared_secret));
        ct[trial%k->length_ciphertext] ^= 1;
        CHECK(OQS_KEM_decaps(k,recovered,ct,sk)==OQS_SUCCESS);
        CHECK(dec(recovered2,ct,sk)==0);
        CHECK(!memcmp(recovered,recovered2,k->length_shared_secret));
    }
    printf("PASS %s trials=100 byte-equivalence=%s cross-decapsulation invalid-ciphertext-agreement\n",argv[1],cross_only?"not-required-distinct-sampling-order":"yes");
    free(pk);free(pk2);free(sk);free(sk2);free(ct);free(ct2);
    OQS_KEM_free(k);dlclose(lib);OQS_destroy();return 0;
}
