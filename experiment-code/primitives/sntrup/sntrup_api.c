#include <stddef.h>
#include <stdint.h>
#include <openssl/sha.h>
extern int crypto_kem_sntrup761_ref_keypair(unsigned char *,unsigned char *);
extern int crypto_kem_sntrup761_ref_enc(unsigned char *,unsigned char *,const unsigned char *);
extern int crypto_kem_sntrup761_ref_dec(unsigned char *,const unsigned char *,const unsigned char *);
int ntru_keypair(unsigned char *pk,unsigned char *sk) { return crypto_kem_sntrup761_ref_keypair(pk,sk); }
int ntru_enc(unsigned char *ct,unsigned char *ss,const unsigned char *pk) { return crypto_kem_sntrup761_ref_enc(ct,ss,pk); }
int ntru_dec(unsigned char *ss,const unsigned char *ct,const unsigned char *sk) { return crypto_kem_sntrup761_ref_dec(ss,ct,sk); }
void sha512(uint8_t *out,const uint8_t *in,size_t n) { SHA512(in,n,out); }
