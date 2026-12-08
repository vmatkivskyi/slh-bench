#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "../lib/slh_dsa.h"
#include "../lib/slh_hash.h"
static void hex(const char*lab,const uint8_t*b,int n){printf("%s=",lab);for(int i=0;i<n;i++)printf("%02x",b[i]);printf("\n");}
int main(void){
  slh_ctx c;
  const slh_params *p = slh_params_get("128s");
  if(!p){ printf("no params 128s\n"); return 1; }
  slh_ctx_setup(&c,p,&slh_hash_sw);
  uint8_t pk_seed[16]; for(int i=0;i<16;i++) pk_seed[i]=(uint8_t)i;
  slh_ctx_seed(&c,pk_seed,NULL);
  /* build ADRSc via the real setters, distinct NONZERO fields incl. multi-byte tree (<2^54) */
  uint8_t adrs[22]; memset(adrs,0,22);
  slh_adrs_set_layer(adrs, 0x05u);
  slh_adrs_set_tree(adrs, 0x0012345678abcdefULL);
  slh_adrs_set_type_clear(adrs, 0x02u);
  slh_adrs_set_keypair(adrs, 0x11223344u);
  slh_adrs_set_chain(adrs, 0x00556677u);
  slh_adrs_set_hash(adrs, 0x008899aau);
  uint8_t l[16],r[16]; for(int i=0;i<16;i++){ l[i]=(uint8_t)(0x40+i); r[i]=(uint8_t)(0x80+i); }
  uint8_t out[16];
  slh_H(&c,adrs,l,r,out);
  hex("pk_seed",pk_seed,16);
  hex("adrs",adrs,22);
  hex("l",l,16);
  hex("r",r,16);
  hex("H_out",out,16);
  return 0;
}
