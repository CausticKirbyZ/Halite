/*
 * profile_vectors.h - the malleable-profile golden vectors, shared by
 * BOTH implementations so they cannot drift (docs/protocol.md "Malleable
 * profiles"):
 *
 *   - implant/tools/profiletest.c - the native KAT rig, compiled and run
 *     by server/spec/profile_spec.cr (the ciphertest precedent)
 *   - server/spec/profile_spec.cr - asserts the Crystal side
 *     (ProfileCrypt / ProfileEncoding) against these same vectors
 *
 * The vectors are #define hex strings (not C byte arrays) so the Crystal
 * spec can parse them with the same regex-style reading wire_spec.cr
 * applies to wire.h.
 *
 * Shared crypt material: key = 0xA5 x 32, nonce = 01..08. Every
 * keystream vector below is the cipher applied to a ZERO plaintext with
 * that key/nonce (ct == ks for zero input), blocks 0 and 1 - the
 * counter resets per value, so block N is keystream bytes [N*bsize,
 * (N+1)*bsize).
 *
 * Provenance (each vector from an independent source):
 *   aes      FIPS-197 AES-256 block function (sleep_cipher.c, itself
 *            KAT'd by ciphertest against FIPS-197 + python
 *            cryptography/OpenSSL), driven as AES-256-CTR with
 *            IV = nonce||zeros(8) and the whole-block big-endian
 *            counter from 0 - the layout OpenSSL pins
 *   chacha20 RFC 8439 construction via sleep_cipher.c's block function,
 *            nonce12 = nonce||zeros(4), counter from 0 (cross-checked
 *            against python cryptography's ChaCha20 by the probe)
 *   salsa20  the ECRYPT-verified block function sleep_cipher.c ships
 *            (the same one the sleep-obfuscation KATs pin; OpenSSL 3.x
 *            has no salsa20 to cross-check against)
 *   xor/rc4  computed by the CRYSTAL side (server/src/profile.cr's
 *            ProfileCrypt - the independent implementation): repeating-
 *            key XOR and hand-rolled RC4, nonce mixed per byte
 */
#ifndef HALITE_PROFILE_VECTORS_H
#define HALITE_PROFILE_VECTORS_H

#define PV_KEY_HEX "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"
#define PV_NONCE_HEX "0102030405060708"

#define PV_AES_KS0      "c25cc6b6c716dea31d030d8736059248"
#define PV_AES_KS1      "7c7007df0801f348b44f5dcfd00d9df5"
#define PV_CHACHA20_KS0 "c09428dc4a35d774294b48c715c60c4a5f00f3b304e499eb943a316d4c0497d9527def557038f09641fd49037b2baed15f221227bd8124cbaa5858dc6ca39eb1"
#define PV_CHACHA20_KS1 "3fdaf6a1f87c811ce88fca25e35de0d9f0568f71e264935537beae78e86df4c2de93f8296f229791b143a35040514d952b9b8850c73e514b62281bdd142faa75"
#define PV_SALSA20_KS0  "62f9a2c6d840b06b28e06ee3a7af4f51838f2cfea8e0aeea5a58fbdcbabbaeb88c15ab656df1c5b73dc275e3bdc569627cad02a47fef77067708bd4df15bdec3"
#define PV_SALSA20_KS1  "7bd908b264a14dbbc43ba8a5893b8b4d0e3e3d00c7af874484f40c37d3ae1842dc7940c7383f896424f815eef23959ec274a427538b02f7390f6bf2c5eceebcb"

#define PV_XOR_KS0      "a4a7a6a1a0a3a2ada4a7a6a1a0a3a2ad"
#define PV_XOR_KS1      "a4a7a6a1a0a3a2ada4a7a6a1a0a3a2ad"
#define PV_RC4_KS0      "19740e7ccf3e6c5705b61ea13faa768e"
#define PV_RC4_KS1      "a4b16b0695fada660471aec3dfe3da10"

#endif /* HALITE_PROFILE_VECTORS_H */
