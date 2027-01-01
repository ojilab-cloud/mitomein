/* Synthetic CNG and TBS boundary for Linux checks. It does not reproduce Windows behaviour.
 * The key is the published P-256 example of RFC 6979 A.2.5, not a secret; OpenSSL signs with it. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The checks of the trial build this file with the name of the trial key. */
#ifndef KEY_NAME
#define KEY_NAME "Mitomein.HyperV.HostEvidence.v1"
#endif
enum { PROVIDER = 0x1230, KEY = 0x1240, ALGORITHM = 0x1250, PUBLIC = 0x1260, FAILED = -1 };
enum { OPEN_PROVIDER = 1, OPEN_KEY, EXPORT, SIGN, TBS, OPEN_ALGORITHM, IMPORT, VERIFY };
enum { WRONG_KEY = 1, DAMAGED, SHORT };
typedef struct { char name[32]; uint8_t value[2048]; int length, status; } property_t;

static property_t properties[8];
static int property_count, failing, signature_fault, export_length, tpm_version, open_handles, bad_calls, signatures;
static int opened, failing_release, failing_after_export;
static volatile int blocked; /* Released from another thread than the signing one. */
static uint8_t blob[72], imported[72];
static EC_KEY *registered, *other;

static int is(const uint16_t *wide, const char *text) {
    while (*text && *wide == (uint8_t)*text) wide++, text++;
    return !*text && !*wide;
}
static void require(int condition) { if (!condition) bad_calls++; }

static EC_KEY *private_key(const char *hex) {
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *d = 0;
    EC_POINT *point = EC_POINT_new(EC_KEY_get0_group(key));
    BN_hex2bn(&d, hex);
    EC_POINT_mul(EC_KEY_get0_group(key), point, d, 0, 0, 0);
    EC_KEY_set_private_key(key, d);
    EC_KEY_set_public_key(key, point);
    EC_POINT_free(point);
    BN_free(d);
    return key;
}

void fake_reset(void) {
    if (!registered) {
        registered = private_key("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        other = private_key("1");
    }
    uint8_t point[65];
    EC_POINT_point2oct(EC_KEY_get0_group(registered), EC_KEY_get0_public_key(registered),
        POINT_CONVERSION_UNCOMPRESSED, point, sizeof point, 0);
    memcpy(blob, "ECS1\x20\0\0\0", 8);
    memcpy(blob + 8, point + 1, 64);
    property_count = failing = signature_fault = open_handles = opened = bad_calls = signatures = blocked = 0;
    failing_release = failing_after_export = 0;
    export_length = 72;
    tpm_version = 2;
}
void fake_property(const char *name, const uint8_t *value, int length, int status) {
    property_t *p = properties;
    while (p < properties + property_count && strcmp(p->name, name)) p++;
    if (p == properties + property_count) property_count++;
    snprintf(p->name, sizeof p->name, "%s", name);
    memcpy(p->value, value, length > 0 && length <= (int)sizeof p->value ? length : 0);
    p->length = length;
    p->status = status;
}
void fake_fail(int call) { failing = call; }
/* The release with this number, counted from 1, fails and leaves its handle open. */
void fake_fail_release(int number) { failing_release = number; }
/* The call fails from the moment that the key was exported once. */
void fake_fail_after_export(int call) { failing_after_export = call; }
void fake_signature(int fault) { signature_fault = fault; }
/* Another key takes the name once this one was exported. */
static int replaced;
void fake_replace_after_export(void) { replaced = 1; }
void fake_blob(int offset, uint8_t value, int length) { blob[offset] = value; export_length = length; }
void fake_tpm(int version) { tpm_version = version; }
void fake_block(int block) { blocked = block; }
int fake_opened(void) { return opened; }
int fake_open_handles(void) { return open_handles; }
int fake_bad_calls(void) { return bad_calls; }
int fake_signatures(void) { return signatures; }

static int open_handle(int call, void **out, intptr_t handle) {
    *out = 0;
    if (failing == call) return FAILED;
    *out = (void *)handle;
    open_handles++;
    opened++;
    return 0;
}
int NCryptOpenStorageProvider(void **out, const uint16_t *name, int flags) {
    require(is(name, "Microsoft Platform Crypto Provider") && !flags);
    return open_handle(OPEN_PROVIDER, out, PROVIDER);
}
int NCryptOpenKey(void *provider, void **out, const uint16_t *name, int legacy, int flags) {
    require(provider == (void *)PROVIDER && is(name, KEY_NAME) && !legacy && flags == 0x60);
    return open_handle(OPEN_KEY, out, KEY);
}
int NCryptGetProperty(void *handle, const uint16_t *name, uint8_t *out, int size, int *written, int flags) {
    require(handle == (void *)(intptr_t)(is(name, "Impl Type") ? PROVIDER : KEY));
    require(flags == (is(name, "Security Descr") ? 0x47 : 0x40));
    *written = 0;
    for (property_t *p = properties; p < properties + property_count; p++) {
        if (!is(name, p->name)) continue;
        *written = p->length;
        if (p->status) return p->status;
        if (p->length > 0 && p->length <= size) memcpy(out, p->value, p->length);
        return 0;
    }
    return FAILED;
}
int NCryptExportKey(void *key, void *wrap, const uint16_t *type, void *parameters, uint8_t *out, int size, int *written, int flags) {
    require(key == (void *)KEY && !wrap && is(type, "ECCPUBLICBLOB") && !parameters && size == 72 && flags == 0x40);
    memcpy(out, blob, 72);
    if (replaced) blob[20] ^= 1, replaced = 0;
    *written = export_length;
    int status = failing == EXPORT ? FAILED : 0;
    if (failing_after_export) failing = failing_after_export, failing_after_export = 0;
    return status;
}
int NCryptSignHash(void *key, void *padding, const uint8_t *hash, int hash_size, uint8_t *out, int size, int *written, int flags) {
    require(key == (void *)KEY && !padding && hash_size == 32 && size == 64 && flags == 0x40);
    signatures++;
    while (blocked) usleep(1000);
    ECDSA_SIG *signature = ECDSA_do_sign(hash, 32, signature_fault == WRONG_KEY ? other : registered);
    const BIGNUM *r, *s;
    ECDSA_SIG_get0(signature, &r, &s);
    BN_bn2binpad(r, out, 32);
    BN_bn2binpad(s, out + 32, 32);
    ECDSA_SIG_free(signature);
    if (signature_fault == DAMAGED) out[63] ^= 1;
    *written = signature_fault == SHORT ? 63 : 64;
    return failing == SIGN ? FAILED : 0;
}
int NCryptFreeObject(void *handle) {
    require(handle == (void *)PROVIDER || handle == (void *)KEY);
    if (failing_release && !--failing_release) return FAILED;
    open_handles--;
    return 0;
}
uint32_t Tbsi_GetDeviceInfo(uint32_t size, uint32_t *info) {
    require(size == 16 && info[0] == 2);
    info[1] = tpm_version;
    return failing == TBS ? 0x8028400f : 0;
}
int BCryptOpenAlgorithmProvider(void **out, const uint16_t *name, const uint16_t *implementation, int flags) {
    require(is(name, "ECDSA_P256") && is(implementation, "Microsoft Primitive Provider") && !flags);
    return open_handle(OPEN_ALGORITHM, out, ALGORITHM);
}
int BCryptImportKeyPair(void *algorithm, void *wrap, const uint16_t *type, void **out, const uint8_t *input, int size, int flags) {
    require(algorithm == (void *)ALGORITHM && !wrap && is(type, "ECCPUBLICBLOB") && size == 72 && !flags);
    memcpy(imported, input, 72);
    return open_handle(IMPORT, out, PUBLIC);
}
/* Also used by the check itself, with the registered point, to judge a returned signature. */
int fake_verify(const uint8_t *public_blob, const uint8_t *hash, const uint8_t *value) {
    uint8_t point[65] = { 4 };
    memcpy(point + 1, public_blob + 8, 64);
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    ECDSA_SIG *signature = ECDSA_SIG_new();
    ECDSA_SIG_set0(signature, BN_bin2bn(value, 32, 0), BN_bin2bn(value + 32, 32, 0));
    int valid = EC_KEY_oct2key(key, point, 65, 0) == 1 && ECDSA_do_verify(hash, 32, signature, key) == 1;
    ECDSA_SIG_free(signature);
    EC_KEY_free(key);
    return valid;
}
int BCryptVerifySignature(void *key, void *padding, const uint8_t *hash, int hash_size, const uint8_t *value, int size, int flags) {
    require(key == (void *)PUBLIC && !padding && hash_size == 32 && size == 64 && !flags);
    return failing != VERIFY && fake_verify(imported, hash, value) ? 0 : FAILED;
}
int BCryptDestroyKey(void *key) { require(key == (void *)PUBLIC); open_handles--; return 0; }
int BCryptCloseAlgorithmProvider(void *algorithm, int flags) {
    require(algorithm == (void *)ALGORITHM && !flags); open_handles--; return 0;
}
