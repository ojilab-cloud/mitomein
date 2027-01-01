/* One key store for both programs: the store of the key part, with the signature of fake-cng.c.
 * Also the SID that Windows derives for the service. It is no evidence of Windows behaviour. */
#include "../../../machine-key-trial/tests/fake-pcp.c"

typedef struct { uint16_t length, capacity; const uint16_t *text; } counted_t;
int cng_NCryptSignHash(void *key, void *padding, const uint8_t *hash, int hash_size, uint8_t *out, int size, int *written, int flags);
void cng_fake_reset(void);
void fake_signature(int fault);
static int damaged;

void real_reset(void) {
    fake_reset();
    cng_fake_reset();
    damaged = 0;
    /* The public point of the store is the base point, so its private key is 1: the "wrong" key there. */
    fake_signature(1);
}
void real_damage(void) { damaged = 1; }
int NCryptSignHash(void *key, void *padding, const uint8_t *hash, int hash_size, uint8_t *out, int size, int *written, int flags) {
    int fault = enter("sign");
    object_t *o = object(key, KEY);
    if (!o) return INVALID;
    require(o->phase == REOPENED && stored && !foreign, "signed through another handle than one opened by name");
    if (fault) return fault_status;
    int status = cng_NCryptSignHash((void *)0x1240, padding, hash, hash_size, out, size, written, flags);
    if (damaged) out[63] ^= 1;
    return status;
}
int32_t RtlCreateServiceSid(const counted_t *name, uint8_t *sid, uint32_t *length) {
    static const uint32_t parts[] = { 80, 2544159242u, 1199228935u, 1245548016u, 2476506506u, 1423743820u };
    require(is(name->text, "MitomeinHyperVTrial418dc0f1") && name->length == 54 && *length >= 32, "RtlCreateServiceSid");
    memcpy(sid, "\1\6\0\0\0\0\0\5", 8);
    memcpy(sid + 8, parts, sizeof parts);
    *length = 32;
    return 0;
}
