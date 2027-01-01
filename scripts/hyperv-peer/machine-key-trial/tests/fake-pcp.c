/* Synthetic CNG and TBS for Linux checks: a store of one name, handles, and one fault at a time.
 * It encodes assumptions about Windows and is never evidence of how PCP behaves. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { PROVIDER = 1, KEY };
enum { UNFINISHED = 1, FINISHED, REOPENED };
enum { BEFORE = 1, AFTER };
enum { NOT_FOUND = (int)0x80090016, EXISTS = (int)0x8009000F, INVALID = (int)0x80090026, UNSUPPORTED = (int)0x80090029 };
typedef struct { uint8_t sd[512]; int sd_length, set; uint32_t export, usage; uint8_t blob[72], name[34]; } record_t;
typedef struct { int kind, phase, live; record_t record; } object_t;
typedef struct { char name[32]; int phase, length, status; uint8_t value[2048]; } answer_t;

static object_t objects[32];
static answer_t answers[8];
static record_t store;
static int stored, foreign, object_count, answer_count, bad_calls, calls, fault_at, fault_mode, fault_status, deletions;
static char trace[4096], bad[256];

static int is(const uint16_t *wide, const char *text) {
    while (*text && *wide == (uint8_t)*text) wide++, text++;
    return !*text && !*wide;
}
static void require(int condition, const char *what) {
    if (condition) return;
    bad_calls++;
    snprintf(bad, sizeof bad, "%s", what);
}
/* Records a call and tells whether it is the one that must fail. */
static int enter(const char *call) {
    size_t used = strlen(trace);
    snprintf(trace + used, sizeof trace - used, "%s;", call);
    return ++calls == fault_at ? fault_mode : 0;
}
static object_t *object(void *handle, int kind) {
    intptr_t index = (intptr_t)handle - 0x1000;
    int valid = index >= 0 && index < object_count && objects[index].live && objects[index].kind == kind;
    require(valid, "dead or wrong handle");
    return valid ? &objects[index] : 0;
}
static void *new_object(int kind, int phase, const record_t *record) {
    object_t *o = &objects[object_count];
    memset(o, 0, sizeof *o);
    o->kind = kind;
    o->phase = phase;
    o->live = 1;
    if (record) o->record = *record;
    return (void *)(intptr_t)(0x1000 + object_count++);
}
static void fill(record_t *r, uint8_t seed) {
    static const uint8_t g[64] = {
        0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
        0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96,
        0x4f,0xe3,0x42,0xe2,0xfe,0x1a,0x7f,0x9b,0x8e,0xe7,0xeb,0x4a,0x7c,0x0f,0x9e,0x16,
        0x2b,0xce,0x33,0x57,0x6b,0x31,0x5e,0xce,0xcb,0xb6,0x40,0x68,0x37,0xbf,0x51,0xf5 };
    memset(r, 0, sizeof *r);
    r->export = 3;
    r->usage = 0xffffff;
    memcpy(r->blob, "ECS1\x20\0\0\0", 8);
    memcpy(r->blob + 8, g, 64);
    r->blob[71] ^= seed;
    memset(r->name, seed + 1, 34);
    r->name[0] = 0;
    r->name[1] = 0x0b;
}

void fake_reset(void) {
    stored = foreign = object_count = answer_count = bad_calls = calls = fault_at = fault_mode = deletions = 0;
    trace[0] = bad[0] = 0;
}
void fake_foreign(void) { fill(&store, 9); stored = foreign = 1; }
void fake_fault(int at, int mode, int status) { fault_at = at; fault_mode = mode; fault_status = status; }
void fake_answer(const char *name, int phase, const uint8_t *value, int length, int status) {
    answer_t *a = &answers[answer_count++];
    snprintf(a->name, sizeof a->name, "%s", name);
    a->phase = phase;
    a->length = length;
    a->status = status;
    memset(a->value, 0, sizeof a->value);
    if (value) memcpy(a->value, value, length < 2048 ? length : 2048);
}
/* 0: nothing under the name, 1: the key of this run, 2: a key of someone else. */
int fake_stored(void) { return stored ? 1 + foreign : 0; }
int fake_deletions(void) { return deletions; }
int fake_bad_calls(void) { return bad_calls; }
const char *fake_bad(void) { return bad; }
const char *fake_trace(void) { return trace; }
int fake_open_handles(void) {
    int open = 0;
    for (int i = 0; i < object_count; i++) open += objects[i].live;
    return open;
}

int NCryptOpenStorageProvider(void **out, const uint16_t *name, int flags) {
    int fault = enter("provider");
    require(is(name, "Microsoft Platform Crypto Provider") && !flags, "provider arguments");
    *out = 0;
    if (fault) return fault_status;
    *out = new_object(PROVIDER, 0, 0);
    return 0;
}
int NCryptCreatePersistedKey(void *provider, void **out, const uint16_t *algorithm, const uint16_t *name, int legacy, int flags) {
    int fault = enter("create");
    record_t fresh;
    *out = 0;
    require(object(provider, PROVIDER) && is(algorithm, "ECDSA_P256") && !legacy && flags == 0x60
        && is(name, "Mitomein.Trial.MachineKey.56c963c5-9265-43ab-9d53-6b2ef209d3cc"), "create arguments");
    if (fault == BEFORE) return fault_status;
    if (stored) return EXISTS;
    fill(&fresh, 0);
    if (fault == AFTER) { store = fresh; stored = 1; return fault_status; }
    *out = new_object(KEY, UNFINISHED, &fresh);
    return 0;
}
int NCryptOpenKey(void *provider, void **out, const uint16_t *name, int legacy, int flags) {
    int fault = enter("open");
    *out = 0;
    require(object(provider, PROVIDER) && !legacy && flags == 0x60
        && is(name, "Mitomein.Trial.MachineKey.56c963c5-9265-43ab-9d53-6b2ef209d3cc"), "open arguments");
    if (fault) return fault_status;
    if (!stored) return NOT_FOUND;
    *out = new_object(KEY, REOPENED, &store);
    return 0;
}
int NCryptSetProperty(void *handle, const uint16_t *name, const uint8_t *value, int length, int flags) {
    int fault = enter("set");
    object_t *o = object(handle, KEY);
    if (!o) return INVALID;
    require(o->phase == UNFINISHED, "property changed on a stored key");
    if (fault == BEFORE) return fault_status;
    if (is(name, "Security Descr")) {
        require(flags == 0x47 && length <= (int)sizeof o->record.sd, "descriptor flags");
        memcpy(o->record.sd, value, length);
        o->record.sd_length = length;
        o->record.set |= 4;
    } else {
        require(flags == (int)0x80000040 && length == 4, "property flags");
        if (is(name, "Export Policy")) { memcpy(&o->record.export, value, 4); o->record.set |= 1; }
        else if (is(name, "Key Usage")) { memcpy(&o->record.usage, value, 4); o->record.set |= 2; }
        else require(0, "unexpected property");
    }
    return fault ? fault_status : 0;
}
static int reply(const char *name, const uint8_t *value, int length, int phase, uint8_t *out, int size, int *written) {
    int status = 0;
    for (answer_t *a = answers; a < answers + answer_count; a++)
        if (!strcmp(a->name, name) && a->phase == phase) value = a->value, length = a->length, status = a->status;
    *written = length;
    if (!status && length > 0 && length <= size) memcpy(out, value, length);
    return status;
}
int NCryptGetProperty(void *handle, const uint16_t *name, uint8_t *out, int size, int *written, int flags) {
    int fault = enter("get");
    uint32_t one = 1, implementation = 0x11, machine = 0x20;
    *written = 0;
    if (is(name, "Security Descr Support") || is(name, "Impl Type")) {
        require(object(handle, PROVIDER) && flags == 0x40, "provider property");
        if (fault) return fault_status;
        return is(name, "Impl Type") ? reply("Impl Type", (uint8_t *)&implementation, 4, 0, out, size, written)
            : reply("Security Descr Support", (uint8_t *)&one, 4, 0, out, size, written);
    }
    object_t *o = object(handle, KEY);
    if (!o) return INVALID;
    require(flags == (is(name, "Security Descr") ? 0x47 : 0x40), "read flags");
    if (fault) return fault_status;
    if (is(name, "Security Descr")) return reply("Security Descr", o->record.sd, o->record.sd_length, o->phase, out, size, written);
    if (is(name, "Export Policy")) return reply("Export Policy", (uint8_t *)&o->record.export, 4, o->phase, out, size, written);
    if (is(name, "Key Usage")) return reply("Key Usage", (uint8_t *)&o->record.usage, 4, o->phase, out, size, written);
    if (is(name, "Key Type")) return reply("Key Type", (uint8_t *)&machine, 4, o->phase, out, size, written);
    if (is(name, "PCP_TPM2BNAME")) return reply("PCP_TPM2BNAME", o->record.name, 34, o->phase, out, size, written);
    return UNSUPPORTED;
}
int NCryptExportKey(void *key, void *wrap, const uint16_t *type, void *parameters, uint8_t *out, int size, int *written, int flags) {
    int fault = enter("export");
    object_t *o = object(key, KEY);
    *written = 0;
    if (!o) return INVALID;
    require(!wrap && is(type, "ECCPUBLICBLOB") && !parameters && size == 72 && flags == 0x40 && o->phase != UNFINISHED, "export arguments");
    if (fault) return fault_status;
    return reply("blob", o->record.blob, 72, o->phase, out, size, written);
}
int NCryptFinalizeKey(void *key, int flags) {
    int fault = enter("finalize");
    object_t *o = object(key, KEY);
    if (!o) return INVALID;
    require(flags == 0x40 && o->phase == UNFINISHED && o->record.set == 7, "finalized without full protection");
    if (fault == BEFORE) return fault_status;
    store = o->record;
    stored = 1;
    if (fault == AFTER) return fault_status;
    o->phase = FINISHED;
    return 0;
}
int NCryptDeleteKey(void *key, int flags) {
    int fault = enter("delete");
    object_t *o = object(key, KEY);
    if (!o) return INVALID;
    require(flags == 0x40 && o->phase == FINISHED, "deleted through another handle");
    deletions++;
    if (fault == BEFORE) return fault_status;
    require(!foreign, "deleted the key of someone else");
    stored = 0;
    if (fault == AFTER) return fault_status;
    o->live = 0;
    return 0;
}
int NCryptFreeObject(void *handle) {
    int fault = enter("free");
    intptr_t index = (intptr_t)handle - 0x1000;
    int valid = index >= 0 && index < object_count && objects[index].live;
    require(valid, "freed twice");
    if (valid) objects[index].live = 0;
    return fault ? fault_status : 0;
}
uint32_t Tbsi_GetDeviceInfo(uint32_t size, uint32_t *info) {
    int fault = enter("tpm");
    uint32_t version = 2;
    int written, status = reply("TPM", (uint8_t *)&version, 4, 0, (uint8_t *)&version, 4, &written);
    require(size == 16 && info[0] == 2, "TPM arguments");
    info[1] = version;
    return fault ? (uint32_t)fault_status : (uint32_t)status;
}
