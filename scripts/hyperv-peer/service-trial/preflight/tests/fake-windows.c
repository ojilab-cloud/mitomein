/* Synthetic SCM, registry, LSA and file system boundary for Linux checks. It does not reproduce
 * Windows behaviour; it answers as told and rejects calls that ask for more than a read. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint16_t length, maximum; const uint16_t *text; } counted_t;
typedef struct { char path[256]; int32_t status; } key_t_;
typedef struct { uint32_t length; void *root, *name; uint32_t attributes; void *descriptor, *quality; } attributes_t;

enum { SCM = 0x1000, SERVICE = 0x2000, POLICY = 0x3000, FIND = 0x4000, KEYS = 0x10000 };
static key_t_ keys[32];
static char opened[32][256];
static int key_count, opened_count, open_handles, bad_calls;
static int32_t manager_error, service_error, flag_status, flag_type, flag_size, flag_value;
static int32_t find_error, directory_ok, policy_status, sid_status, right_status[2], right_count[2];
static char directory[128], found[128], sid_text[128], right_sids[2][512];

static int bad(const char *what) { fprintf(stderr, "bad call: %s\n", what); bad_calls++; return 0; }
static void narrow(char *out, size_t size, const uint16_t *in) {
    size_t i = 0;
    for (; in[i] && i + 1 < size; i++) out[i] = (char)in[i];
    out[i] = 0;
}
static int is_counted(const counted_t *value, const char *text) {
    char copy[128];
    narrow(copy, sizeof copy, value->text);
    return value->length == strlen(text) * 2 && value->maximum == value->length + 2 && !strcmp(copy, text);
}

void fake_reset(void) {
    key_count = opened_count = open_handles = bad_calls = 0;
    manager_error = flag_status = policy_status = sid_status = 0;
    service_error = 1060; flag_status = 2; flag_type = 4; flag_size = 4; flag_value = 1;
    find_error = 2; directory_ok = 1;
    right_status[0] = right_status[1] = (int32_t)0x8000001A;
    right_count[0] = right_count[1] = -1;
    strcpy(directory, "C:\\Users"); found[0] = right_sids[0][0] = right_sids[1][0] = 0;
}
int32_t fake_open_handles(void) { return open_handles; }
int32_t fake_bad_calls(void) { return bad_calls; }
/* A key that is not listed does not exist. */
void fake_key(const char *path, int32_t status) {
    for (int i = 0; i < key_count; i++) if (!strcmp(keys[i].path, path)) { keys[i].status = status; return; }
    strcpy(keys[key_count].path, path); keys[key_count++].status = status;
}
void fake_service(int32_t manager, int32_t service) { manager_error = manager; service_error = service; }
void fake_flag(int32_t status, int32_t type, int32_t size, int32_t value) {
    flag_status = status; flag_type = type; flag_size = size; flag_value = value;
}
void fake_directory(int32_t ok, const char *path) { directory_ok = ok; strcpy(directory, path); }
/* One entry of the profiles directory, or the error for the whole search. */
void fake_entry(const char *name, int32_t error) { strcpy(found, name); find_error = error; }
void fake_sid(int32_t status, const char *sid) { sid_status = status; strcpy(sid_text, sid); }
void fake_policy(int32_t status) { policy_status = status; }
/* sids is separated by blanks; count -1 means the real number of them. */
void fake_right(int32_t deny, int32_t status, const char *sids, int32_t count) {
    right_status[deny] = status; right_count[deny] = count; strcpy(right_sids[deny], sids);
}

void *OpenSCManagerW(const uint16_t *machine, const uint16_t *database, uint32_t access) {
    if (machine || database || access != 1) bad("OpenSCManagerW");
    if (manager_error) { errno = manager_error; return 0; }
    open_handles++; return (void *)SCM;
}
void *OpenServiceW(void *manager, const uint16_t *name, uint32_t access) {
    char text[64];
    narrow(text, sizeof text, name);
    if (manager != (void *)SCM || access != 4 || strcmp(text, "MitomeinHyperVTrial418dc0f1")) bad("OpenServiceW");
    if (service_error) { errno = service_error; return 0; }
    open_handles++; return (void *)SERVICE;
}
int32_t CloseServiceHandle(void *handle) {
    if (handle != (void *)SCM && handle != (void *)SERVICE) return bad("CloseServiceHandle");
    open_handles--; return 1;
}

int32_t RegOpenKeyExW(void *parent, const uint16_t *path, uint32_t options, uint32_t access, void **key) {
    char full[600], name[256];
    const char *prefix;
    narrow(name, sizeof name, path);
    intptr_t value = (intptr_t)parent;
    if (value == (intptr_t)(int32_t)0x80000002) prefix = "HKLM";
    else if (value == (intptr_t)(int32_t)0x80000003) prefix = "HKU";
    else if (value >= KEYS && value < KEYS + opened_count) prefix = opened[value - KEYS];
    else { bad("RegOpenKeyExW parent"); return 6; }
    if (options || access != 0x101) bad("RegOpenKeyExW access");
    snprintf(full, sizeof full, "%s\\%s", prefix, name);
    *key = 0;
    for (int i = 0; i < key_count; i++) {
        if (strcmp(keys[i].path, full)) continue;
        if (keys[i].status) return keys[i].status;
        strcpy(opened[opened_count], keys[i].path);
        *key = (void *)(intptr_t)(KEYS + opened_count++);
        open_handles++;
        return 0;
    }
    return 2;
}
int32_t RegQueryValueExW(void *key, const uint16_t *name, void *reserved, int32_t *type, int32_t *data, int32_t *size) {
    char text[64];
    narrow(text, sizeof text, name);
    if ((intptr_t)key < KEYS || strcmp(text, "DeleteFlag") || reserved || *size != 4) bad("RegQueryValueExW");
    *type = flag_type; *data = flag_value; *size = flag_size;
    return flag_status;
}
int32_t RegCloseKey(void *key) {
    if ((intptr_t)key < KEYS) bad("RegCloseKey");
    open_handles--; return 0;
}

static int make_sid(uint8_t *out, const char *text) {
    char copy[128], *next;
    uint8_t count = 0;
    snprintf(copy, sizeof copy, "%s", text + 4);
    unsigned long authority = strtoul(copy, &next, 10);
    memset(out, 0, 8); out[0] = 1; out[7] = (uint8_t)authority;
    while (*next == '-') { uint32_t part = (uint32_t)strtoul(next + 1, &next, 10); memcpy(out + 8 + 4 * count++, &part, 4); }
    out[1] = count;
    return 8 + 4 * count;
}
int32_t RtlCreateServiceSid(const counted_t *name, uint8_t *sid, uint32_t *length) {
    if (!is_counted(name, "MitomeinHyperVTrial418dc0f1") || *length < 32) bad("RtlCreateServiceSid");
    if (sid_status) return sid_status;
    *length = make_sid(sid, sid_text);
    return 0;
}
int32_t LsaOpenPolicy(void *system, const attributes_t *attributes, uint32_t access, void **policy) {
    if (system || attributes->length != 48 || attributes->root || attributes->name || attributes->attributes
        || attributes->descriptor || attributes->quality || access != 0x801) bad("LsaOpenPolicy");
    *policy = 0;
    if (policy_status) return policy_status;
    open_handles++; *policy = (void *)POLICY;
    return 0;
}
int32_t LsaClose(void *policy) {
    if (policy != (void *)POLICY) bad("LsaClose");
    open_handles--; return 0;
}
int32_t LsaEnumerateAccountsWithUserRight(void *policy, const counted_t *right, void **buffer, uint32_t *count) {
    int deny = is_counted(right, "SeDenyServiceLogonRight");
    if (policy != (void *)POLICY || (!deny && !is_counted(right, "SeServiceLogonRight"))) bad("LsaEnumerate");
    *buffer = 0; *count = 0;
    if (!right_sids[deny][0]) { if (right_count[deny] > 0) *count = right_count[deny]; return right_status[deny]; }
    char copy[512], *state = 0;
    void **list = calloc(1, 4096);
    uint8_t *next = (uint8_t *)(list + 32);
    strcpy(copy, right_sids[deny]);
    for (char *sid = strtok_r(copy, " ", &state); sid; sid = strtok_r(0, " ", &state)) {
        if (!strcmp(sid, "null")) { ++*count; continue; }
        list[(*count)++] = next;
        next += make_sid(next, sid);
    }
    if (right_count[deny] >= 0) *count = right_count[deny];
    open_handles++; *buffer = list;
    return right_status[deny];
}
int32_t LsaFreeMemory(void *buffer) { free(buffer); open_handles--; return 0; }

int32_t GetProfilesDirectoryW(uint16_t *path, uint32_t *size) {
    if (*size != 260) bad("GetProfilesDirectoryW");
    for (size_t i = 0; i <= strlen(directory); i++) path[i] = (uint8_t)directory[i];
    return directory_ok;
}
void *FindFirstFileW(const uint16_t *pattern, void *data) {
    char text[256], expected[256];
    const char *name = "MitomeinHyperVTrial418dc0f1";
    narrow(text, sizeof text, pattern);
    snprintf(expected, sizeof expected, "%s\\%s*", directory, name);
    if (strcmp(text, expected)) bad("FindFirstFileW");
    memset(data, 0, 592);
    if (strncmp(found, name, strlen(name))) { errno = find_error; return (void *)-1; }
    open_handles++; return (void *)FIND;
}
int32_t FindClose(void *handle) {
    if (handle != (void *)FIND) return bad("FindClose");
    open_handles--; return 1;
}
