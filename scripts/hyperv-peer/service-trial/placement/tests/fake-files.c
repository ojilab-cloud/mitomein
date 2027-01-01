/* A tiny file system behind the real P/Invoke declarations, for Linux checks. It models object
 * identity, granted access, the share check and deletion at the last close. It is no evidence of
 * Windows behaviour. Path based deletion, renaming and ACL functions are missing on purpose. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { READ = 1, WRITE = 2, EXECUTE = 0x20, READ_ATTRIBUTES = 0x80, DELETE = 0x10000, READ_CONTROL = 0x20000, SYNCHRONIZE = 0x100000 };
enum { ACCESS_DENIED = 5, INVALID_HANDLE = 6, SHARING_VIOLATION = 32, INVALID_PARAMETER = 87, INSUFFICIENT_BUFFER = 122, NO_MORE_FILES = 18 };
enum { OBJECTS = 16, HANDLES = 32, BASE = 0x100 };

typedef struct {
    int used, parent, directory, foreign, altered, pending, running, links;
    uint32_t attributes, size, security_size;
    char name[64];
    uint8_t data[1024], security[512];
} object_t;
typedef struct { int used, object, listed; uint32_t access, share; } handle_t;
typedef struct { uint16_t length, capacity; const uint16_t *text; } string_t;
typedef struct { int32_t length; void *root; const string_t *name; uint32_t attributes; const void *security; void *quality; } target_t;

static object_t objects[OBJECTS];
static handle_t handles[HANDLES];
static int calls, fault_at, action_at, action, violations, short_io;
static const char *known_folder;
static int deny_relative, missing_ids, reader_seen;
void fake_deny_relative(void) { deny_relative = 1; }
/* After it was opened: 0 becomes a reparse point, 1 moves elsewhere. */
void fake_redirect_parent(int moved) {
    if (moved) strcpy(objects[0].name, "Moved");
    else objects[0].attributes |= 0x400;
}
int fake_reader_seen(void) { return reader_seen; }
int fake_act(int which);

static int fail(int error) { errno = error; return 0; }
static int add(int parent, const char *name, int directory, int foreign) {
    for (int i = 0; i < OBJECTS; i++) if (!objects[i].used) {
        objects[i] = (object_t){ .used = 1, .parent = parent, .directory = directory, .foreign = foreign, .links = 1,
            .attributes = directory ? 0x10 : 0x80 };
        snprintf(objects[i].name, sizeof objects[i].name, "%s", name);
        return i;
    }
    abort();
}
static int find(int parent, const char *name) {
    for (int i = 1; i < OBJECTS; i++)
        if (objects[i].used && objects[i].parent == parent && !strcasecmp(objects[i].name, name)) return i;
    return -1;
}
static int folder(void) { return find(0, "MitomeinHyperVTrial418dc0f1"); }
static int file(void) { int f = folder(); return f < 0 ? -1 : find(f, "ServiceHost.exe"); }

/* IoCheckShareAccess: only data and delete access count, on either side. */
static int shares(int object, uint32_t access, uint32_t share) {
    uint32_t wants = (access & (READ | EXECUTE) ? 1 : 0) | (access & (WRITE | 4) ? 2 : 0) | (access & DELETE ? 4 : 0);
    if (!wants) return 1;
    for (int i = 0; i < HANDLES; i++) if (handles[i].used && handles[i].object == object) {
        uint32_t a = handles[i].access;
        uint32_t has = (a & (READ | EXECUTE) ? 1 : 0) | (a & (WRITE | 4) ? 2 : 0) | (a & DELETE ? 4 : 0);
        if (has && ((wants & ~handles[i].share) || (has & ~share))) return 0;
    }
    return 1;
}
static intptr_t open_object(int object, uint32_t access, uint32_t share) {
    if (objects[object].pending) return fail(ACCESS_DENIED), -1;
    if (!shares(object, access, share)) return fail(SHARING_VIOLATION), -1;
    for (int i = 0; i < HANDLES; i++) if (!handles[i].used) {
        handles[i] = (handle_t){ 1, object, 0, access, share };
        return BASE + i * 4;
    }
    abort();
}
static handle_t *get(intptr_t value, uint32_t access) {
    intptr_t i = (value - BASE) / 4;
    if (value < BASE || i >= HANDLES || !handles[i].used) { violations++; fail(INVALID_HANDLE); return 0; }
    if ((handles[i].access & access) != access) { fail(ACCESS_DENIED); return 0; }
    return &handles[i];
}
/* Counts a call; an outside action comes before it, a fault replaces it. */
static int broken(void) {
    int now = calls++;
    if (now == action_at) fake_act(action);
    return now == fault_at;
}

void fake_reset(const uint8_t *security, int size, const char *folder_path) {
    memset(objects, 0, sizeof objects); memset(handles, 0, sizeof handles);
    known_folder = !strcmp(folder_path, "junction") ? "C:\\Link" : !strcmp(folder_path, "elsewhere") ? "D:\\Program Files" : "C:\\Program Files";
    deny_relative = missing_ids = reader_seen = 0;
    calls = violations = short_io = 0; fault_at = action_at = -1;
    int root = add(-1, "Program Files", 1, 1);
    memcpy(objects[root].security, security, size); objects[root].security_size = size;
    add(root, "Neighbour", 1, 1);
}
void fake_plan(int fault, int at, int which) { fault_at = fault; action_at = at; action = which; }
void fake_short_io(void) { short_io = 1; }
int fake_calls(void) { return calls; }
int fake_violations(void) { return violations; }
int fake_open_handles(void) { int n = 0; for (int i = 0; i < HANDLES; i++) n += handles[i].used; return n; }
/* 1: our folder, 2: our file, 4: any foreign entry besides the neighbour. */
static int left_except(int excluded) {
    int left = 0;
    for (int i = 1; i < OBJECTS; i++) if (objects[i].used && i != excluded) left |= objects[i].foreign ? (i == 1 ? 0 : 4) : objects[i].directory ? 1 : 2;
    return objects[1].used ? left : -1;
}
int fake_left(void) { return left_except(-1); }
/* An outsider with every right. Returns the handle, or 0 if the share check refuses it. */
intptr_t fake_outsider(int which, uint32_t access, uint32_t share) {
    intptr_t opened = open_object(which ? file() : folder(), access, share);
    return opened < 0 ? 0 : opened;
}
int CloseHandle(intptr_t value) {
    handle_t *h = get(value, 0);
    if (!h) return 0;
    int object = h->object;
    h->used = 0;
    for (int i = 0; i < HANDLES; i++) if (handles[i].used && handles[i].object == object) return 1;
    if (objects[object].pending) {
        if (objects[object].foreign || objects[object].altered) violations++;
        objects[object].used = 0;
    }
    return 1;
}
/* What an administrator could try at any moment. Returns 0 if the share check prevents it. */
int fake_act(int which) {
    int d = folder(), f = file();
    intptr_t h = 0;
    if (d < 0 || objects[d].pending || (f < 0 && which != 1 && which != 5 && which != 8 && which != 9 && which != 11)) return 0;
    switch (which) {
    case 1: add(d, "version.dll", 0, 1); break;
    case 2: if ((h = fake_outsider(1, WRITE, 7))) { objects[f].data[0] ^= 1; objects[f].altered = 1; } break;
    case 3: if ((h = fake_outsider(1, DELETE, 7))) {
        /* Moved out, so that the listing still shows exactly the expected name. */
        strcpy(objects[f].name, "old.exe"); objects[f].parent = 0;
        int n = add(d, "ServiceHost.exe", 0, 1);
        memcpy(objects[n].data, objects[f].data, 64); memcpy(objects[n].security, objects[f].security, 512);
        objects[n].size = objects[f].size; objects[n].security_size = objects[f].security_size;
    } break;
    case 4: objects[f].security[objects[f].security_size - 1] ^= 1; break;
    case 5: objects[d].security[objects[d].security_size - 1] ^= 1; break;
    case 6: objects[f].links++; break;
    case 7: objects[f].attributes |= 0x400; break;
    case 8: objects[d].attributes |= 0x400; break;
    case 9: if ((h = fake_outsider(0, DELETE, 7))) {
        strcpy(objects[d].name, "Moved");
        add(0, "MitomeinHyperVTrial418dc0f1", 1, 1);
    } break;
    case 10: if ((h = fake_outsider(1, DELETE, 7))) strcpy(objects[f].name, "old.exe"); break;
    case 11: /* Users may now change the parent: 0x1200a9 becomes 0x1301bf. */
        for (uint32_t i = 0; i + 4 <= objects[0].security_size; i++)
            if (!memcmp(objects[0].security + i, "\xa9\x00\x12", 4)) memcpy(objects[0].security + i, "\xbf\x01\x13", 4);
        break;
    case 12: objects[f].running = 1; break;
    case 13: objects[f].size++; break;
    case 14: objects[f].security[3] &= ~0x10; break; /* clear SE_DACL_PROTECTED */
    case 15: {
        uint32_t owner;
        memcpy(&owner, objects[f].security + 4, 4);
        /* SYSTEM: also an acceptable owner, but not the one that was set. Same DACL. */
        memcpy(objects[f].security + owner, "\1\1\0\0\0\0\0\5\x12\0\0\0", 12);
        break;
    }
    case 16: missing_ids = 1; break;
    }
    if (h) CloseHandle(h);
    return h || (which != 2 && which != 3 && which != 9 && which != 10);
}
void fake_add_existing(int kind) {
    int n = add(0, "mitomeinhypervtrial418dc0f1", kind != 1, 1);
    if (kind == 2) objects[n].attributes |= 0x400;
}

static uint16_t *widen(const char *text, uint16_t *out) {
    size_t i = 0;
    do out[i] = (uint8_t)text[i]; while (text[i++]);
    return out;
}
int32_t SHGetKnownFolderPath(const uint8_t *id, uint32_t flags, void *token, uint16_t **path) {
    static const uint8_t program_files[] = { 0xb6, 0x63, 0x5e, 0x90, 0xbf, 0xc1, 0x4e, 0x49, 0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a };
    *path = 0;
    if (broken() || flags || token || memcmp(id, program_files, 16)) return (int32_t)0x80070057;
    *path = widen(known_folder, malloc(64));
    return 0;
}
intptr_t CreateFileW(const uint16_t *path, uint32_t access, uint32_t share, void *security, uint32_t disposition, uint32_t flags, void *template) {
    uint16_t expected[64];
    widen(known_folder, expected);
    if (broken()) return fail(ACCESS_DENIED), -1;
    if (memcmp(path, expected, 2 * strlen(known_folder) + 2) || security || template || disposition != 3 || flags != 0x02200000)
        return fail(INVALID_PARAMETER), -1;
    return open_object(0, access, share);
}
uint32_t NtCreateFile(intptr_t *out, uint32_t access, const target_t *target, intptr_t *result, void *allocation, uint32_t attributes,
                      uint32_t share, uint32_t disposition, uint32_t options, void *extended, uint32_t extended_length) {
    char name[64] = "";
    if (broken()) return 0xC0000022;
    handle_t *root = get((intptr_t)target->root, 0);
    if (!root || !objects[root->object].directory || target->length != 48 || target->attributes != 0x40 || target->quality
        || allocation || extended || extended_length || attributes != 0x80 || !(access & SYNCHRONIZE)
        || (options & 0x200020) != 0x200020 || target->name->length > 126 || (disposition == 2) != !!target->security) return 0xC000000D;
    for (int i = 0; i < target->name->length / 2; i++) name[i] = (char)target->name->text[i];
    if (deny_relative) return 0xC0000022;
    int object = find(root->object, name);
    if (disposition == 1) {
        if (object < 0) return 0xC0000034;
        if (objects[object].pending) return 0xC0000056;
    } else if (disposition == 2) {
        if (object >= 0) return 0xC0000035;
        object = add(root->object, name, options & 1, 0);
        const uint8_t *sd = target->security;
        uint32_t dacl, size;
        memcpy(&dacl, sd + 16, 4);
        size = dacl + (sd[dacl + 2] | sd[dacl + 3] << 8);
        /* The owner may be stored behind the DACL. */
        uint32_t owner; memcpy(&owner, sd + 4, 4);
        if (owner + 8 + 4u * sd[owner + 1] > size) size = owner + 8 + 4u * sd[owner + 1];
        memcpy(objects[object].security, sd, size); objects[object].security_size = size;
    } else return 0xC000000D;
    intptr_t opened = open_object(object, access, share);
    if (opened < 0) return 0xC0000043;
    *out = opened; result[0] = 0; result[1] = disposition;
    return 0;
}
intptr_t ReOpenFile(intptr_t original, uint32_t access, uint32_t share, uint32_t flags) {
    if (broken()) return fail(ACCESS_DENIED), -1;
    handle_t *h = get(original, 0);
    if (!h) return -1;
    if (flags != 0x02200000) return fail(INVALID_PARAMETER), -1;
    /* Seen once on Windows, for a directory made by NtCreateFile. The cause is not known. */
    if (objects[h->object].directory) return fail(ACCESS_DENIED), -1;
    return open_object(h->object, access | READ_ATTRIBUTES | SYNCHRONIZE, share);
}
int GetFileInformationByHandle(intptr_t value, uint32_t *out) {
    if (broken()) return fail(ACCESS_DENIED);
    handle_t *h = get(value, READ_ATTRIBUTES);
    if (!h) return 0;
    object_t *o = &objects[h->object];
    memset(out, 0, 52);
    out[0] = o->attributes; out[9] = o->size; out[10] = o->links; out[11] = 7; out[12] = 100 + h->object;
    if (missing_ids) out[11] = out[12] = 0;
    return 1;
}
int GetFileInformationByHandleEx(intptr_t value, int kind, uint8_t *out, int capacity) {
    if (broken()) return fail(ACCESS_DENIED);
    handle_t *h = get(value, READ);
    if (!h) return 0;
    if (capacity < 4096 || (kind != 10 && kind != 11)) return fail(INVALID_PARAMETER);
    if (kind == 10 && h->listed) return fail(NO_MORE_FILES);
    h->listed = 1;
    uint32_t offset = 0, *previous = 0;
    memset(out, 0xEE, capacity);
    for (int i = -2; i < OBJECTS; i++) {
        if (i >= 0 && (!objects[i].used || objects[i].parent != h->object)) continue;
        const char *name = i == -2 ? "." : i == -1 ? ".." : objects[i].name;
        uint32_t bytes = 2 * strlen(name);
        uint64_t id = missing_ids ? 0 : i < 0 ? 1 : (uint64_t)7 << 32 | (100 + i);
        if (previous) *previous = (uint8_t *)(out + offset) - (uint8_t *)previous;
        previous = (uint32_t *)(out + offset);
        *previous = 0;
        memcpy(out + offset + 60, &bytes, 4); memcpy(out + offset + 96, &id, 8);
        for (uint32_t c = 0; c < bytes / 2; c++) { out[offset + 104 + 2 * c] = name[c]; out[offset + 105 + 2 * c] = 0; }
        offset += (104 + bytes + 7) & ~7u;
    }
    return 1;
}
uint32_t GetFinalPathNameByHandleW(intptr_t value, uint16_t *out, uint32_t capacity, uint32_t flags) {
    if (broken()) return fail(ACCESS_DENIED);
    handle_t *h = get(value, READ_ATTRIBUTES);
    if (!h || flags) return 0;
    char path[256] = "";
    for (int i = h->object; i >= 0; i = objects[i].parent) {
        char tail[256];
        snprintf(tail, sizeof tail, "%s", path);
        if (snprintf(path, sizeof path, "\\%s%s", objects[i].name, tail) >= (int)sizeof path) abort();
    }
    char full[300];
    uint32_t length = snprintf(full, sizeof full, "\\\\?\\%c:%s", known_folder[0], path);
    if (length >= capacity) return length + 1;
    widen(full, out);
    return length;
}
/* Only in the joined trial, where the same two functions also serve the pipe of the key. */
int pipe_owns(intptr_t value) __attribute__((weak));
int pipe_ReadFile(intptr_t value, uint8_t *out, int length, int *read, const void *overlapped) __attribute__((weak));
int pipe_WriteFile(intptr_t value, const uint8_t *data, int length, int *written, const void *overlapped) __attribute__((weak));
int ReadFile(intptr_t value, uint8_t *out, int length, int *read, const uint64_t *start) {
    if (pipe_owns && pipe_owns(value)) return pipe_ReadFile(value, out, length, read, start);
    if (broken()) return fail(ACCESS_DENIED);
    handle_t *h = get(value, READ);
    if (!h || start[2]) return 0;
    *read = length < (int)objects[h->object].size ? length : (int)objects[h->object].size;
    memcpy(out, objects[h->object].data, *read);
    return 1;
}
int WriteFile(intptr_t value, const uint8_t *data, int length, int *written, const uint64_t *start) {
    if (pipe_owns && pipe_owns(value)) return pipe_WriteFile(value, data, length, written, start);
    if (broken()) return fail(ACCESS_DENIED);
    handle_t *h = get(value, WRITE);
    if (!h || start[2] || length > (int)sizeof objects[0].data) return 0;
    intptr_t reader = open_object(h->object, READ, 7);
    if (reader > 0) { reader_seen = 1; CloseHandle(reader); }
    *written = short_io ? length - 1 : length;
    memcpy(objects[h->object].data, data, *written); objects[h->object].size = *written;
    return 1;
}
int FlushFileBuffers(intptr_t value) { return broken() ? fail(ACCESS_DENIED) : !!get(value, WRITE); }
int GetKernelObjectSecurity(intptr_t value, int kind, uint8_t *out, int capacity, int *length) {
    if (broken()) return fail(ACCESS_DENIED);
    handle_t *h = get(value, READ_CONTROL);
    if (!h || kind != 5) return 0;
    object_t *o = &objects[h->object];
    *length = o->security_size;
    if (capacity < *length) return fail(INSUFFICIENT_BUFFER);
    memcpy(out, o->security, *length);
    return 1;
}
int SetFileInformationByHandle(intptr_t value, int kind, const uint8_t *data, int length) {
    if (broken()) return fail(ACCESS_DENIED);
    handle_t *h = get(value, DELETE);
    if (!h) return 0;
    if (kind != 4 || length != 1 || *data != 1) return fail(INVALID_PARAMETER);
    if (objects[h->object].running) return fail(ACCESS_DENIED);
    for (int i = 0; i < OBJECTS; i++) if (objects[i].used && objects[i].parent == h->object) return fail(145);
    objects[h->object].pending = 1;
    return 1;
}
