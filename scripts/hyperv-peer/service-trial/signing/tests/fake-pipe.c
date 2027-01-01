/* One synthetic named pipe with two ends, for Linux checks. Both ends can be driven by the programs,
 * from two threads, or the service is played here: then a request is answered as the plan says.
 * Also holds the trial key of SyntheticKeyTrial.cs. It is no evidence of Windows behaviour. */
#include <errno.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint16_t wide;
#define NAME "\\\\.\\pipe\\MitomeinHyperVTrial418dc0f1"
#define SID "S-1-5-80-2544159242-1199228935-1245548016-2476506506-1423743820"
enum { IDLE, CONNECT, READ, WRITE };
enum { BROKEN = 109, NOT_FOUND = 2, BUSY = 231, CONNECTED = 535, NO_DATA = 232, ABORTED = 995, INCOMPLETE = 996, PENDING = 997, TIMEOUT = 258 };
/* What the played service does with a request. */
enum { SIGNS, SAYS_UNKNOWN, SAYS_DIFFERENT, SAYS_REFUSED, SIGNS_WRONG, SIGNS_OTHER_MESSAGE, SILENT, HANGS_UP, SENDS_LESS,
       SENDS_MORE, STAYS_OPEN, WRONG_HEADER, STATUS_WITH_SIGNATURE, NEVER_CONNECTS, OTHER_PROCESS, LEAVES_EARLY, PEERS };

typedef struct { int open, kind, length, count, cancelled; uint8_t *buffer; void *overlapped; uint8_t data[512]; int filled; } end_t;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static end_t ends[2]; /* The data of an end is what it has received. */
static int peer, events, bad, made, calls, fault, requests, key_plan, key_there, key_created;
static uint8_t security[256], seen[72];
static int security_size;
static uint8_t owner[256];
static int owner_size;

/* From the other synthetic parts. */
void fake_elapse(int milliseconds);
int fake_client_process(void);
int NCryptSignHash(void *key, void *padding, const uint8_t *hash, int hash_size, uint8_t *out, int size, int *written, int flags);
int NCryptExportKey(void *key, void *wrap, const uint16_t *type, void *parameters, uint8_t *out, int size, int *written, int flags);

static int fail(int error) { errno = error; return 0; }
static void need(int condition, const char *what) { if (!condition) { fprintf(stderr, "violation: %s\n", what); bad++; } }
static int broken(void) { return calls++ == fault; }
static int is(const wide *w, const char *s) { while (*s && *w == (uint8_t)*s) w++, s++; return !*s && !*w; }

/* peer: -1 leaves the client to the program under check. fault: the call that fails, or -1. */
void pipe_reset(int plan, int at) {
    memset(ends, 0, sizeof ends);
    peer = plan; fault = at;
    events = bad = made = calls = requests = key_plan = key_there = key_created = security_size = owner_size = 0;
}
int pipe_peers(void) { return PEERS; }
int pipe_calls(void) { return calls; }
int pipe_open(void) { return ends[0].open + (peer < 0 ? ends[1].open : 0) + events; }
int pipe_violations(void) { return bad; }
int pipe_requests(void) { return requests; }
int pipe_security(uint8_t *out) { memcpy(out, security, security_size); return security_size; }
void pipe_owner(const uint8_t *descriptor, int size) { memcpy(owner, descriptor, size); owner_size = size; }
void pipe_send(const uint8_t *data, int size) { memcpy(ends[0].data + ends[0].filled, data, size); ends[0].filled += size; }
void pipe_seen(uint8_t *out) { memcpy(out, seen, sizeof seen); }

/* 1 cannot be created, 2 the creation is uncertain, 3 cannot be deleted, 4 throws, 5 gives no report */
void key_reset(int plan) { key_plan = plan; }
int key_left(void) { return key_there; }
int key_made(void) { return key_created; }
int key_result(void) { return key_plan == 4 ? 1 : key_plan == 5 ? 2 : 0; }
int key_create(uint8_t *point) {
    static const uint16_t type[] = { 69, 67, 67, 80, 85, 66, 76, 73, 67, 66, 76, 79, 66, 0 };
    uint8_t blob[72];
    int written;
    need(ends[0].open && ends[1].open && !key_created, "a key without a service that waits for it");
    if (key_plan == 1) return 0;
    key_there = key_created = 1;
    if (key_plan == 2) return -1;
    NCryptExportKey((void *)0x1240, 0, type, 0, blob, 72, &written, 0x40);
    point[0] = 4;
    memcpy(point + 1, blob + 8, 64);
    return 1;
}
int key_delete(void) {
    need(key_there, "delete");
    if (key_plan == 3) return 0;
    key_there = 0;
    return 1;
}

static int end_of(intptr_t handle) {
    int which = handle == 0x9000 ? 0 : handle == 0x9100 ? 1 : -1;
    need(which >= 0 && ends[which].open, "a pipe handle");
    return which;
}
int pipe_owns(intptr_t handle) { return handle >= 0x9000 && handle < 0x9300; }

static void send_reply(const uint8_t *data, int size) { memcpy(ends[0].data + ends[0].filled, data, size); ends[0].filled += size; }
static void answer(const uint8_t *request) {
    uint8_t reply[74] = "MTKEYRP1", hash[32];
    char message[400];
    int at = sprintf(message, "[\"mitomein-hyperv-trial-signature-v1\",\"" SID "\",\"");
    for (int i = 0; i < 32; i++) at += sprintf(message + at, "%02x", request[8 + i]);
    at += sprintf(message + at, "\",\"");
    for (int i = 0; i < 32; i++) at += sprintf(message + at, "%02x", request[40 + i]);
    at += sprintf(message + at, "\"]");
    if (peer == SIGNS_OTHER_MESSAGE) message[3]++;
    SHA256((const uint8_t *)message, at, hash);
    int says = peer == SAYS_UNKNOWN ? 0 : peer == SAYS_DIFFERENT ? 2 : peer == SAYS_REFUSED ? 3 : 1, written;
    reply[8] = (uint8_t)says;
    if (says == 1 || peer == STATUS_WITH_SIGNATURE) NCryptSignHash((void *)0x1240, 0, hash, 32, reply + 9, 64, &written, 0x40);
    if (peer == STATUS_WITH_SIGNATURE) reply[8] = 3;
    if (peer == SIGNS_WRONG) reply[72] ^= 1;
    if (peer == WRONG_HEADER) reply[7]++;
    if (peer == SILENT) return;
    if (peer != HANGS_UP) send_reply(reply, peer == SENDS_LESS ? 72 : peer == SENDS_MORE ? 74 : 73);
    if (peer != STAYS_OPEN) ends[1].open = 0;
}

/* Tries to finish the operation of one end. Returns -1 while it has to wait, or a Windows error. */
static int progress(int which) {
    end_t *own = &ends[which], *other = &ends[1 - which];
    if (own->kind == CONNECT) return other->open ? 0 : -1;
    if (own->kind == WRITE) {
        if (!other->open) return NO_DATA;
        need(other->filled + own->length <= (int)sizeof other->data, "too much data");
        memcpy(other->data + other->filled, own->buffer, own->length);
        other->filled += own->length;
        own->count = own->length;
        if (which == 0) {
            requests++;
            need(own->length == 72, "length of the request");
            memcpy(seen, own->buffer, own->length <= 72 ? own->length : 72);
            if (peer >= 0) { need(key_there, "a request without a key"); answer(own->buffer); }
        }
        return 0;
    }
    if (!own->filled) return other->open ? -1 : BROKEN;
    /* In two parts, because a byte pipe may do that. */
    int count = own->filled > 5 ? own->filled - 5 : own->filled;
    if (count > own->length) count = own->length;
    memcpy(own->buffer, own->data, count);
    memmove(own->data, own->data + count, own->filled - count);
    own->filled -= count;
    own->count = count;
    return 0;
}
static int begin(intptr_t handle, int kind, void *buffer, int length, void *overlapped) {
    int which = end_of(handle);
    if (which < 0) return fail(6);
    pthread_mutex_lock(&gate);
    end_t *own = &ends[which];
    need(own->kind == IDLE && overlapped && *(intptr_t *)((char *)overlapped + 24) == 0x9200, "one operation with its own event");
    int error = broken() ? 5 : 0;
    if (!error) {
        own->kind = kind; own->buffer = buffer; own->length = length; own->overlapped = overlapped; own->cancelled = own->count = 0;
        /* Every operation is at first pending, so that nothing relies on an immediate end. */
        if (kind == CONNECT && ends[1 - which].open) { own->kind = IDLE; error = CONNECTED; }
        else error = PENDING;
    }
    pthread_mutex_unlock(&gate);
    return fail(error);
}
int ConnectNamedPipe(intptr_t pipe, void *overlapped) { return begin(pipe, CONNECT, 0, 0, overlapped); }
int pipe_ReadFile(intptr_t pipe, uint8_t *out, int length, int *read, void *overlapped) {
    need(!read, "a count together with an overlapped operation");
    return begin(pipe, READ, out, length, overlapped);
}
int pipe_WriteFile(intptr_t pipe, const uint8_t *data, int length, int *written, void *overlapped) {
    need(!written, "a count together with an overlapped operation");
    return begin(pipe, WRITE, (void *)data, length, overlapped);
}
int GetOverlappedResultEx(intptr_t pipe, void *overlapped, int *count, int milliseconds, int alertable) {
    int which = end_of(pipe), result;
    if (which < 0) return fail(6);
    pthread_mutex_lock(&gate);
    end_t *own = &ends[which];
    need(own->kind != IDLE && own->overlapped == overlapped && milliseconds == 100 && !alertable, "GetOverlappedResultEx");
    result = progress(which);
    if (result >= 0) { own->kind = IDLE; *count = own->count; }
    /* The answer of an operation that did end is lost. */
    if (result >= 0 && broken()) result = 1726;
    pthread_mutex_unlock(&gate);
    if (result < 0) { fake_elapse(milliseconds); return fail(TIMEOUT); }
    return result ? fail(result) : 1;
}
int CancelIoEx(intptr_t pipe, void *overlapped) {
    int which = end_of(pipe);
    if (which < 0) return fail(6);
    need(ends[which].kind != IDLE && ends[which].overlapped == overlapped, "CancelIoEx");
    ends[which].cancelled = 1;
    return 1;
}
int GetOverlappedResult(intptr_t pipe, void *overlapped, int *count, int wait) {
    int which = end_of(pipe);
    if (which < 0) return fail(6);
    need(ends[which].cancelled && ends[which].overlapped == overlapped && wait, "a wait without an end");
    ends[which].kind = IDLE;
    *count = 0;
    return fail(ABORTED);
}
intptr_t CreateEventW(void *attributes, int manual, int initial, const wide *name) {
    need(!attributes && manual && !initial && !name, "CreateEventW");
    if (broken()) return fail(5);
    __atomic_add_fetch(&events, 1, __ATOMIC_SEQ_CST);
    return 0x9200;
}
intptr_t CreateNamedPipeW(const wide *name, uint32_t open_mode, uint32_t pipe_mode, uint32_t instances, uint32_t output,
                          uint32_t input, uint32_t timeout, const void *attributes) {
    const struct { int32_t length; const uint8_t *descriptor; int32_t inherit; } *given = attributes;
    need(is(name, NAME) && open_mode == 0x40080003 && pipe_mode == 8 && instances == 1 && output >= 73 && input >= 72 && !timeout,
         "CreateNamedPipeW");
    need(given->length == 24 && !given->inherit, "security attributes");
    if (broken() || made) { errno = 5; return -1; }
    made = 1;
    const uint8_t *dacl = given->descriptor + *(const uint32_t *)(given->descriptor + 16);
    security_size = (int)(dacl - given->descriptor) + *(const uint16_t *)(dacl + 2);
    /* The owner and the group may follow the list. */
    for (int i = 4; i <= 8; i += 4) {
        int offset = *(const int32_t *)(given->descriptor + i), end = offset + 8 + 4 * given->descriptor[offset + 1];
        if (end > security_size) security_size = end;
    }
    need(security_size <= (int)sizeof security, "size of the descriptor");
    memcpy(security, given->descriptor, security_size);
    ends[0].open = 1;
    ends[1].open = peer >= 0 && peer != NEVER_CONNECTS;
    return 0x9000;
}
int GetNamedPipeClientProcessId(intptr_t pipe, int *id) {
    if (end_of(pipe) != 0) return fail(6);
    /* It is asked twice: when it connects, and before the request. */
    if (peer == LEAVES_EARLY && key_there) return fail(BROKEN);
    if (broken()) return fail(5);
    *id = peer == OTHER_PROCESS ? 4711 : fake_client_process();
    return 1;
}
intptr_t pipe_CreateFileW(const wide *path, uint32_t access, uint32_t share, void *attributes, uint32_t disposition,
                          uint32_t flags, void *template) {
    /* Overlapped, and SECURITY_SQOS_PRESENT with SECURITY_ANONYMOUS. */
    need(is(path, NAME) && access == 0x120083 && !share && !attributes && disposition == 3 && flags == 0x40100000 && !template, "CreateFileW");
    int error = broken() ? 5 : !ends[0].open ? NOT_FOUND : ends[1].open ? BUSY : 0;
    if (error) { errno = error; return -1; }
    ends[1].open = 1;
    return 0x9100;
}
int pipe_GetKernelObjectSecurity(intptr_t pipe, int kind, uint8_t *out, int capacity, int *length) {
    if (end_of(pipe) != 1) return fail(6);
    need(kind == 1, "GetKernelObjectSecurity");
    if (broken()) return fail(5);
    *length = owner_size ? owner_size : security_size;
    if (capacity < *length) return fail(122);
    memcpy(out, owner_size ? owner : security, *length);
    return 1;
}
int pipe_CloseHandle(intptr_t handle) {
    if (handle == 0x9200) { need(__atomic_sub_fetch(&events, 1, __ATOMIC_SEQ_CST) >= 0, "an event is closed twice"); return 1; }
    int which = end_of(handle);
    if (which < 0) return fail(6);
    pthread_mutex_lock(&gate);
    need(ends[which].kind == IDLE, "a pipe is closed during an operation");
    ends[which].open = 0;
    pthread_mutex_unlock(&gate);
    return 1;
}
