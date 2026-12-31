/* Synthetic token and session answers for Linux checks. It does not reproduce Windows; it
 * returns bytes chosen by the checks and records calls outside the expected ones. */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum { SESSION = 30, ACCOUNT = 31, SLOTS = 32, PROCESS = -1, TOKEN = 0x1234 };
typedef struct { uint8_t data[1100]; int32_t length, pointer, ok, size_error, written; } answer_t;
static size_t stored(int32_t length) { return length < 1100 ? (size_t)length : 1100; }
static answer_t answers[2][SLOTS]; /* One set per opened token: first and second reading. */
static int32_t opens, open_ok, handles, buffers, unexpected, console;

void fake_reset(void) {
    memset(answers, 0, sizeof answers);
    opens = handles = buffers = unexpected = 0;
    open_ok = 1;
    console = -1;
}
/* pointer: where an offset must become an absolute address, or -1. */
void fake_answer(int32_t reading, int32_t slot, const uint8_t *data, int32_t length, int32_t pointer, int32_t ok) {
    answer_t *a = &answers[reading][slot];
    memcpy(a->data, data, stored(length));
    a->length = length; a->pointer = pointer; a->ok = ok;
    a->size_error = 122; a->written = -1;
}
/* size_error 0: asking for the length succeeds. written -1: the real length. */
void fake_token(int32_t reading, int32_t slot, int32_t size_error, int32_t written) {
    answer_t *a = &answers[reading][slot];
    a->size_error = size_error; a->written = written;
}
void fake_open(int32_t ok) { open_ok = ok; }
/* The console session. Setting it makes the console, not the caller's own session, the expected target. */
void fake_console(int32_t session) { console = session; }
int32_t fake_leaks(void) { return handles + buffers + unexpected; }

static const answer_t *current(int slot) { return &answers[opens > 1][slot]; }

void *GetCurrentProcess(void) { return (void *)(intptr_t)PROCESS; }
int32_t CloseHandle(void *handle) {
    if (handle != (void *)TOKEN) unexpected++;
    handles--;
    return 1;
}
int32_t OpenProcessToken(void *process, int32_t access, void **token) {
    if (process != (void *)(intptr_t)PROCESS || access != 8) unexpected++;
    *token = 0;
    if (!open_ok) return 0;
    opens++; handles++;
    *token = (void *)TOKEN;
    return 1;
}
int32_t WTSGetActiveConsoleSessionId(void) { return console; }
int32_t WTSQueryUserToken(int32_t session, void **token) {
    if (session != console || session <= 0) unexpected++;
    *token = 0;
    if (!open_ok) return 0;
    opens++; handles++;
    *token = (void *)TOKEN;
    return 1;
}
int32_t GetTokenInformation(void *token, int32_t kind, uint8_t *buffer, int32_t capacity, int32_t *written) {
    if (token != (void *)TOKEN || kind < 0 || kind >= SESSION) { unexpected++; return 0; }
    const answer_t *a = current(kind);
    *written = a->length;
    if (!capacity) { errno = a->size_error; return !a->size_error; }
    /* Observed on Windows for TokenElevation only: a longer buffer is ERROR_BAD_LENGTH. */
    if (kind == 20 && capacity != a->length) { errno = 24; return 0; }
    if (capacity < a->length) { errno = 122; return 0; }
    if (!a->ok) { errno = 5; return 0; }
    if (a->written >= 0) *written = a->written;
    memcpy(buffer, a->data, stored(a->length));
    if (a->pointer >= 0) {
        int64_t offset;
        memcpy(&offset, buffer + a->pointer, 8);
        offset += (int64_t)(intptr_t)buffer;
        memcpy(buffer + a->pointer, &offset, 8);
    }
    return 1;
}
int32_t WTSQuerySessionInformationW(void *server, int32_t session, int32_t info, void **data, int32_t *bytes) {
    if (server || session != console || info != 25) unexpected++;
    const answer_t *a = current(SESSION);
    *data = 0; *bytes = a->length;
    if (!a->ok) return 0;
    if (!a->length) return 1; /* Success without a buffer. */
    buffers++;
    *data = malloc((size_t)a->length);
    memcpy(*data, a->data, (size_t)a->length);
    return 1;
}
void WTSFreeMemory(void *data) { buffers--; free(data); }
/* Answer: use, name length, domain length, then name[256] and domain[256] in UTF-16. */
int32_t LookupAccountSidW(void *system, const uint8_t *sid, uint16_t *name, int32_t *name_length,
                          uint16_t *domain, int32_t *domain_length, int32_t *use) {
    const answer_t *a = current(ACCOUNT), *user = current(1);
    if (system || *name_length != 256 || *domain_length != 256
        || memcmp(sid, user->data + 16, (size_t)user->length - 16)) unexpected++;
    memcpy(use, a->data, 4); memcpy(name_length, a->data + 4, 4); memcpy(domain_length, a->data + 8, 4);
    memcpy(name, a->data + 12, 512); memcpy(domain, a->data + 524, 512);
    return a->ok;
}
