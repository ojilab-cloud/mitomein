/* Synthetic SCM queries over byte strings chosen by the checks. Not evidence about Windows. */
#include <errno.h>
#include <stdint.h>
#include <string.h>

enum { CONFIG = 0, STATUS = 100, SECURITY = 101, SLOTS = 102 };
typedef struct { uint8_t data[70000]; int32_t length, pointers, size_error, read_error, raw; } answer_t;
static answer_t answers[SLOTS];
static int32_t unexpected;

void fake_reset(void) { memset(answers, 0, sizeof answers); unexpected = 0; }
int32_t fake_unexpected(void) { return unexpected; }
/* pointers: bit n marks an 8-byte field at 8n that holds an offset, zero meaning null.
   raw: leave the fields as they are. size_error 0: asking for the length succeeds. */
void fake_answer(int32_t slot, const uint8_t *data, int32_t stored, int32_t length, int32_t pointers,
                 int32_t size_error, int32_t read_error, int32_t raw) {
    answer_t *a = &answers[slot];
    memcpy(a->data, data, (size_t)stored);
    a->length = length; a->pointers = pointers; a->size_error = size_error; a->read_error = read_error; a->raw = raw;
}

static int32_t answer(void *service, int32_t slot, uint8_t *buffer, int32_t size, int32_t *needed) {
    if (service != (void *)0x5a5a || slot < 0 || slot >= SLOTS) { unexpected++; errno = 6; return 0; }
    const answer_t *a = &answers[slot];
    *needed = a->length;
    if (!size) { errno = a->size_error; return !a->size_error; }
    if (size < a->length) { errno = 122; return 0; }
    if (a->read_error) { errno = a->read_error; return 0; }
    memcpy(buffer, a->data, (size_t)a->length);
    for (int32_t n = 0; n < 8; n++) {
        int64_t offset;
        if (a->raw || !(a->pointers & 1 << n)) continue;
        memcpy(&offset, buffer + 8 * n, 8);
        if (!offset) continue;
        offset += (int64_t)(intptr_t)buffer;
        memcpy(buffer + 8 * n, &offset, 8);
    }
    return 1;
}
int32_t QueryServiceConfigW(void *service, void *buffer, int32_t size, int32_t *needed) {
    return answer(service, CONFIG, buffer, size, needed);
}
int32_t QueryServiceConfig2W(void *service, int32_t level, void *buffer, int32_t size, int32_t *needed) {
    return answer(service, level > 0 && level < STATUS ? level : -1, buffer, size, needed);
}
int32_t QueryServiceStatusEx(void *service, int32_t level, void *buffer, int32_t size, int32_t *needed) {
    return answer(service, level ? -1 : STATUS, buffer, size, needed);
}
int32_t QueryServiceObjectSecurity(void *service, int32_t information, void *buffer, int32_t size, int32_t *needed) {
    return answer(service, information == 5 ? SECURITY : -1, buffer, size, needed);
}
