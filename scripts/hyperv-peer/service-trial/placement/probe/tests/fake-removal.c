/* The synthetic file system of the placement, with the user's Temp as its root.
 * It is no evidence of Windows behaviour. */
#define CreateFileW base_CreateFileW
#define WriteFile base_WriteFile
#define ReOpenFile base_ReOpenFile
#define GetFileInformationByHandle base_GetFileInformationByHandle
#define SetFileInformationByHandle base_SetFileInformationByHandle
#include "../../tests/fake-files.c"
#undef CreateFileW
#undef WriteFile
#undef ReOpenFile
#undef GetFileInformationByHandle
#undef SetFileInformationByHandle

enum { REFUSE_FILE = 1, REFUSE_FOLDER = 2, IGNORE_FOLDER = 3 };
static int mark, opens, reopens, refuse_reopen, tamper_at, tamper, folder_ids;
static uint32_t drive, seen_attributes;

void probe_reset(const char *path) {
    fake_reset((const uint8_t *)"", 0, "plain");
    known_folder = path;
    snprintf(objects[0].name, sizeof objects[0].name, "%s", path + 3);
    mark = opens = reopens = folder_ids = 0; refuse_reopen = tamper_at = -1;
    drive = 3; seen_attributes = 0x10;
}
/* What is seen before the parent is opened, and what it then is. */
void probe_parent(uint32_t type, uint32_t attributes, int linked) {
    drive = type; seen_attributes = attributes;
    if (linked) objects[0].attributes |= 0x400;
}
void probe_mark(int which) { mark = which; }
void probe_folder_ids(int which) { folder_ids = which; }
void probe_refuse_reopen(int at) { refuse_reopen = at; }
/* Before the given ReOpenFile call: 1 adds a file, 2 replaces ours by a copy. */
void probe_tamper(int at, int which) { tamper_at = at; tamper = which; }
int probe_opens(void) { return opens; }
int probe_reopens(void) { return reopens; }
int probe_count(int foreign) {
    int n = 0;
    for (int i = 2; i < OBJECTS; i++) n += objects[i].used && objects[i].foreign == foreign;
    return n;
}

static void outsider(void) {
    for (int d = 2; d < OBJECTS; d++) if (objects[d].used && objects[d].directory && !objects[d].pending) {
        int f = find(d, "probe.txt");
        if (tamper == 1) add(d, "other.txt", 0, 1);
        else if (f >= 0 && shares(f, DELETE, 7)) {
            int n = add(d, "probe.txt", 0, 1);
            objects[f].parent = 0;
            memcpy(objects[n].data, objects[f].data, 64); memcpy(objects[n].security, objects[f].security, 512);
            objects[n].size = objects[f].size; objects[n].security_size = objects[f].security_size;
        }
        return;
    }
}

uint32_t GetDriveTypeW(const uint16_t *root) {
    return broken() || root[1] != ':' || root[2] != '\\' || root[3] ? 1 : drive;
}
uint32_t GetFileAttributesW(const uint16_t *path) {
    uint16_t expected[64];
    widen(known_folder, expected);
    if (broken() || memcmp(path, expected, 2 * strlen(known_folder) + 2)) return fail(ACCESS_DENIED), 0xFFFFFFFF;
    return seen_attributes;
}
/* Only the parent may be opened by its path. */
intptr_t CreateFileW(const uint16_t *path, uint32_t access, uint32_t share, void *security, uint32_t disposition, uint32_t flags, void *template) {
    if (opens++) violations++;
    return base_CreateFileW(path, access, share, security, disposition, flags, template);
}
intptr_t ReOpenFile(intptr_t original, uint32_t access, uint32_t share, uint32_t flags) {
    int now = reopens++;
    if (now == tamper_at) outsider();
    if (now == refuse_reopen) return fail(SHARING_VIOLATION), -1;
    return base_ReOpenFile(original, access, share, flags);
}
int GetFileInformationByHandle(intptr_t value, uint32_t *out) {
    if (!base_GetFileInformationByHandle(value, out)) return 0;
    int object = get(value, 0)->object;
    if (object && objects[object].directory && folder_ids) out[11] = out[12] = folder_ids == 1 ? 0 : 0xFFFFFFFF;
    return 1;
}
int SetFileInformationByHandle(intptr_t value, int kind, const uint8_t *data, int length) {
    handle_t *h = get(value, DELETE);
    if (h && mark == (objects[h->object].directory ? REFUSE_FOLDER : REFUSE_FILE)) return fail(ACCESS_DENIED);
    if (h && mark == IGNORE_FOLDER && objects[h->object].directory) return 1;
    return base_SetFileInformationByHandle(value, kind, data, length);
}
int WriteFile(intptr_t value, const uint8_t *data, int length, int *written, const uint64_t *start) {
    if (broken()) return fail(ACCESS_DENIED);
    handle_t *h = get(value, WRITE);
    if (!h || start[2] || length > 64) return 0;
    *written = length;
    memcpy(objects[h->object].data, data, length); objects[h->object].size = length;
    return 1;
}
