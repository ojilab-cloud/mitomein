/* The synthetic file system of the placement, with the directory of the manager added to it.
 * check.sh gives the names of the included file a prefix. It is no evidence of Windows behaviour. */
#define CreateFileW base_CreateFileW
#define ReadFile base_ReadFile
#include "../../placement/tests/fake-files.c"
#undef CreateFileW
#undef ReadFile

static int run, manager, payload;

static void protect(int object, const uint8_t *security, int size) {
    memcpy(objects[object].security, security, size); objects[object].security_size = size;
}
void run_reset(const uint8_t *security, int size, const uint8_t *content, int length) {
    run = add(0, "MitomeinHyperVTrialLaunch", 1, 1);
    manager = add(run, "TrialManager.exe", 0, 1);
    payload = add(run, "TrialPayload.exe", 0, 1);
    protect(run, security, size); protect(manager, security, size); protect(payload, security, size);
    objects[manager].size = 1;
    memcpy(objects[payload].data, content, length); objects[payload].size = length;
}
static int chosen(int which) { return which == 0 ? run : which == 1 ? manager : payload; }
void run_protect(int which, const uint8_t *security, int size) { protect(chosen(which), security, size); }
void run_rename(int which, const char *name) { snprintf(objects[chosen(which)].name, 64, "%s", name); }
void run_attributes(int which, uint32_t attributes) { objects[chosen(which)].attributes = attributes; }
void run_links(int which) { objects[chosen(which)].links = 2; }
void run_size(uint32_t size) { objects[payload].size = size; }
void run_extra(const char *name) { add(run, name, 0, 1); }
/* The one who starts the manager keeps both files open: reading only, sharing only reading. */
static intptr_t held[2];
int run_hold(void) {
    held[0] = open_object(manager, 0x00120089, 1); held[1] = open_object(payload, 0x00120089, 1);
    return held[0] > 0 && held[1] > 0;
}
void run_release(void) { CloseHandle(held[0]); CloseHandle(held[1]); }
void run_missing_ids(void) { missing_ids = 1; }
/* Nothing of the manager's own directory may be marked for deletion or be gone. */
int run_intact(void) {
    return objects[run].used && objects[manager].used && objects[payload].used
        && !objects[run].pending && !objects[manager].pending && !objects[payload].pending;
}

/* The receipt, as an administrator could change it. -1: there is none. */
static intptr_t receipt_handle;
static int receipt(void) { return find(0, "MitomeinHyperVTrialReceipt418dc0f1.txt"); }
/* Only the manager deliberately leaves a receipt. ReceiptChecks reads it separately. */
int manager_left(void) {
    int id = receipt();
    return left_except(id > 0 && !objects[id].foreign && !objects[id].directory ? id : -1);
}
int receipt_size(void) { return receipt() < 0 ? -1 : (int)objects[receipt()].size; }
void receipt_get(uint8_t *out) { memcpy(out, objects[receipt()].data, objects[receipt()].size); }
void receipt_put(const uint8_t *content, int length) {
    int object = receipt();
    if (object < 0) object = add(0, "MitomeinHyperVTrialReceipt418dc0f1.txt", 0, 1);
    memcpy(objects[object].data, content, length); objects[object].size = length;
}
void receipt_protect(const uint8_t *security, int size) { protect(receipt(), security, size); }
void receipt_change(int which) {
    object_t *o = &objects[receipt()];
    if (which == 0) o->used = 0;
    else if (which == 1) o->links = 2;
    else if (which == 2) o->attributes |= 0x400;
    else if (which == 3) o->attributes = 0x10;
    else if (which == 4) o->size = 1025;
    else if (which == 5) objects[0].attributes |= 0x400;
    else if (which == 6) fake_act(11);
    else abort();
}
/* As the manager holds it while the trial runs. */
void receipt_hold(void) { receipt_handle = open_object(receipt(), 0x0012008B, 0); }
void receipt_release(void) { CloseHandle(receipt_handle); }

/* A file above the limit must not even be read. */
int ReadFile(intptr_t value, uint8_t *out, int length, int *read, const uint64_t *start) {
    if (length < 0 || length > 1024 * 1024) { violations++; return fail(INVALID_PARAMETER); }
    return base_ReadFile(value, out, length, read, start);
}

/* Finds objects by their path; everything else goes the usual way. */
intptr_t CreateFileW(const uint16_t *path, uint32_t access, uint32_t share, void *security, uint32_t disposition,
                     uint32_t flags, void *template) {
    char text[256];
    const char *start = "C:\\Program Files\\";
    size_t i = 0;
    for (; path[i] && i + 1 < sizeof text; i++) text[i] = (char)path[i];
    text[i] = 0;
    if (strncmp(text, start, strlen(start))) return base_CreateFileW(path, access, share, security, disposition, flags, template);
    if (broken()) return fail(ACCESS_DENIED), -1;
    if (security || template || disposition != 3 || flags != 0x02200000 || access != 0x00120089) return fail(INVALID_PARAMETER), -1;
    int object = 0;
    char *state = 0;
    for (char *name = strtok_r(text + strlen(start), "\\", &state); name; name = strtok_r(0, "\\", &state))
        if ((object = find(object, name)) < 0) return fail(2), -1;
    return open_object(object, access, share);
}
