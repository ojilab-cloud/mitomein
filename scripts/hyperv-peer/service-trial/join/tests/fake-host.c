/* Joins the synthetic libraries of the three parts into one computer, for Linux checks. check.sh
 * builds each of them with a prefix on the names that occur more than once. Only what one part
 * must see of another is added here. It is no evidence of Windows behaviour. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint16_t wide;
#define NAME "MitomeinHyperVTrial418dc0f1"
#define SERVICES "HKLM\\SYSTEM\\CurrentControlSet\\Services"
#define PROFILES "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"

/* fake-files.c */
void files_fake_reset(const uint8_t *security, int size, const char *folder);
void files_fake_plan(int fault, int at, int action);
int files_fake_calls(void);
int files_fake_violations(void);
int files_fake_open_handles(void);
int files_CloseHandle(intptr_t handle);
int files_SetFileInformationByHandle(intptr_t handle, int kind, const uint8_t *data, int length);
intptr_t fake_outsider(int file, uint32_t access, uint32_t share);
/* fake-scm.c */
void scm_fake_reset(const void *plan, const uint8_t *descriptor, int32_t size, int32_t exists);
int32_t fake_get(int32_t what);
void fake_pass(int32_t milliseconds);
void *scm_OpenSCManagerW(const wide *machine, const wide *database, int32_t access);
int32_t scm_CloseServiceHandle(void *handle);
int32_t scm_CloseHandle(void *handle);
int32_t scm_StartServiceW(void *service, int32_t count, void *arguments);
void *scm_CreateServiceW(void *manager, const wide *name, const wide *display, int32_t access, int32_t type, int32_t start,
                         int32_t control, const wide *path, const wide *group, void *tag, const wide *dependencies,
                         const wide *account, const wide *password);
/* fake-pipe.c, and fake-cng.c with the public example key */
void pipe_reset(int plan, int at);
int pipe_open(void);
int pipe_violations(void);
int pipe_owns(intptr_t handle);
int pipe_CloseHandle(intptr_t handle);
void key_reset(int plan);
int key_left(void);
void cng_fake_reset(void);
int cng_fake_open_handles(void);
int cng_fake_bad_calls(void);
/* Included, because its list of opened keys has to be emptied during a long wait. */
#define fake_reset queries_fake_reset
#define fake_open_handles queries_fake_open_handles
#define OpenSCManagerW queries_OpenSCManagerW
#define CloseServiceHandle queries_CloseServiceHandle
#define RegOpenKeyExW queries_RegOpenKeyExW
#define LsaOpenPolicy queries_LsaOpenPolicy
#define FindFirstFileW queries_FindFirstFileW
#include "../../preflight/tests/fake-windows.c"
#undef fake_reset
#undef fake_open_handles
#undef OpenSCManagerW
#undef CloseServiceHandle
#undef RegOpenKeyExW
#undef LsaOpenPolicy
#undef FindFirstFileW

static void *created;
static char sid[128];
static int queries, query_fault, violations;
static int64_t now;

static int violate(const char *what) { fprintf(stderr, "violation: %s\n", what); violations++; return 0; }
static int broken(void) { return queries++ == query_fault; }

void join_reset(const uint8_t *parent, int parent_size, const char *folder, const void *plan, const uint8_t *service,
                int service_size, int service_exists, const char *service_sid) {
    files_fake_reset(parent, parent_size, folder);
    scm_fake_reset(plan, service, service_size, service_exists);
    queries_fake_reset();
    snprintf(sid, sizeof sid, "%s", service_sid);
    fake_key(SERVICES, 0); fake_key(PROFILES, 0); fake_sid(0, sid);
    fake_right(0, 0, "S-1-5-80-0", -1);
    pipe_reset(0, -1); key_reset(0); cng_fake_reset();
    created = 0; queries = violations = 0; query_fault = -1; now = 1000;
}
void join_fail_query(int at) { query_fault = at; }
int join_queries(void) { return queries; }
int join_file_calls(void) { return files_fake_calls(); }
void join_plan_files(int fault, int at, int action) { files_fake_plan(fault, at, action); }
int join_open_handles(void) { return files_fake_open_handles() + fake_get(2) + queries_fake_open_handles() + pipe_open() + cng_fake_open_handles(); }
int join_violations(void) {
    return violations + files_fake_violations() + fake_get(3) + fake_bad_calls() + pipe_violations() + cng_fake_bad_calls();
}

/* One clock for the flow and the service. */
int32_t QueryUnbiasedInterruptTime(int64_t *ticks) { *ticks = now; return 1; }
void Sleep(int32_t milliseconds) {
    if (milliseconds != 500) violate("pause");
    now += (int64_t)milliseconds * 10000;
    fake_pass(milliseconds);
}

/* A wait for the pipe. The service that is asked is the process of the first start. */
void fake_elapse(int milliseconds) { now += (int64_t)milliseconds * 10000; fake_pass(milliseconds); }
int fake_client_process(void) { return 100; }

/* The queries see the service of the synthetic SCM, in SCM and in the registry. */
void *OpenSCManagerW(const wide *machine, const wide *database, int32_t access) {
    if (access != 1 || created) return scm_OpenSCManagerW(machine, database, access);
    fake_service(broken() ? 5 : 0, fake_get(0) ? 0 : 1060);
    return queries_OpenSCManagerW(machine, database, (uint32_t)access);
}
int32_t CloseServiceHandle(void *handle) {
    if ((intptr_t)handle < 0x10000) return queries_CloseServiceHandle(handle);
    if (handle == created) created = 0;
    return scm_CloseServiceHandle(handle);
}
int32_t RegOpenKeyExW(void *parent, const wide *path, uint32_t options, uint32_t access, void **key) {
    if (broken()) { *key = 0; return 5; }
    if (!open_handles) opened_count = 0;
    fake_key(SERVICES "\\" NAME, fake_get(0) ? 0 : 2);
    return queries_RegOpenKeyExW(parent, path, options, access, key);
}
int32_t LsaOpenPolicy(void *system, const void *attributes, uint32_t access, void **policy) {
    if (broken()) { *policy = 0; return (int32_t)0xC0000022; }
    return queries_LsaOpenPolicy(system, attributes, access, policy);
}
void *FindFirstFileW(const wide *pattern, void *data) {
    if (broken()) { errno = 5; return (void *)-1; }
    return queries_FindFirstFileW(pattern, data);
}

/* The service refers to the placed file. */
void *CreateServiceW(void *manager, const wide *name, const wide *display, int32_t access, int32_t type, int32_t start,
                     int32_t control, const wide *path, const wide *group, void *tag, const wide *dependencies,
                     const wide *account, const wide *password) {
    const char *expected = "\"C:\\Program Files\\MitomeinHyperVTrial418dc0f1\\ServiceHost.exe\"";
    size_t i = 0;
    while (expected[i] && path[i] == (uint8_t)expected[i]) i++;
    if (expected[i] || path[i]) violate("image path");
    created = scm_CreateServiceW(manager, name, display, access, type, start, control, path, group, tag, dependencies, account, password);
    return created;
}
/* Windows has to open the file while the trial holds it, and the first start makes a profile. */
int32_t StartServiceW(void *service, int32_t count, void *arguments) {
    char key[256];
    intptr_t image = fake_outsider(1, 0x21, 5);
    if (!image) { violate("the image cannot be opened"); errno = 32; return 0; }
    files_CloseHandle(image);
    int32_t started = scm_StartServiceW(service, count, arguments);
    int error = errno;
    if (started) {
        snprintf(key, sizeof key, PROFILES "\\%s", sid);
        fake_key(key, 0);
        fake_entry(NAME, 2);
    }
    errno = error;
    return started;
}
int SetFileInformationByHandle(intptr_t handle, int kind, const uint8_t *data, int length) {
    if (fake_get(0)) violate("files are removed while the service exists");
    if (key_left()) violate("files are removed while the key exists");
    return files_SetFileInformationByHandle(handle, kind, data, length);
}
int32_t CloseHandle(void *handle) {
    if (pipe_owns((intptr_t)handle)) return pipe_CloseHandle((intptr_t)handle);
    return (intptr_t)handle < 0x1000 ? files_CloseHandle((intptr_t)handle) : scm_CloseHandle(handle);
}
