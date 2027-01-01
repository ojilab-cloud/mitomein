/* A synthetic SCM with one service and one process, for Linux checks. It follows the documented
 * calls only as far as the checks need them. Not evidence about Windows. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint16_t wide;
typedef struct { int32_t type, state, accepted; uint32_t exit, specific; int32_t point, hint; } status_t;
typedef struct { status_t service; int32_t pid, flags; } process_status_t;
enum { STOPPED = 1, STARTING, STOPPING, RUNNING };
enum { OUR_PID = 100, OTHER_PID = 200 };
static char manager_object, service_object, process_object;
#define MANAGER ((void *)&manager_object)
#define SERVICE ((void *)&service_object)
#define PROCESS ((void *)&process_object)

/* What the checks choose. fault: 1 fails before, 2 after the effect of call number fault_at.
 * act: something another administrator does right before that call. */
typedef struct {
    int32_t fault_at, fault, error, act;
    int32_t open_as_other, foreign_image, lingers, exit_code, tag, reset, protect, ran_before;
} plan_t;
enum { RESTART = 1, RECONFIGURE, REPLACE_PROCESS, SET_RESET_PERIOD, RUN_BRIEFLY };

static plan_t plan;
static struct {
    int32_t exists, marked, start, sid, recovery, state, pid, exit, age, process_alive, other_alive;
    int32_t type, flags, refuses_control;
    int32_t manager_open, service_open, process_open, access, opened_pid;
    wide path[300], account[100], display[100], privileges[100];
    uint8_t descriptor[512];
    int32_t descriptor_size;
} now;
static char calls[16384];
static int32_t count, unexpected, unreadable, ran_briefly, opening_race;

static size_t length(const wide *s) { size_t n = 0; while (s[n]) n++; return n; }
static void copy(wide *to, const wide *from) { memcpy(to, from, 2 * (length(from) + 1)); }
static int is(const wide *w, const char *s) {
    if (!w) return 0;
    while (*s && *w == (uint8_t)*s) w++, s++;
    return !*s && !*w;
}

void fake_reset(const plan_t *p, const uint8_t *descriptor, int32_t size, int32_t exists) {
    memset(&now, 0, sizeof now);
    plan = *p; calls[0] = 0; count = unexpected = unreadable = ran_briefly = opening_race = 0;
    memcpy(now.descriptor, descriptor, (size_t)size);
    now.descriptor_size = size; now.exists = exists; now.state = STOPPED; now.type = 0x10;
}
const char *fake_calls(void) { return calls; }
/* 0 service exists, 1 another process alive, 2 open handles, 3 unexpected use, 4 access of the creation,
 * 5 someone else's run came and went, 6 our process alive */
int32_t fake_get(int32_t what) {
    int32_t values[] = { now.exists, now.other_alive, now.manager_open + now.service_open + now.process_open, unexpected, now.access, ran_briefly, now.process_alive };
    return values[what];
}
void fake_unreadable(int32_t on) { unreadable = on; }
/* Changes one fact at once, so that no other fact can explain a refusal. */
enum { OTHER_NUMBER = 1, PROCESS_ENDS, STOPS_BY_ITSELF, OTHER_TYPE, SYSTEM_PROCESS, REFUSES_CONTROL };
void fake_change(int32_t which) {
    switch (which) {
    case OTHER_NUMBER: now.pid = OTHER_PID; now.other_alive = 1; break;
    case PROCESS_ENDS: now.process_alive = 0; break;
    case STOPS_BY_ITSELF: now.state = STOPPED; now.pid = now.exit = now.process_alive = 0; break;
    case OTHER_TYPE: now.type = 0x20; break;
    case SYSTEM_PROCESS: now.flags = 1; break;
    case REFUSES_CONTROL: now.refuses_control = 1; break;
    }
}
/* The same change, but while the process is being opened. */
void fake_opening_race(int32_t which) { opening_race = which; }
void fake_pass(int32_t ms) {
    now.age += ms;
    if (now.age < 1000) return;
    if (now.state == STARTING) { now.state = RUNNING; now.age = 0; }
    else if (now.state == STOPPING) {
        now.state = STOPPED; now.exit = plan.exit_code; now.pid = 0; now.age = 0;
        if (!plan.lingers) now.process_alive = 0;
    }
}

/* Records one call. Returns whether it fails before its effect. */
static int enter(const char *name) {
    size_t used = strlen(calls);
    snprintf(calls + used, sizeof calls - used, "%s ", name);
    if (count++ != plan.fault_at) return 0;
    if (plan.act == RESTART && now.exists && !now.marked && now.state == STOPPED && now.start == 3) {
        now.state = RUNNING; now.pid = OTHER_PID; now.other_alive = 1; now.age = 0;
    }
    if (plan.act == RECONFIGURE) now.recovery = 1;
    if (plan.act == SET_RESET_PERIOD) plan.reset = 60;
    if (plan.act == RUN_BRIEFLY && now.exists && !now.marked && now.state == STOPPED && now.start == 3) { now.exit = 5; ran_briefly = 1; }
    if (plan.act == REPLACE_PROCESS && now.process_alive) {
        now.process_alive = 0; now.other_alive = 1; now.pid = OTHER_PID; now.state = RUNNING;
    }
    if (plan.fault == 1) errno = plan.error;
    return plan.fault == 1;
}
static int32_t leave(void) {
    if (count - 1 != plan.fault_at || plan.fault != 2) return 1;
    errno = plan.error;
    return 0;
}
static int32_t fail(int32_t error) { errno = error; return 0; }
static int32_t need(int condition) { if (!condition) unexpected++; return condition; }
static int32_t usable(const void *service) { return need(service == SERVICE && now.service_open == 1); }

void *OpenSCManagerW(const wide *machine, const wide *database, int32_t access) {
    if (enter("OpenSCManager")) return NULL;
    need(!machine && !database && access == 3);
    if (!leave()) return NULL;
    now.manager_open++;
    return MANAGER;
}
void *CreateServiceW(void *manager, const wide *name, const wide *display, int32_t access, int32_t type, int32_t start,
                     int32_t control, const wide *path, const wide *group, void *tag, const wide *dependencies,
                     const wide *account, const wide *password) {
    if (enter("CreateService")) return NULL;
    need(manager == MANAGER && is(name, "MitomeinHyperVTrial418dc0f1") && is(account, "NT SERVICE\\MitomeinHyperVTrial418dc0f1")
         && type == 0x10 && start == 4 && control == 1 && !group && !tag && !dependencies && !password);
    if (now.exists) { fail(1073); return NULL; }
    now.exists = 1; now.start = start; now.access = access; now.exit = plan.ran_before ? 0 : 1077;
    copy(now.path, path); copy(now.account, account); copy(now.display, display);
    if (!leave()) return NULL; /* The answer was lost, but the service is there. */
    now.service_open++;
    return SERVICE;
}
int32_t CloseServiceHandle(void *handle) {
    if (handle == MANAGER) { need(now.manager_open-- == 1); return 1; }
    if (!usable(handle)) return fail(6);
    now.service_open--;
    if (now.marked && now.state == STOPPED) now.exists = 0;
    return 1;
}
int32_t ChangeServiceConfigW(void *service, int32_t type, int32_t start, int32_t control, const wide *path, const wide *group,
                             void *tag, const wide *dependencies, const wide *account, const wide *password, const wide *display) {
    if (enter("ChangeConfig") || !usable(service)) return 0;
    need(type == -1 && control == -1 && start == 3 && !path && !group && !tag && !dependencies && !account && !password && !display);
    now.start = start;
    return leave();
}
int32_t ChangeServiceConfig2W(void *service, int32_t level, const void *info) {
    if (enter(level == 5 ? "SetSid" : level == 6 ? "SetPrivileges" : "ChangeConfig2") || !usable(service)) return 0;
    if (level == 5) memcpy(&now.sid, info, 4);
    else if (need(level == 6)) {
        const wide *list = *(const wide *const *)info;
        size_t n = 0;
        while (list[n] || list[n + 1]) n++;
        memcpy(now.privileges, list, 2 * (n + 2));
    }
    return leave();
}
int32_t StartServiceW(void *service, int32_t n, void *arguments) {
    if (enter("Start") || !usable(service)) return 0;
    need(!n && !arguments);
    if (now.state != STOPPED) return fail(1056);
    if (now.start == 4) return fail(1058);
    now.state = STARTING; now.pid = OUR_PID; now.exit = 0; now.process_alive = 1; now.age = 0;
    return leave();
}
int32_t ControlService(void *service, int32_t control, status_t *status) {
    if (enter("Stop") || !usable(service)) return 0;
    need(control == 1);
    if (now.state != RUNNING) return fail(1062);
    if (now.refuses_control) return fail(1053);
    now.state = STOPPING; now.age = 0;
    memset(status, 0, sizeof *status);
    return leave();
}
int32_t DeleteService(void *service) {
    if (enter("Delete") || !usable(service)) return 0;
    now.marked = 1;
    return leave();
}

/* Queries. A request for the length always works and is not counted. */
static int32_t answer(const char *name, const void *data, int32_t size, void *buffer, int32_t room, int32_t *needed) {
    *needed = size;
    if (room < size) return fail(122);
    if (unreadable) return fail(5);
    if (enter(name)) return 0;
    memcpy(buffer, data, (size_t)size);
    return leave();
}
int32_t QueryServiceStatusEx(void *service, int32_t level, void *buffer, int32_t room, int32_t *needed) {
    if (!usable(service) || !need(!level)) return fail(6);
    *needed = (int32_t)sizeof(process_status_t);
    if (room < *needed) return fail(122);
    if (enter("Status")) return 0; /* First, so that this answer already shows an interference. */
    process_status_t s = { { now.type, now.state, 0, (uint32_t)now.exit, 0, 0, 0 }, now.pid, now.flags };
    memcpy(buffer, &s, sizeof s);
    return leave();
}
int32_t QueryServiceConfigW(void *service, uint8_t *buffer, int32_t room, int32_t *needed) {
    if (!usable(service)) return fail(6);
    const wide *texts[] = { now.path, now.account, now.display };
    const int fields[] = { 16, 48, 56 };
    uint8_t data[2000] = { 0 };
    int32_t size = 64, numbers[] = { 0x10, now.start, 1 };
    memcpy(data, numbers, sizeof numbers);
    memcpy(data + 32, &plan.tag, 4);
    for (int i = 0; i < 3; i++) {
        uint64_t pointer = (uint64_t)(uintptr_t)buffer + (uint64_t)size;
        size_t bytes = 2 * (length(texts[i]) + 1);
        memcpy(data + fields[i], &pointer, 8);
        memcpy(data + size, texts[i], bytes);
        size += (int32_t)bytes;
    }
    return answer("Config", data, size, buffer, room, needed);
}
int32_t QueryServiceConfig2W(void *service, int32_t level, uint8_t *buffer, int32_t room, int32_t *needed) {
    if (!usable(service)) return fail(6);
    uint8_t data[300] = { 0 };
    int32_t size = 4;
    if (level == 2) { size = 40; memcpy(data, &plan.reset, 4); memcpy(data + 24, &now.recovery, 4); }
    else if (level == 8) size = 24;
    else if (level == 5) memcpy(data, &now.sid, 4);
    else if (level == 12) memcpy(data, &plan.protect, 4);
    else if (level == 6) {
        uint64_t pointer = (uint64_t)(uintptr_t)buffer + 8;
        size = 8 + (int32_t)sizeof now.privileges;
        if (now.privileges[0]) memcpy(data, &pointer, 8);
        memcpy(data + 8, now.privileges, sizeof now.privileges);
    }
    return answer(level == 2 ? "Recovery" : "Config2", data, size, buffer, room, needed);
}
int32_t QueryServiceObjectSecurity(void *service, int32_t information, void *buffer, int32_t room, int32_t *needed) {
    if (!usable(service) || !need(information == 5)) return fail(6);
    return answer("Security", now.descriptor, now.descriptor_size, buffer, room, needed);
}

void *OpenProcess(int32_t access, int32_t inherit, int32_t pid) {
    if (enter("OpenProcess")) return NULL;
    need(access == 0x101000 && !inherit && now.service_open == 1);
    if (!leave()) return NULL;
    now.process_open++;
    now.opened_pid = plan.open_as_other ? OTHER_PID : pid;
    fake_change(opening_race);
    opening_race = 0;
    if (plan.open_as_other) now.other_alive = 1;
    return PROCESS;
}
int32_t CloseHandle(void *handle) { need(handle == PROCESS && now.process_open-- == 1); return 1; }
int32_t WaitForSingleObject(void *handle, int32_t ms) {
    if (enter("Wait")) return -1;
    need(handle == PROCESS && now.process_open == 1 && !ms);
    int32_t alive = now.opened_pid == OUR_PID ? now.process_alive : now.other_alive;
    return !leave() ? -1 : alive ? 258 : 0;
}
int32_t QueryFullProcessImageNameW(void *handle, int32_t flags, wide *path, int32_t *size) {
    if (enter("Image")) return 0;
    need(handle == PROCESS && !flags);
    const wide other[] = { 'C', ':', '\\', 'x', '.', 'e', 'x', 'e', 0 };
    wide mine[300];
    copy(mine, now.path + 1); /* Without the quotes of the command line. */
    mine[length(mine) - 1] = 0;
    const wide *image = now.opened_pid == OUR_PID && !plan.foreign_image ? mine : other;
    if ((size_t)*size <= length(image)) return fail(122);
    copy(path, image);
    *size = (int32_t)length(image);
    return leave();
}
