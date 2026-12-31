/* Synthetic SCM and CNG boundary for Linux checks. It does not reproduce Windows
 * behaviour; it records the calls that cross the real P/Invoke declarations. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct { uint32_t type, state, accepted, exit, specific, checkpoint, hint; } status_t;
typedef struct { const uint16_t *name; void (*main)(int32_t, void *); } entry_t;
typedef struct {
    uint32_t open_status, property_status, property_value, property_size, free_status;
    uint32_t stop_when;     /* 1: RUNNING reported, 2: open entered, 3: provider freed */
    uint32_t block_open_ms, reject_state;
} scenario_t;

enum { STOPPED = 1, RUNNING = 4, PROVIDER = 0x1234, SERVICE = 0x5678 };
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static scenario_t scenario;
static char events[2048];
static int stop_due, finished;
static int32_t (*handler)(int32_t, int32_t, void *, void *);

static void record(const char *text) {
    pthread_mutex_lock(&lock);
    strncat(events, text, sizeof events - strlen(events) - 1);
    strncat(events, " ", sizeof events - strlen(events) - 1);
    pthread_mutex_unlock(&lock);
}
static void signal_at(uint32_t point) {
    pthread_mutex_lock(&lock);
    if (scenario.stop_when == point) stop_due = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
}
static int is(const uint16_t *wide, const char *text) {
    while (*text && *wide == (uint8_t)*text) wide++, text++;
    return !*text && !*wide;
}
void fake_reset(const scenario_t *next) {
    scenario = *next; events[0] = 0; stop_due = finished = 0; handler = 0;
}
const char *fake_events(void) { return events; }
void fake_stop(void) {
    pthread_mutex_lock(&lock); stop_due = 1; pthread_cond_broadcast(&changed); pthread_mutex_unlock(&lock);
}
void fake_abandon(void) {
    record("abandoned");
    pthread_mutex_lock(&lock); finished = 1; pthread_cond_broadcast(&changed); pthread_mutex_unlock(&lock);
}

/* WTSSESSION_NOTIFICATION to a service that asked for session changes. */
int32_t fake_session(int32_t event, int32_t session) {
    int32_t data[2] = { 8, session };
    return handler(14, event, data, 0);
}

static void *run_main(void *main) { ((entry_t *)main)->main(0, 0); return 0; }
int32_t StartServiceCtrlDispatcherW(entry_t *table) {
    if (!is(table[0].name, "MitomeinHyperVHostEvidence") || table[1].name || table[1].main) return 0;
    pthread_t thread;
    pthread_create(&thread, 0, run_main, table);
    pthread_mutex_lock(&lock);
    while (!finished) {
        if (stop_due) {
            stop_due = 0;
            pthread_mutex_unlock(&lock);
            /* An unknown control must be refused without disturbing the stop. */
            if (handler(200, 0, 0, 0) != 120 || handler(4, 0, 0, 0) != 0 || handler(1, 0, 0, 0) != 0)
                record("bad-control-result");
            pthread_mutex_lock(&lock);
        } else pthread_cond_wait(&changed, &lock);
    }
    pthread_mutex_unlock(&lock);
    pthread_join(thread, 0);
    return 1;
}
void *RegisterServiceCtrlHandlerExW(const uint16_t *name, void *callback, void *context) {
    if (!is(name, "MitomeinHyperVHostEvidence") || context) return 0;
    handler = callback;
    return (void *)SERVICE;
}
int32_t SetServiceStatus(void *handle, const status_t *status) {
    char text[64];
    int sessions = status->state == RUNNING && status->accepted == 0x85;
    int accepted = status->state == RUNNING ? sessions ? 0x85 : 5 : 0;
    if (handle != (void *)SERVICE || status->type != 0x10 || (int)status->accepted != accepted) record("bad-status");
    if (status->state == scenario.reject_state) { record("rejected"); return 0; }
    if (status->state == STOPPED) snprintf(text, sizeof text, "stopped:%u:%08x", status->exit, status->specific);
    else snprintf(text, sizeof text, "%s", sessions ? "running:sessions" : status->state == RUNNING ? "running" : status->state == 2 ? "starting" : "stopping");
    record(text);
    if (status->state == RUNNING) signal_at(1);
    if (status->state == STOPPED) {
        pthread_mutex_lock(&lock); finished = 1; pthread_cond_broadcast(&changed); pthread_mutex_unlock(&lock);
    }
    return 1;
}

uint32_t NCryptOpenStorageProvider(void **provider, const uint16_t *name, uint32_t flags) {
    record(is(name, "Microsoft Platform Crypto Provider") && !flags ? "open" : "bad-open");
    signal_at(2);
    if (scenario.block_open_ms) usleep(scenario.block_open_ms * 1000);
    *provider = scenario.open_status ? 0 : (void *)PROVIDER;
    return scenario.open_status;
}
uint32_t NCryptGetProperty(void *handle, const uint16_t *name, void *out, uint32_t size, uint32_t *written, uint32_t flags) {
    record(handle == (void *)PROVIDER && is(name, "Impl Type") && size == 4 && flags == 0x40 ? "read" : "bad-read");
    memcpy(out, &scenario.property_value, 4);
    *written = scenario.property_size;
    return scenario.property_status;
}
uint32_t NCryptFreeObject(void *handle) {
    record(handle == (void *)PROVIDER ? "free" : "bad-free");
    signal_at(3);
    return scenario.free_status;
}
