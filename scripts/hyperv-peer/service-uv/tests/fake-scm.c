/* Calls a HandlerEx callback from another native thread, as SCM may. Not evidence about Windows. */
#include <pthread.h>
#include <stdint.h>
#include <string.h>

typedef int32_t (*handler_t)(int32_t control, int32_t event, void *data, void *context);
typedef struct { handler_t handler; int32_t control, event, size, session, missing, result; } call_t;

static void *run(void *argument) {
    call_t *call = argument;
    int32_t data[2] = { call->size, call->session };
    call->result = call->handler(call->control, call->event, call->missing ? 0 : data, 0);
    memset(data, 0xa5, sizeof data);
    return 0;
}
/* Returns after the callback did, so a callback that waits for the caller hangs. */
int32_t fake_control(handler_t handler, int32_t control, int32_t event, int32_t size, int32_t session, int32_t missing) {
    call_t call = { handler, control, event, size, session, missing, -1 };
    pthread_t thread;
    if (pthread_create(&thread, 0, run, &call) || pthread_join(thread, 0)) return -1;
    return call.result;
}
