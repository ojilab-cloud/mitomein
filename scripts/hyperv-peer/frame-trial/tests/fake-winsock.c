/* The shared stand-in, plus a guest that connects only after it has read the announcement. */
#include "../../service-transport/synthetic-winsock.c"

void trial_wait(void) { pending = 0; }
void trial_offer(const unsigned char *bytes, int length) {
    memcpy(request, bytes, (size_t)length);
    request_length = length;
    pending = 1;
}
