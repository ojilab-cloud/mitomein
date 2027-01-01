/* What fake-pipe.c needs when both ends are programs under check: real time, and the client process. */
#include <unistd.h>
static int process = 100;
void ends_process(int id) { process = id; }
void fake_elapse(int milliseconds) { usleep(milliseconds * 10); }
int fake_client_process(void) { return process; }
