/* Offline check only: an in-memory stand-in for the Winsock exports used by
 * HyperVRegistrationSocket.cs. It opens no real socket. */
#include <errno.h>
#include <string.h>
#include <unistd.h>

enum { LISTENER = 10, PEER = 11, ACCESS_DENIED = 10013, WOULD_BLOCK = 10035, RESET = 10054 };
enum { END_EOF, END_STALL, END_RESET, END_OVERLONG };
enum { SEND_RESET = 1, SEND_OVERLONG };
enum { FAIL_ACCEPT = 1, FAIL_PEER_SETUP, FAIL_LISTENER_WAIT };

struct address { unsigned short family, reserved; unsigned char vm[16], service[16]; };

static struct address remote, bound;
static unsigned char request[65536], response[65536];
static int request_length, received, sent, chunk, end, delay_ms, send_chunk, send_reset;
static int pending, startups, open_sockets, bad_calls, spurious_accept, spurious_recv, spurious_send;
static int listens, accepts, accept_calls, refuse_bind;
static int failing, fail_code, fail_count;
static int first_nonce, second_nonce;

void synthetic_reset(const unsigned char *vm, int family, const unsigned char *bytes, int length,
                     int receive_chunk, int ending, int delay, int write_chunk, int reset_on_send) {
    memset(&remote, 0, sizeof remote);
    memcpy(remote.vm, vm, 16);
    remote.family = (unsigned short)family;
    memcpy(request, bytes, (size_t)length);
    request_length = length; chunk = receive_chunk; end = ending; delay_ms = delay;
    send_chunk = write_chunk; send_reset = reset_on_send;
    received = sent = startups = open_sockets = bad_calls = listens = accepts = refuse_bind = 0;
    accept_calls = failing = 0;
    first_nonce = second_nonce = -1;
    pending = spurious_accept = spurious_recv = spurious_send = 1;
}
/* Offers the same request on a further connection; call only while no peer is open. */
void synthetic_reconnect(void) { received = sent = 0; pending = 1; }
/* Offsets in the request that carry back the first and second 32 bytes sent. Nothing from an
 * offset on is available before those bytes were sent. A negative offset is unused. */
void synthetic_nonces(int first, int second) { first_nonce = first; second_nonce = second; }
/* The listener stays ready while failures remain, so an unpaced retry shows up in the calls. */
void synthetic_fail(int stage, int code, int count) { failing = stage; fail_code = code; fail_count = count; }
int synthetic_accept_calls(void) { return accept_calls; }
void synthetic_refuse_bind(void) { refuse_bind = 1; }
int synthetic_listens(void) { return listens; }
int synthetic_accepts(void) { return accepts; }
int synthetic_startups(void) { return startups; }
int synthetic_open(void) { return open_sockets; }
int synthetic_bad_calls(void) { return bad_calls; }
int synthetic_sent(unsigned char *out) { memcpy(out, response, (size_t)sent); return sent; }
void synthetic_service(unsigned char *out) { memcpy(out, bound.service, 16); }

static int fail(int code) { errno = code; return -1; }
static int spurious(int *once) { int now = *once; *once = 0; return now; }
static int fails(int stage) { return failing == stage && fail_count > 0 && fail_count--; }
static void require(int ok) { if (!ok) bad_calls++; }
static int available(void) {
    if (first_nonce >= 0 && sent < 32) return first_nonce;
    if (first_nonce >= 0) memcpy(request + first_nonce, response, 32);
    if (second_nonce >= 0 && sent < 64) return second_nonce;
    if (second_nonce >= 0) memcpy(request + second_nonce, response + 32, 32);
    return request_length;
}

int WSAStartup(unsigned short version, void *data) { (void)data; require(version == 0x0202); startups++; return 0; }
int WSACleanup(void) { require(startups > 0); startups--; return 0; }
long socket(int family, int type, int protocol) {
    require(family == 34 && type == 1 && protocol == 1);
    open_sockets |= 1;
    return LISTENER;
}
int bind(long s, const struct address *address, int length) {
    static const unsigned char any[16];
    require(s == LISTENER && length == 36 && address->family == 34 && !memcmp(address->vm, any, 16));
    if (refuse_bind) return fail(ACCESS_DENIED);
    bound = *address;
    return 0;
}
int listen(long s, int backlog) { require(s == LISTENER && backlog > 0); listens++; return 0; }
int ioctlsocket(long s, unsigned command, unsigned *value) {
    require((s == LISTENER || s == PEER) && command == 0x8004667e && *value == 1);
    if (s == PEER && fails(FAIL_PEER_SETUP)) { pending = 1; return fail(fail_code); }
    return 0;
}
int select(int ignored, unsigned char *read, unsigned char *write, void *error, const int *timeout) {
    long s;
    int count, wait = timeout[0] * 1000000 + timeout[1], ready;
    unsigned char *set = read ? read : write;
    (void)ignored; (void)error;
    memcpy(&count, set, sizeof count);
    memcpy(&s, set + 8, sizeof s);
    require(count == 1 && !(read && write) && (s == LISTENER ? open_sockets & 1 : s == PEER && open_sockets & 2));
    if (s == LISTENER && fails(FAIL_LISTENER_WAIT)) return fail(fail_code);
    ready = s == LISTENER ? pending : write ? 1
        : received < available() || (available() == request_length && end != END_STALL);
    if (ready && s == PEER && delay_ms) usleep((useconds_t)(delay_ms * 1000 < wait ? delay_ms * 1000 : wait));
    if (!ready) usleep((useconds_t)wait);
    return ready;
}
long accept(long s, struct address *address, int *length) {
    require(s == LISTENER && *length == 36);
    accept_calls++;
    if (spurious(&spurious_accept)) return fail(WOULD_BLOCK);
    if (fails(FAIL_ACCEPT)) return fail(fail_code);
    pending = 0;
    *address = remote;
    open_sockets |= 2;
    accepts++;
    return PEER;
}
int recv(long s, unsigned char *bytes, int length, int flags) {
    int count = available() - received;
    require(s == PEER && open_sockets & 2 && flags == 0);
    if (spurious(&spurious_recv)) return fail(WOULD_BLOCK);
    if (!count && available() < request_length) return fail(WOULD_BLOCK);
    if (!count) return end == END_RESET ? fail(RESET) : end == END_OVERLONG ? length + 1 : 0;
    if (count > length) count = length;
    if (count > chunk) count = chunk;
    memcpy(bytes, request + received, (size_t)count);
    received += count;
    return count;
}
int send(long s, const unsigned char *bytes, int length, int flags) {
    int count = length < send_chunk ? length : send_chunk;
    require(s == PEER && open_sockets & 2 && flags == 0);
    if (spurious(&spurious_send)) return fail(WOULD_BLOCK);
    if (send_reset && sent) return send_reset == SEND_OVERLONG ? length + 1 : fail(RESET);
    memcpy(response + sent, bytes, (size_t)count);
    sent += count;
    return count;
}
int closesocket(long s) {
    int bit = s == LISTENER ? 1 : s == PEER ? 2 : 0;
    require(open_sockets & bit);
    open_sockets &= ~bit;
    return 0;
}
