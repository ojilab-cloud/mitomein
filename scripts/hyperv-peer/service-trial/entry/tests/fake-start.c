/* The synthetic computer of the joined trial, plus what the manager asks about its own process.
 * It answers as told and is no evidence of Windows behaviour. */
#define CloseHandle host_CloseHandle
#include "../../join/tests/fake-host.c"
#undef CloseHandle

#define TOKEN ((void *)0x7000)
static int32_t process_machine, native_machine, elevation, member, console, token_open, start_calls, start_fault, block_open;
static char program[256], current[256], variables[2048];
static wide block[2048];
static int variables_size;

void start_reset(void) {
    process_machine = 0; native_machine = 0x8664; elevation = 2; member = console = 1;
    token_open = start_calls = block_open = 0; start_fault = -1;
    strcpy(program, "C:\\Program Files\\MitomeinHyperVTrialLaunch\\TrialManager.exe");
    strcpy(current, "C:\\Program Files\\MitomeinHyperVTrialLaunch");
}
void start_machine(int32_t process, int32_t native) { process_machine = process; native_machine = native; }
void start_token(int32_t type, int32_t administrators) { elevation = type; member = administrators; }
void start_paths(const char *of_program, const char *of_directory) { strcpy(program, of_program); strcpy(current, of_directory); }
/* Entries end with a line feed. */
void start_environment(const char *text) {
    variables_size = (int)strlen(text);
    strcpy(variables, text);
}
void start_console(int32_t usable) { console = usable; }
void start_fail(int32_t at) { start_fault = at; }
int32_t start_count(void) { return start_calls; }
int32_t start_open(void) { return token_open + block_open; }

static int refused(void) { return start_calls++ == start_fault; }
static int32_t put(const char *text, wide *out, int32_t capacity) {
    int32_t size = (int32_t)strlen(text);
    if (size >= capacity) return size + 1;
    for (int32_t i = 0; i <= size; i++) out[i] = (uint8_t)text[i];
    return size;
}

void *GetStdHandle(int32_t which) { if (which != -11) violate("GetStdHandle"); return (void *)0x7100; }
int32_t GetConsoleMode(void *output, int32_t *mode) {
    if (output != (void *)0x7100) violate("GetConsoleMode");
    *mode = 3;
    return !refused() && console;
}
void *GetCurrentProcess(void) { return (void *)-1; }
int32_t IsWow64Process2(void *process, uint16_t *of_process, uint16_t *native) {
    if (process != (void *)-1) violate("IsWow64Process2");
    *of_process = (uint16_t)process_machine; *native = (uint16_t)native_machine;
    return !refused();
}
int32_t OpenProcessToken(void *process, int32_t access, void **token) {
    if (process != (void *)-1 || access != 8) violate("OpenProcessToken");
    *token = 0;
    if (refused()) return 0;
    token_open++; *token = TOKEN;
    return 1;
}
int32_t GetTokenInformation(void *token, int32_t kind, int32_t *value, int32_t size, int32_t *needed) {
    if (token != TOKEN || kind != 18 || size != 4) violate("GetTokenInformation");
    *value = elevation; *needed = 4;
    return !refused();
}
int32_t CheckTokenMembership(void *token, const uint8_t *of_group, int32_t *is_member) {
    static const uint8_t administrators[] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0 };
    if (token || memcmp(of_group, administrators, sizeof administrators)) violate("CheckTokenMembership");
    *is_member = member;
    return !refused();
}
int32_t GetModuleFileNameW(void *module, wide *path, int32_t capacity) {
    if (module) violate("GetModuleFileNameW");
    return refused() ? 0 : put(program, path, capacity);
}
int32_t GetCurrentDirectoryW(int32_t capacity, wide *path) { return refused() ? 0 : put(current, path, capacity); }
int32_t GetSystemDirectoryW(wide *path, int32_t capacity) { return refused() ? 0 : put("C:\\WINDOWS\\system32", path, capacity); }
wide *GetEnvironmentStringsW(void) {
    if (refused()) return 0;
    for (int i = 0; i < variables_size; i++) block[i] = variables[i] == '\n' ? 0 : (uint8_t)variables[i];
    block[variables_size] = 0;
    block_open++;
    return block;
}
int32_t FreeEnvironmentStringsW(wide *given) { if (given != block) violate("FreeEnvironmentStringsW"); block_open--; return 1; }
int32_t CloseHandle(void *handle) {
    if (handle != TOKEN) return host_CloseHandle(handle);
    token_open--;
    return 1;
}
