/* The shared stand-in, plus creation of one unnamed key. Its key is a published example. */
#include "../../service-signer/tests/fake-cng.c"

static int created, create_fails, release_fails;

void trial_cng(int create, int release) { created = 0; create_fails = create; release_fails = release; }
int trial_created(void) { return created; }

int NCryptCreatePersistedKey(void *provider, void **out, const uint16_t *algorithm, const uint16_t *name, int legacy, int flags) {
    require(provider == (void *)PROVIDER && is(algorithm, "ECDSA_P256") && !name && !legacy && flags == 0x40);
    *out = 0;
    if (create_fails) return FAILED;
    created++;
    return open_handle(OPEN_KEY, out, KEY);
}
int NCryptFinalizeKey(void *key, int flags) { require(key == (void *)KEY && flags == 0x40); return 0; }
int trial_free(void *handle) {
    int status = NCryptFreeObject(handle);
    return release_fails && handle == (void *)KEY ? FAILED : status;
}
