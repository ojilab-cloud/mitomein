// A stand-in for webauthn.dll, compiled against Microsoft's webauthn.h so that the compiler, not this
// file, supplies the structures and signatures. It shows how the tool reacts to answers, not that Windows gives them.
#include <string.h>
#include "webauthn.h"

static uint8_t ids[2][32];
static uint8_t user_id[3] = { 0xFB, 0xEF, 0xFF };
static WEBAUTHN_USER_ENTITY_INFORMATION user = {
    .dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION, .cbId = sizeof user_id, .pbId = user_id };
static WEBAUTHN_RP_ENTITY_INFORMATION rps[2];
static WEBAUTHN_CREDENTIAL_DETAILS stored[2], *items[2];
static WEBAUTHN_CREDENTIAL_DETAILS_LIST list;
static uint16_t rp_text[64], asked[64];
static int count, delete_result, keep, api, open_lists, deletes;

// The test passes text as UTF-16, like Windows does.
void fake_reset(const uint16_t *rp, int entries, int removable, int version, int result, int keep_entry) {
    memcpy(rp_text, rp, sizeof rp_text);
    memset(asked, 0, sizeof asked);
    count = entries; api = version; delete_result = result; keep = keep_entry;
    open_lists = deletes = 0;
    for (int i = 0; i < 2; i++) {
        memset(ids[i], 0xF8 + i, sizeof ids[i]);
        rps[i] = (WEBAUTHN_RP_ENTITY_INFORMATION){ .dwVersion = WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION, .pwszId = rp_text };
        stored[i] = (WEBAUTHN_CREDENTIAL_DETAILS){
            .dwVersion = WEBAUTHN_CREDENTIAL_DETAILS_CURRENT_VERSION, .cbCredentialID = sizeof ids[i], .pbCredentialID = ids[i],
            .pRpInformation = &rps[i], .pUserInformation = &user, .bRemovable = removable };
        items[i] = &stored[i];
    }
}
int fake_deletes(void) { return deletes; }
int fake_open_lists(void) { return open_lists; }
const uint16_t *fake_asked(void) { return asked; }

DWORD WebAuthNGetApiVersionNumber(void) { return (DWORD)api; }
HRESULT WebAuthNGetPlatformCredentialList(PCWEBAUTHN_GET_CREDENTIALS_OPTIONS o, PWEBAUTHN_CREDENTIAL_DETAILS_LIST *out) {
    *out = 0;
    if (o->dwVersion != WEBAUTHN_GET_CREDENTIALS_OPTIONS_VERSION_1 || !o->pwszRpId || o->bBrowserInPrivateMode) return (HRESULT)0x80070057;
    for (int i = 0; i < 63 && (asked[i] = o->pwszRpId[i]); i++) {}
    if (count == 0) return (HRESULT)0x80090011;
    list = (WEBAUTHN_CREDENTIAL_DETAILS_LIST){ .cCredentialDetails = (DWORD)count, .ppCredentialDetails = items };
    open_lists++;
    *out = &list;
    return 0;
}
void WebAuthNFreePlatformCredentialList(PWEBAUTHN_CREDENTIAL_DETAILS_LIST l) { if (l == &list) open_lists--; }
HRESULT WebAuthNDeletePlatformCredential(DWORD length, const BYTE *id) {
    deletes++;
    if (length != sizeof ids[0] || memcmp(id, ids[0], length)) return (HRESULT)0x80090011;
    if (delete_result == 0 && !keep) count--;
    return delete_result;
}
