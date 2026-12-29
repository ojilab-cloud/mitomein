// The Windows types that webauthn.h takes from the SDK, at their x64 sizes: long is 32 bits there but 64 on Linux.
#include <stdint.h>

#define WINAPI_FAMILY_PARTITION(partitions) 1
#define __stdcall
#define _In_
#define _In_opt_
#define _In_reads_bytes_(size)
#define _Out_
#define _Out_writes_bytes_(size)
#define _Outptr_result_maybenull_
#define _Field_size_(size)
#define _Field_size_bytes_(size)

typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef int32_t BOOL, LONG, HRESULT;
typedef uint8_t BYTE, *PBYTE;
typedef const BYTE *PCBYTE;
typedef void *PVOID, *HWND;
typedef const uint16_t *PCWSTR, *LPCWSTR;
typedef struct { uint32_t data1; uint16_t data2, data3; uint8_t data4[8]; } GUID;
