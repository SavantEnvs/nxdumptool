/*
 * fuzz_keys: the prod.keys text file nxdumptool reads from the SD card (keys.c). keysLoadKeyset()
 * runs keysReadKeysFromFile(): the getline()-based "name = hexvalue" line parser
 * (keysGetKeyAndValueFromFile, upstream fix 215b677) and keysParseHexKey(), then the key derivation.
 *
 * keys.c is compiled into this translation unit so the harness can reset its file-scope state
 * (g_keysetLoaded, the parsed keyset, the "already found" flags) before every input; otherwise the
 * first input that loads a keyset would make every later input a no-op. fopen() of the keys file
 * path is redirected to the fuzz input (fmemopen), which is the only file keys.c opens.
 */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

static const uint8_t *g_keys_data;
static size_t g_keys_size;

static FILE *nxdt_fuzz_fopen(const char *path, const char *mode)
{
    (void)path; (void)mode;
    if (!g_keys_size) return NULL;
    return fmemopen((void*)g_keys_data, g_keys_size, "rb");
}

#define fopen nxdt_fuzz_fopen
#include "../../source/core/keys.c"
#undef fopen

/* Horizon services keys.c calls: no device key (generation 0), retail unit, latest key generation. */
Result setcalGetEticketDeviceKey(SetCalRsa2048DeviceKey *out) { memset(out, 0, sizeof(*out)); return 0; }
Result splUserExpMod(const void *in, const void *mod, const void *exp, size_t exp_size, void *dst) { (void)in; (void)mod; (void)exp; (void)exp_size; memset(dst, 0, 0x100); return 0; }
u32 hosversionGet(void) { return MAKEHOSVERSION(19, 0, 0); }
u8 utilsGetAtmosphereKeyGeneration(void) { return NcaKeyGeneration_Current - 1; }
bool utilsIsMarikoUnit(void) { return false; }
bool rsa2048OaepDecrypt(void *dst, size_t dst_size, const void *sig, const void *mod, const void *pe, size_t pes, const void *pr, size_t prs, const void *label, size_t ls, size_t *out_size)
{
    (void)dst; (void)dst_size; (void)sig; (void)mod; (void)pe; (void)pes; (void)pr; (void)prs; (void)label; (void)ls; (void)out_size;
    return false;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Per-input reset of keys.c's file-scope state (see header comment). */
    g_keysetLoaded = false;
    g_atmosphereKeyGeneration = g_currentMasterKeyIndex = g_hosKeyGeneration = 0;
    g_outdatedMasterKeyVectors = g_lowMasterKeyRequirement = false;
    memset(&g_eTicketRsaDeviceKey, 0, sizeof(g_eTicketRsaDeviceKey));
    memset(&g_nxKeyset, 0, sizeof(g_nxKeyset));
    g_tsecRootKeyAvailable = g_marikoKekAvailable = false;
    g_wipedSetCal = false;

    g_keys_data = data;
    g_keys_size = size;
    if (keysLoadKeyset())
    {
        keysGetNcaHeaderKey();
        keysGetGameCardInfoKey();
    }
    return 0;
}
