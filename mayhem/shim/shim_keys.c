/* keys.c stand-ins for every target except fuzz_keys (which compiles the real keys.c): an all-zero
 * NCA header key and key-area keys, matching the identity AES in shim.c. */
#include <core/nxdt_utils.h>
#include <core/keys.h>

static const u8 g_zero_key[0x20];

const u8 *keysGetNcaHeaderKey(void) { return g_zero_key; }
const u8 *keysGetNcaKeyAreaEncryptionKey(NcaKeyAreaEncryptionKeyIndex i, NcaKeyGeneration g) { (void)i; (void)g; return g_zero_key; }
