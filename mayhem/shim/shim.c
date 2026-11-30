/*
 * Host stand-ins for the libnx / Horizon pieces nxdumptool's core links against.
 *
 * - Content storage reads (ncm) are served from the fuzz input.
 * - AES is the identity transform and SHA-256/SHA3-256/HMAC/CMAC return all-zero digests, so the
 *   parsers past the NCA/savefile crypto and hash-validation layers are reachable: an input that
 *   stores zero hashes passes the checks, exactly as a correctly encrypted+hashed file would on a
 *   console with the right keys.
 * - Logging is a no-op; small nxdt_utils.c helpers (that file needs the Switch devoptab) are
 *   re-implemented with the same contract.
 */
#include <core/nxdt_utils.h>
#include <core/nca.h>
#include <core/gamecard.h>
#include <core/tik.h>
#include <core/rsa.h>
#include <core/title.h>
#include <core/keys.h>
#include <core/hfs.h>
#include "nxdt_shim.h"

static const uint8_t *g_content[2];
static size_t g_content_size[2];
static NcmContentStorage g_ncm_storage;

void shim_set_content(unsigned idx, const uint8_t *data, size_t size)
{
    if (idx < 2) { g_content[idx] = data; g_content_size[idx] = size; }
}

Result ncmContentStorageReadContentIdFile(NcmContentStorage *cs, void *out_data, size_t out_data_size, const NcmContentId *content_id, s64 offset)
{
    (void)cs;
    unsigned idx = content_id->c[0];
    if (idx >= 2 || !g_content[idx] || offset < 0 || (u64)offset > g_content_size[idx] || out_data_size > g_content_size[idx] - (u64)offset) return MAKERESULT(Module_Libnx, LibnxError_IoError);
    memcpy(out_data, g_content[idx] + offset, out_data_size);
    return 0;
}

NcmContentStorage *titleGetNcmStorageByStorageId(u8 storage_id) { (void)storage_id; return &g_ncm_storage; }
const char *titleGetNcmStorageIdName(u8 storage_id) { (void)storage_id; return "storage"; }
const char *titleGetNcmContentTypeName(u8 content_type) { (void)content_type; return "type"; }
const char *titleGetNcmContentMetaTypeName(u8 content_meta_type) { (void)content_meta_type; return "meta"; }
const char *hfsGetPartitionNameString(HashFileSystemPartitionType t) { (void)t; return "hfs"; }
bool gamecardReadStorage(void *out, u64 read_size, u64 offset) { (void)out; (void)read_size; (void)offset; return false; }
bool gamecardGetHashFileSystemEntryInfoByName(HashFileSystemPartitionType t, const char *n, u64 *o, u64 *s) { (void)t; (void)n; (void)o; (void)s; return false; }
bool tikRetrieveTicketByRightsId(Ticket *dst, const FsRightsId *id, NcaKeyGeneration kg, bool gc) { (void)dst; (void)id; (void)kg; (void)gc; return false; }
bool rsa2048VerifySha256BasedPssSignature(const void *d, size_t ds, const void *s, const void *m, const void *e, size_t es) { (void)d; (void)ds; (void)s; (void)m; (void)e; (void)es; return false; }
bool utilsIsDevelopmentUnit(void) { return false; }

/* Crypto: identity / zero digests (see header comment). */
void aes128ContextCreate(Aes128Context *out, const void *key, bool enc) { (void)key; (void)enc; memset(out, 0, sizeof(*out)); }
void aes128EncryptBlock(const Aes128Context *ctx, void *dst, const void *src) { (void)ctx; memmove(dst, src, AES_BLOCK_SIZE); }
void aes128DecryptBlock(const Aes128Context *ctx, void *dst, const void *src) { (void)ctx; memmove(dst, src, AES_BLOCK_SIZE); }
void aes128CtrContextCreate(Aes128CtrContext *out, const void *key, const void *ctr) { (void)key; (void)ctr; memset(out, 0, sizeof(*out)); }
void aes128CtrContextResetCtr(Aes128CtrContext *ctx, const void *ctr) { (void)ctx; (void)ctr; }
void aes128CtrCrypt(Aes128CtrContext *ctx, void *dst, const void *src, size_t size) { (void)ctx; memmove(dst, src, size); }
void aes128XtsContextCreate(Aes128XtsContext *out, const void *k0, const void *k1, bool enc) { (void)k0; (void)k1; (void)enc; memset(out, 0, sizeof(*out)); }
void aes128XtsContextResetTweak(Aes128XtsContext *ctx, const void *tweak) { (void)ctx; (void)tweak; }
void aes128XtsContextResetSector(Aes128XtsContext *ctx, uint64_t sector, bool n) { (void)ctx; (void)sector; (void)n; }
size_t aes128XtsEncrypt(Aes128XtsContext *ctx, void *dst, const void *src, size_t size) { (void)ctx; memmove(dst, src, size); return size; }
size_t aes128XtsDecrypt(Aes128XtsContext *ctx, void *dst, const void *src, size_t size) { (void)ctx; memmove(dst, src, size); return size; }
void sha256CalculateHash(void *dst, const void *src, size_t size) { (void)src; (void)size; memset(dst, 0, SHA256_HASH_SIZE); }
void sha3256CalculateHash(void *dst, const void *src, size_t size) { (void)src; (void)size; memset(dst, 0, 0x20); }
void hmacSha256CalculateMac(void *dst, const void *key, size_t ks, const void *src, size_t size) { (void)key; (void)ks; (void)src; (void)size; memset(dst, 0, SHA256_HASH_SIZE); }
void cmacAes128CalculateMac(void *dst, const void *key, const void *src, size_t size) { (void)key; (void)src; (void)size; memset(dst, 0, 0x10); }

/* Single-threaded harnesses: a mutex is a flag. */
void mutexLock(Mutex *m) { *m = 1; }
void mutexUnlock(Mutex *m) { *m = 0; }
bool mutexIsLockedByCurrentThread(const Mutex *m) { return *m != 0; }

/* Logging: no-op. */
void logWriteFormattedStringToLogFile(u8 level, const char *f, int line, const char *fn, const char *fmt, ...) { (void)level; (void)f; (void)line; (void)fn; (void)fmt; }
void logWriteBinaryDataToLogFile(const void *d, size_t ds, u8 level, const char *f, int line, const char *fn, const char *fmt, ...) { (void)d; (void)ds; (void)level; (void)f; (void)line; (void)fn; (void)fmt; }

/* nxdt_utils.c helpers, same contract as upstream. */
void utilsGenerateHexString(char *dst, size_t dst_size, const void *src, size_t src_size, bool uppercase)
{
    static const char lo[] = "0123456789abcdef", up[] = "0123456789ABCDEF";
    const char *t = uppercase ? up : lo;
    const u8 *s = src;
    if (!dst || dst_size < (src_size * 2 + 1) || !src || !src_size) return;
    for (size_t i = 0; i < src_size; i++) { dst[i * 2] = t[s[i] >> 4]; dst[i * 2 + 1] = t[s[i] & 0xF]; }
    dst[src_size * 2] = '\0';
}

bool utilsParseHexString(void *dst, size_t dst_size, const char *src, size_t src_size)
{
    if (!dst || !dst_size || !src || (!src_size && !(src_size = strlen(src))) || (src_size % 2) != 0 || (src_size / 2) > dst_size) return false;
    u8 *d = dst;
    memset(d, 0, dst_size);
    for (size_t i = 0; i < src_size; i++) {
        char c = src[i]; u8 v;
        if (c >= '0' && c <= '9') v = c - '0'; else if (c >= 'a' && c <= 'f') v = c - 'a' + 10; else if (c >= 'A' && c <= 'F') v = c - 'A' + 10; else return false;
        d[i / 2] |= (i % 2) ? v : (u8)(v << 4);
    }
    return true;
}

void utilsGenerateFormattedSizeString(double size, char *dst, size_t dst_size)
{
    if (dst && dst_size) snprintf(dst, dst_size, "%.2F B", size);
}

void utilsReplaceIllegalCharacters(char *str, bool ascii_only)
{
    if (!str) return;
    for (u8 *p = (u8*)str; *p; p++) {
        if (strchr("\\/:*?\"<>|", *p) || *p < 0x20 || (ascii_only && *p >= 0x7F)) *p = '_';
    }
}

bool utilsAppendFormattedStringToBuffer(char **dst, size_t *dst_size, const char *fmt, ...)
{
    if (!dst || !dst_size || !fmt || !*fmt) return false;
    char *cur = *dst;
    size_t cur_size = *dst_size, cur_len = cur ? strlen(cur) : 0;
    if (cur_size && cur_len >= cur_size) return false;
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(NULL, 0, fmt, args);
    va_end(args);
    if (n <= 0) return false;
    size_t need = (size_t)n + 1;
    if (!cur || !cur_size || need > cur_size - cur_len)
    {
        size_t new_size = cur_len + need;
        char *tmp = realloc(cur, new_size);
        if (!tmp) return false;
        if (!cur) tmp[0] = '\0';
        cur = tmp; cur_size = new_size;
        *dst = cur; *dst_size = cur_size;
    }
    va_start(args, fmt);
    vsnprintf(cur + cur_len, cur_size - cur_len, fmt, args);
    va_end(args);
    return true;
}
