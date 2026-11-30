/*
 * fuzz_nca: an NCA content file, parsed the way nxdumptool's dump paths do (see
 * code_templates/nxdt_rw_poc.c): ncaInitializeContext() validates the NCA header, the four FS section
 * headers and their hash layers; every enabled section is then mounted as a Partition FS
 * (pfsInitializeContext) or RomFS (romfsInitializeContext), its entries are walked and their data
 * read through nca_storage.c / ncaReadFsSection().
 *
 * fuzz_bktr (same file, NXDT_FUZZ_BKTR): input = u32 LE base length + base NCA + patch (update) NCA.
 * Patch RomFS sections are mounted over the base RomFS, which reaches bktr.c (Indirect, AesCtrEx,
 * Compressed and Sparse bucket-tree storages).
 */
#include <core/nxdt_utils.h>
#include <core/nca.h>
#include <core/pfs.h>
#include <core/romfs.h>
#include "nxdt_shim.h"

#define MAX_READ 0x20000

static u8 *g_read_buf;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    /* One-time allocation of nca.c's global crypto scratch buffer (upstream does this at startup). */
    if (!ncaAllocateCryptoBuffer()) abort();
    g_read_buf = malloc(MAX_READ);
    if (!g_read_buf) abort();
    return 0;
}

static void walk_pfs(NcaFsSectionContext *fs)
{
    PartitionFileSystemContext pfs = {0};
    if (!pfsInitializeContext(&pfs, fs)) return;
    u64 total = 0;
    pfsGetTotalDataSize(&pfs, &total);
    u32 count = pfsGetEntryCount(&pfs);
    for (u32 i = 0; i < count; i++)
    {
        const PartitionFileSystemEntry *e = pfsGetEntryByIndex(&pfs, i);
        if (!e) break;
        const char *name = pfsGetEntryName(&pfs, e);
        u32 idx = 0;
        if (name) pfsGetEntryIndexByName(&pfs, name, &idx);
        u64 sz = e->size < MAX_READ ? e->size : MAX_READ;
        if (sz) pfsReadEntryData(&pfs, e, g_read_buf, sz, 0);
    }
    pfsFreeContext(&pfs);
}

static void walk_romfs(NcaFsSectionContext *base, NcaFsSectionContext *patch)
{
    RomFileSystemContext romfs = {0};
    char path[FS_MAX_PATH];
    if (!romfsInitializeContext(&romfs, base, patch)) return;

    u64 total = 0;
    romfsGetTotalDataSize(&romfs, false, &total);
    romfsGetTotalDataSize(&romfs, true, &total);

    u64 off = 0;
    for (u32 n = 0; n < 0x1000; n++)
    {
        const RomFileSystemDirectoryEntry *d = romfsGetDirectoryEntryByOffset(&romfs, off);
        if (!d) break;
        romfsGetDirectoryDataSize(&romfs, d, &total);
        if (romfsGeneratePathFromDirectoryEntry(&romfs, d, path, sizeof(path), RomFileSystemPathIllegalCharReplaceType_IllegalFsChars))
            romfsGetDirectoryEntryByPath(&romfs, path);
        off += ALIGN_UP(sizeof(RomFileSystemDirectoryEntry) + d->name_length, ROMFS_TABLE_ENTRY_ALIGNMENT);
    }

    off = 0;
    for (u32 n = 0; n < 0x1000; n++)
    {
        const RomFileSystemFileEntry *f = romfsGetFileEntryByOffset(&romfs, off);
        if (!f) break;
        if (romfsGeneratePathFromFileEntry(&romfs, f, path, sizeof(path), RomFileSystemPathIllegalCharReplaceType_None))
            romfsGetFileEntryByPath(&romfs, path);
        bool updated = false;
        if (romfs.is_patch) romfsIsFileEntryUpdated(&romfs, f, &updated);
        u64 sz = f->size < MAX_READ ? f->size : MAX_READ;
        if (sz) romfsReadFileEntryData(&romfs, f, g_read_buf, sz, 0);
        off += ALIGN_UP(sizeof(RomFileSystemFileEntry) + f->name_length, ROMFS_TABLE_ENTRY_ALIGNMENT);
    }
    romfsFreeContext(&romfs);
}

static bool init_nca(NcaContext *nca, u8 idx, u64 size, u8 meta_type)
{
    NcmContentMetaKey key = { .id = 0x0100000000010000ULL, .version = 0, .type = meta_type };
    NcmContentInfo info = {0};
    info.content_id.c[0] = idx;
    info.content_type = NcmContentType_Program;
    ncmU64ToContentInfoSize(size, &info);
    return ncaInitializeContext(nca, NcmStorageId_SdCard, HashFileSystemPartitionType_None, &key, &info, NULL);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    NcaContext *base = calloc(1, sizeof(NcaContext));
    if (!base) return 0;

#ifdef NXDT_FUZZ_BKTR
    if (size < 4) { free(base); return -1; }
    u32 base_len = (u32)data[0] | ((u32)data[1] << 8) | ((u32)data[2] << 16) | ((u32)data[3] << 24);
    data += 4; size -= 4;
    if (base_len > size) { free(base); return -1; }
    NcaContext *patch = calloc(1, sizeof(NcaContext));
    if (!patch) { free(base); return 0; }
    shim_set_content(0, data, base_len);
    shim_set_content(1, data + base_len, size - base_len);
    bool have_base = init_nca(base, 0, base_len, NcmContentMetaType_Application);
    if (init_nca(patch, 1, size - base_len, NcmContentMetaType_Patch))
    {
        for (int i = 0; i < NCA_FS_HEADER_COUNT; i++)
        {
            NcaFsSectionContext *pfs = &patch->fs_ctx[i];
            if (!pfs->enabled || pfs->section_type != NcaFsSectionType_PatchRomFs) continue;
            NcaFsSectionContext *bfs = NULL;
            for (int j = 0; have_base && j < NCA_FS_HEADER_COUNT; j++)
                if (base->fs_ctx[j].enabled && base->fs_ctx[j].section_type == NcaFsSectionType_RomFs) { bfs = &base->fs_ctx[j]; break; }
            walk_romfs(bfs, pfs);
            if (bfs) walk_romfs(NULL, pfs);
        }
    }
    free(patch);
#else
    shim_set_content(0, data, size);
    shim_set_content(1, NULL, 0);
    if (init_nca(base, 0, size, NcmContentMetaType_Application))
    {
        for (int i = 0; i < NCA_FS_HEADER_COUNT; i++)
        {
            NcaFsSectionContext *fs = &base->fs_ctx[i];
            if (!fs->enabled) continue;
            if (fs->section_type == NcaFsSectionType_PartitionFs) walk_pfs(fs);
            else if (fs->section_type == NcaFsSectionType_RomFs || fs->section_type == NcaFsSectionType_Nca0RomFs) walk_romfs(fs, NULL);
        }
    }
#endif
    free(base);
    return 0;
}
