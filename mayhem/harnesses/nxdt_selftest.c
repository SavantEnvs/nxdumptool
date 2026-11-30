/*
 * nxdt_selftest: known-answer test for nxdumptool's NCA / Partition FS / RomFS parsers, run by
 * mayhem/test.sh. Builds a small plaintext NCA3 (shim crypto is the identity) holding a PFS0 section
 * with two files and a RomFS section with one file, parses it with the real library and checks entry
 * names, sizes and file contents. `nxdt_selftest --write-seed <file>` writes that NCA (fuzz seed);
 * `--write-content-seed cnmt|nacp|program <file>` writes Meta/Control/Program NCA seeds;
 * `--write-save-seed <file>` writes a small savefile that save_process() parses end to end, with a
 * directory/file table holding /ticket.bin, /ticket_list.bin and /certificate/CA00000003.
 */
#include <core/nxdt_utils.h>
#include <core/nca.h>
#include <core/pfs.h>
#include <core/romfs.h>
#include <core/save.h>
#include "nxdt_shim.h"

#define SEC(x) ((u64)(x) * NCA_FS_SECTOR_SIZE)
static const char g_pfs_a[] = "pfs file A\n";
static const char g_npdm[] = "META-not-really";
static const char g_romfs_txt[] = "Hello, RomFS!\n";

typedef struct { const char *name; const void *data; size_t len; } SeedFile;

#define ALIGN200(x) ALIGN_UP((u64)(x), 0x200)

/* Builds a plaintext NCA3: section 0 = PFS0 holding pfs_files, section 1 = RomFS holding one file. */
static size_t build_nca_ex(u8 *buf, size_t cap, u8 hdr_content_type, const SeedFile *pfs_files, u32 pfs_count, const SeedFile *rom_file)
{
    char names[0x200] = {0};
    u32 names_len = 0, name_off[8];
    u64 data_off[8], data_len = 0;
    for (u32 i = 0; i < pfs_count; i++)
    {
        name_off[i] = names_len; strcpy(names + names_len, pfs_files[i].name); names_len += strlen(pfs_files[i].name) + 1;
        data_off[i] = data_len; data_len += ALIGN_UP(pfs_files[i].len, 0x10);
    }
    names_len = ALIGN_UP(names_len, 0x20);
    u64 pfs_hdr = sizeof(PartitionFileSystemHeader) + pfs_count * sizeof(PartitionFileSystemEntry) + names_len;
    u64 pfs_size = ALIGN200(pfs_hdr + data_len);
    u64 s0_start = 6, s0_end = s0_start + (0x200 + pfs_size) / NCA_FS_SECTOR_SIZE;
    u64 rom_body = 0x100, rom_size = ALIGN200(rom_body + rom_file->len);
    u64 s1_start = s0_end, s1_end = s1_start + (0xA00 + rom_size) / NCA_FS_SECTOR_SIZE;
    size_t total = SEC(s1_end);
    if (cap < total) return 0;
    memset(buf, 0, total);

    NcaHeader *h = (NcaHeader*)buf;
    h->magic = __builtin_bswap32(NCA_NCA3_MAGIC);
    h->content_type = hdr_content_type;
    h->content_size = total;
    h->program_id = 0x0100000000010000ULL;
    h->fs_info[0].start_sector = s0_start; h->fs_info[0].end_sector = s0_end;
    h->fs_info[1].start_sector = s1_start; h->fs_info[1].end_sector = s1_end;

    /* FS section 0: Partition FS, HierarchicalSha256 (zero hash table), no encryption. */
    NcaFsHeader *f0 = (NcaFsHeader*)(buf + sizeof(NcaHeader));
    f0->version = 2; f0->fs_type = NcaFsType_PartitionFs; f0->hash_type = NcaHashType_HierarchicalSha256; f0->encryption_type = NcaEncryptionType_None;
    NcaHierarchicalSha256Data *hd = &f0->hash_data.hierarchical_sha256_data;
    hd->hash_block_size = 0x200; hd->hash_region_count = 2;
    hd->hash_region[0].offset = 0;     hd->hash_region[0].size = 0x20;
    hd->hash_region[1].offset = 0x200; hd->hash_region[1].size = pfs_size;
    u8 *pfs = buf + SEC(s0_start) + 0x200;
    PartitionFileSystemHeader *ph = (PartitionFileSystemHeader*)pfs;
    ph->magic = __builtin_bswap32(PFS0_MAGIC); ph->entry_count = pfs_count; ph->name_table_size = names_len;
    PartitionFileSystemEntry *pe = (PartitionFileSystemEntry*)(pfs + sizeof(*ph));
    memcpy(pfs + sizeof(*ph) + pfs_count * sizeof(*pe), names, names_len);
    for (u32 i = 0; i < pfs_count; i++)
    {
        pe[i].offset = data_off[i]; pe[i].size = pfs_files[i].len; pe[i].name_offset = name_off[i];
        memcpy(pfs + pfs_hdr + data_off[i], pfs_files[i].data, pfs_files[i].len);
    }

    /* FS section 1: RomFS, HierarchicalIntegrity (zero hash levels), no encryption. */
    NcaFsHeader *f1 = f0 + 1;
    f1->version = 2; f1->fs_type = NcaFsType_RomFs; f1->hash_type = NcaHashType_HierarchicalIntegrity; f1->encryption_type = NcaEncryptionType_None;
    NcaIntegrityMetaInfo *iv = &f1->hash_data.integrity_meta_info;
    iv->magic = __builtin_bswap32(NCA_IVFC_MAGIC); iv->version = 0x20000; iv->master_hash_size = SHA256_HASH_SIZE;
    iv->info_level_hash.max_level_count = NCA_IVFC_MAX_LEVEL_COUNT;
    for (u32 i = 0; i < NCA_IVFC_LEVEL_COUNT; i++)
    {
        iv->info_level_hash.level_information[i].offset = i * 0x200;
        iv->info_level_hash.level_information[i].size = (i == NCA_IVFC_LEVEL_COUNT - 1) ? rom_size : 0x200;
        iv->info_level_hash.level_information[i].block_order = 9;
    }
    u8 *rf = buf + SEC(s1_start) + 0xA00;
    u32 nlen = strlen(rom_file->name);
    RomFileSystemInformation *ri = (RomFileSystemInformation*)rf;
    ri->header_size = ROMFS_HEADER_SIZE;
    ri->directory_bucket_offset = 0x50; ri->directory_bucket_size = 4;
    ri->directory_entry_offset = 0x54;  ri->directory_entry_size = 0x18;
    ri->file_bucket_offset = 0x6C;      ri->file_bucket_size = 4;
    ri->file_entry_offset = 0x70;       ri->file_entry_size = sizeof(RomFileSystemFileEntry) + ALIGN_UP(nlen, 4);
    ri->body_offset = rom_body;
    *(u32*)(rf + 0x50) = 0; *(u32*)(rf + 0x6C) = 0;
    RomFileSystemDirectoryEntry *rd = (RomFileSystemDirectoryEntry*)(rf + 0x54);
    rd->parent_offset = 0; rd->next_offset = ROMFS_VOID_ENTRY; rd->directory_offset = ROMFS_VOID_ENTRY; rd->file_offset = 0; rd->bucket_offset = ROMFS_VOID_ENTRY; rd->name_length = 0;
    RomFileSystemFileEntry *fe = (RomFileSystemFileEntry*)(rf + 0x70);
    fe->parent_offset = 0; fe->next_offset = ROMFS_VOID_ENTRY; fe->offset = 0; fe->size = rom_file->len; fe->bucket_offset = ROMFS_VOID_ENTRY; fe->name_length = nlen;
    memcpy(fe->name, rom_file->name, nlen);
    memcpy(rf + rom_body, rom_file->data, rom_file->len);
    return total;
}

static size_t build_nca(u8 *buf, size_t cap)
{
    const SeedFile pf[2] = { { "a.txt", g_pfs_a, sizeof(g_pfs_a) - 1 }, { "main.npdm", g_npdm, sizeof(g_npdm) - 1 } };
    const SeedFile rf = { "hello.txt", g_romfs_txt, sizeof(g_romfs_txt) - 1 };
    return build_nca_ex(buf, cap, NcaContentType_Program, pf, 2, &rf);
}

/* Seeds for the content-type targets: kind = cnmt | nacp | program. */
static size_t build_content_seed(const char *kind, u8 *buf, size_t cap)
{
    static u8 blob[0x4000];
    const SeedFile none = { "hello.txt", g_romfs_txt, sizeof(g_romfs_txt) - 1 };
    memset(blob, 0, sizeof(blob));
    if (!strcmp(kind, "cnmt"))
    {
        /* ContentMetaPackagedHeader + ApplicationMetaExtendedHeader + one PackagedContentInfo + digest. */
        u64 tid = 0x0100000000010000ULL; memcpy(blob, &tid, 8);
        blob[0x0C] = NcmContentMetaType_Application;
        blob[0x0E] = 0x10; /* extended header size */
        blob[0x10] = 1;    /* content count */
        u64 patch_id = 0x0100000000010800ULL; memcpy(blob + 0x20, &patch_id, 8);
        blob[0x30 + 0x20 + 0x10 + 6] = NcmContentType_Program;
        blob[0x30 + 0x20 + 0x10] = 0; blob[0x30 + 0x20 + 0x10 + 1] = 0x10; /* size 0x1000 */
        const SeedFile pf[1] = { { "Application_0100000000010000.cnmt", blob, 0x30 + 0x38 + 0x20 } };
        return build_nca_ex(buf, cap, NcaContentType_Meta, pf, 1, &none);
    }
    if (!strcmp(kind, "nacp"))
    {
        /* control.nacp: English title/author, display version, supported language English. */
        strcpy((char*)blob, "Seed Title"); strcpy((char*)blob + 0x200, "Seed Author");
        blob[0x302C] = 1; strcpy((char*)blob + 0x3060, "1.0.0");
        const SeedFile pf[1] = { { "dummy", g_pfs_a, sizeof(g_pfs_a) - 1 } };
        const SeedFile rf = { "control.nacp", blob, 0x4000 };
        return build_nca_ex(buf, cap, NcaContentType_Control, pf, 1, &rf);
    }
    /* program: ExeFS with main.npdm (META header) and a "main" NSO header. */
    memcpy(blob, "META", 4);
    memcpy(blob + 0x1000, "NSO0", 4);
    const SeedFile pf[2] = { { "main.npdm", blob, 0x80 }, { "main", blob + 0x1000, 0x100 } };
    return build_nca_ex(buf, cap, NcaContentType_Program, pf, 2, &none);
}

static int g_pass, g_fail;
#define CHECK(name, cond) do { if (cond) { g_pass++; printf("PASS %s\n", name); } else { g_fail++; printf("FAIL %s\n", name); } } while (0)

/*
 * Savefile seed (0x20000 bytes, header A at 0). Shim hashes are all zero, so the zeroed header hash and
 * CMAC match. Layout (identity maps everywhere):
 *   file 0x8000: main remap entry {v 0, p 0, 0x10000} -> data remap v = file 0x10000 + v
 *   file 0x8020: meta remap entry {v 0, p 0, 0x4000}  -> meta v = duplex data_a = data remap 0x1000 + v
 *   file 0x8100: IVFC master hash (non-zero, so the data is read rather than treated as zeroed)
 *   meta 0x0000: journal map (4 blocks, identity); 0x200/0x400/0x600: IVFC L1/L2/L3 (non-zero hashes);
 *   meta 0x1000: FAT (blocks 0..4 are single-block lists)
 *   journal (data remap 0x9000, 0x1000 blocks) = core IVFC data level: FS blocks of 0x200 bytes:
 *     block 0 directory table, block 1 file table, blocks 2..4 file data.
 */
static void put_fs_entry(u8 *tbl, u32 idx, u32 parent, const char *name, u32 start_block, u64 len, u32 next)
{
    save_fs_list_entry_t *e = (save_fs_list_entry_t*)(tbl + idx * SAVE_FS_LIST_ENTRY_SIZE);
    e->parent = parent;
    if (name) strcpy(e->name, name);
    e->value.save_file_info.start_block = start_block;
    e->value.save_file_info.length = len;
    e->next = next;
}

static void write_save_seed(u8 *img)
{
    save_header_t *sh = (save_header_t*)img;
    sh->layout.magic = MAGIC_DISF; sh->duplex_header.magic = MAGIC_DPFS; sh->data_ivfc_header.magic = MAGIC_IVFC;
    sh->journal_header.magic = MAGIC_JNGL; sh->save_header.magic = MAGIC_SAVE;
    sh->main_remap_header.magic = MAGIC_RMAP; sh->meta_remap_header.magic = MAGIC_RMAP;
    sh->fat_ivfc_header.magic = MAGIC_IVFC;
    sh->layout.version = 0x50000;

    /* Remap storages: one entry, one segment each. */
    sh->main_remap_header.map_entry_count = sh->main_remap_header.map_segment_count = 1;
    sh->main_remap_header.segment_bits = 1;
    sh->meta_remap_header = sh->main_remap_header;
    sh->meta_remap_header.magic = MAGIC_RMAP;
    sh->layout.file_map_entry_offset = 0x8000; sh->layout.file_map_entry_size = 0x20;
    sh->layout.meta_map_entry_offset = 0x8020; sh->layout.meta_map_entry_size = 0x20;
    sh->layout.file_map_data_offset = 0x10000; sh->layout.file_map_data_size = 0x10000;
    u64 *ent = (u64*)(img + 0x8000); ent[0] = 0; ent[1] = 0; ent[2] = 0x10000;
    ent = (u64*)(img + 0x8020); ent[0] = 0; ent[1] = 0; ent[2] = 0x4000;

    /* Duplex: master bitmap (32 bits, zero) in the header, L1 0x40 bytes, data 0x4000 bytes; all bits 0 = copy A. */
    sh->layout.duplex_master_offset_a = sh->layout.duplex_master_offset_b = 0x3000;
    sh->layout.duplex_master_size = 32;
    sh->layout.duplex_l1_offset_a = 0; sh->layout.duplex_l1_offset_b = 0x40; sh->layout.duplex_l1_size = 0x40;
    sh->layout.duplex_data_offset_a = 0x1000; sh->layout.duplex_data_offset_b = 0x5000; sh->layout.duplex_data_size = 0x4000;
    sh->duplex_header.layers[0].block_size_power = 6;
    sh->duplex_header.layers[1].length = 0x40; sh->duplex_header.layers[1].block_size_power = 6;
    sh->duplex_header.layers[2].length = 0x4000; sh->duplex_header.layers[2].block_size_power = 14;
    u8 *meta = img + 0x10000 + 0x1000;

    /* Journal: 4 blocks of 0x1000 at data remap 0x9000, identity block map at meta 0. */
    sh->layout.journal_data_offset = 0x9000;
    sh->layout.journal_map_table_offset = 0; sh->layout.journal_map_table_size = 0x20;
    sh->journal_header.block_size = 0x1000; sh->journal_header.total_size = 0x5000; sh->journal_header.journal_size = 0x1000;
    sh->map_header.main_data_block_count = 4;
    for (u32 i = 0; i < 4; i++) ((u32*)meta)[i * 2] = i;

    /* Core data IVFC: master hash in the file, L1..L3 in meta, data level = journal. */
    sh->layout.ivfc_master_hash_offset_a = sh->layout.ivfc_master_hash_offset_b = 0x8100; sh->layout.ivfc_master_hash_size = 0x20;
    memset(img + 0x8100, 0x01, 0x20);
    const u64 lvl[4][2] = { { 0x200, 0x200 }, { 0x400, 0x200 }, { 0x600, 0x400 }, { 0, 0x4000 } };
    for (u32 i = 0; i < 4; i++)
    {
        sh->data_ivfc_header.level_headers[i].logical_offset = lvl[i][0];
        sh->data_ivfc_header.level_headers[i].hash_data_size = lvl[i][1];
        sh->data_ivfc_header.level_headers[i].block_size = 9;
    }
    sh->data_ivfc_header.num_levels = 5; sh->data_ivfc_header.master_hash_size = 0x20;
    memset(meta + 0x200, 0x01, 0x800);

    /* FAT (version >= 5: FAT IVFC, data level in meta at 0x1000). */
    sh->layout.fat_offset = 0x1000; sh->layout.fat_size = 0x200;
    sh->layout.fat_ivfc_master_hash_a = sh->layout.fat_ivfc_master_hash_b = 0x8100;
    const u64 flvl[3][2] = { { 0x200, 0x200 }, { 0x400, 0x200 }, { 0x1000, 0x200 } };
    for (u32 i = 0; i < 3; i++)
    {
        sh->fat_ivfc_header.level_headers[i].logical_offset = flvl[i][0];
        sh->fat_ivfc_header.level_headers[i].hash_data_size = flvl[i][1];
        sh->fat_ivfc_header.level_headers[i].block_size = 9;
    }
    sh->fat_ivfc_header.num_levels = 4; sh->fat_ivfc_header.master_hash_size = 0x20;
    u32 *fat = (u32*)(meta + 0x1000);
    for (u32 b = 0; b < 5; b++) { fat[(b + 1) * 2] = 0x80000000; fat[(b + 1) * 2 + 1] = 0; }

    sh->save_header.block_count = 32; sh->save_header.block_size = 0x200;
    sh->fat_header.block_size = 0x200; sh->fat_header.allocation_table_block_count = 8;
    sh->fat_header.data_block_count = 32; sh->fat_header.directory_table_block = 0; sh->fat_header.file_table_block = 1;

    /* Hierarchical file table. Capacity is the u32 at offset 4 of each table; index 1 heads the used list. */
    u8 *fs = img + 0x10000 + 0x9000;
    u8 *dirs = fs, *files = fs + 0x200;
    ((u32*)dirs)[1] = 4;
    put_fs_entry(dirs, 1, 0, NULL, 0, 0, 2);
    put_fs_entry(dirs, 2, 0, "", 0, 0, 3);                 /* root ("" under 0) */
    put_fs_entry(dirs, 3, 2, "certificate", 0, 0, 0);
    ((u32*)files)[1] = 5;
    put_fs_entry(files, 1, 0, NULL, 0, 0, 2);
    put_fs_entry(files, 2, 2, "ticket.bin", 2, 0x100, 3);
    put_fs_entry(files, 3, 3, "CA00000003", 3, 0x200, 4);
    put_fs_entry(files, 4, 2, "ticket_list.bin", 4, 0x200, 0);
    memset(fs + 0x400, 'T', 0x100);
    memset(fs + 0x600, 'C', 0x200);
    memset(fs + 0x800, 'L', 0x200);
}

int main(int argc, char **argv)
{
    static u8 nca_buf[0x10000];
    if (argc == 4 && !strcmp(argv[1], "--write-content-seed"))
    {
        size_t m = build_content_seed(argv[2], nca_buf, sizeof(nca_buf));
        FILE *f = fopen(argv[3], "wb");
        if (!m || !f || fwrite(nca_buf, 1, m, f) != m) return 1;
        fclose(f);
        return 0;
    }
    size_t n = build_nca(nca_buf, sizeof(nca_buf));
    if (argc == 3 && !strcmp(argv[1], "--write-seed"))
    {
        FILE *f = fopen(argv[2], "wb");
        if (!f || fwrite(nca_buf, 1, n, f) != n) return 1;
        fclose(f);
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--write-save-seed"))
    {
        /* A small but complete savefile that save_process() parses end to end (see write_save_seed). */
        static u8 img[0x20000];
        write_save_seed(img);
        FILE *f = fopen(argv[2], "wb");
        if (!f || fwrite(img, 1, sizeof(img), f) != sizeof(img)) return 1;
        fclose(f);
        return 0;
    }
    if (!ncaAllocateCryptoBuffer()) { puts("FAIL crypto buffer"); return 1; }
    shim_set_content(0, nca_buf, n);

    NcaContext *nca = calloc(1, sizeof(NcaContext));
    NcmContentMetaKey key = { .id = 0x0100000000010000ULL, .version = 0, .type = NcmContentMetaType_Application };
    NcmContentInfo info = {0};
    info.content_type = NcmContentType_Program;
    ncmU64ToContentInfoSize(n, &info);
    bool ok = ncaInitializeContext(nca, NcmStorageId_SdCard, HashFileSystemPartitionType_None, &key, &info, NULL);
    CHECK("nca_init", ok);
    CHECK("nca_version", ok && nca->format_version == NcaVersion_Nca3);
    CHECK("nca_content_id_str", !strcmp(nca->content_id_str, "00000000000000000000000000000000"));
    CHECK("fs0_is_pfs", ok && nca->fs_ctx[0].enabled && nca->fs_ctx[0].section_type == NcaFsSectionType_PartitionFs);
    CHECK("fs1_is_romfs", ok && nca->fs_ctx[1].enabled && nca->fs_ctx[1].section_type == NcaFsSectionType_RomFs);
    CHECK("fs2_disabled", !nca->fs_ctx[2].enabled);

    PartitionFileSystemContext pfs = {0};
    char buf[64] = {0};
    bool pok = ok && pfsInitializeContext(&pfs, &nca->fs_ctx[0]);
    CHECK("pfs_init", pok);
    CHECK("pfs_entry_count", pok && pfsGetEntryCount(&pfs) == 2);
    CHECK("pfs_entry0_name", pok && pfsGetEntryNameByIndex(&pfs, 0) && !strcmp(pfsGetEntryNameByIndex(&pfs, 0), "a.txt"));
    u32 idx = 99;
    CHECK("pfs_lookup_npdm", pok && pfsGetEntryIndexByName(&pfs, "main.npdm", &idx) && idx == 1);
    CHECK("pfs_exefs_by_npdm_magic", pok && pfs.is_exefs);
    const PartitionFileSystemEntry *pe = pok ? pfsGetEntryByName(&pfs, "a.txt") : NULL;
    CHECK("pfs_read_a", pe && pfsReadEntryData(&pfs, pe, buf, pe->size, 0) && !memcmp(buf, g_pfs_a, sizeof(g_pfs_a) - 1));
    u64 total = 0;
    CHECK("pfs_total_size", pok && pfsGetTotalDataSize(&pfs, &total) && total == (sizeof(g_pfs_a) - 1) + (sizeof(g_npdm) - 1));
    pfsFreeContext(&pfs);

    RomFileSystemContext romfs = {0};
    bool rok = ok && romfsInitializeContext(&romfs, &nca->fs_ctx[1], NULL);
    CHECK("romfs_init", rok);
    const RomFileSystemFileEntry *fe = rok ? romfsGetFileEntryByOffset(&romfs, 0) : NULL;
    char path[FS_MAX_PATH] = {0};
    CHECK("romfs_path", fe && romfsGeneratePathFromFileEntry(&romfs, fe, path, sizeof(path), RomFileSystemPathIllegalCharReplaceType_None) && !strcmp(path, "/hello.txt"));
    memset(buf, 0, sizeof(buf));
    CHECK("romfs_read", fe && romfsReadFileEntryData(&romfs, fe, buf, fe->size, 0) && !strcmp(buf, g_romfs_txt));
    CHECK("romfs_total_size", rok && romfsGetTotalDataSize(&romfs, false, &total) && total == sizeof(g_romfs_txt) - 1);
    CHECK("romfs_missing_path", rok && romfsGetFileEntryByPath(&romfs, "/nope.bin") == NULL);
    romfsFreeContext(&romfs);
    free(nca);

    printf("selftest: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
