/*
 * fuzz_save: a Horizon savefile (e.g. the ES system saves 80000000000000e1/e2 that tik.c reads
 * ticket.bin / ticket_list.bin from). save_open_savefile() parses the whole container: DISF header,
 * duplex/remap/journal/IVFC layers and the hierarchical file table; we then look files up by path and
 * read their allocation-table storage, as tik.c and cert.c do.
 *
 * save.c reads the savefile only through the FILE* it gets from fopen(path, "rb") in
 * save_open_savefile(). save.c is compiled into this translation unit with fopen redirected to an
 * in-memory stream over the fuzz input (fmemopen), so no file is written. save.c keeps no
 * file-scope mutable state, so nothing needs resetting between inputs.
 */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

static const uint8_t *g_save_data;
static size_t g_save_size;

static FILE *nxdt_fuzz_fopen(const char *path, const char *mode)
{
    (void)path; (void)mode;
    if (!g_save_size) return NULL;
    return fmemopen((void*)g_save_data, g_save_size, "rb");
}

#define fopen nxdt_fuzz_fopen
#include "../../source/core/save.c"
#undef fopen

static const char *const g_paths[] = { "/ticket.bin", "/ticket_list.bin", "/certificate/CA00000003", "/" };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    g_save_data = data;
    g_save_size = size;

    save_ctx_t *ctx = save_open_savefile("/ticket.sav", 0);
    if (ctx)
    {
        static u8 buf[0x4000];
        for (size_t i = 0; i < sizeof(g_paths) / sizeof(g_paths[0]); i++)
        {
            allocation_table_storage_ctx_t st = {0};
            u64 sz = 0;
            if (!save_get_fat_storage_from_file_entry_by_path(ctx, g_paths[i], &st, &sz)) continue;
            u64 n = sz < sizeof(buf) ? sz : sizeof(buf);
            if (n) save_allocation_table_storage_read(&st, buf, 0, n);
        }
        save_close_savefile(&ctx);
    }
    return 0;
}
