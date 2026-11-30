/*
 * fuzz_cnmt / fuzz_nacp / fuzz_program_info: the content-type parsers nxdumptool runs on an NCA
 * when it generates NSP metadata (code_templates/xml_generator.c). The input is a Meta, Control or
 * Program NCA; after ncaInitializeContext():
 *   NXDT_FUZZ_CNMT:         cnmtInitializeContext() (packaged content meta, extended header/data,
 *                           content info tables) + cnmtGenerateAuthoringToolXml().
 *   NXDT_FUZZ_NACP:         nacpInitializeContext() (control.nacp + icons from the RomFS) +
 *                           nacpGenerateAuthoringToolXml() + nacpGenerateNcaPatch().
 *   NXDT_FUZZ_PROGRAM_INFO: programInfoInitializeContext() (ExeFS: main.npdm via npdm.c, NSOs via
 *                           nso.c incl. LZ4 segments) + programInfoGenerateAuthoringToolXml().
 */
#include <core/nxdt_utils.h>
#include <core/nca.h>
#include <core/cnmt.h>
#include <core/nacp.h>
#include <core/program_info.h>
#include "nxdt_shim.h"

#if defined(NXDT_FUZZ_CNMT)
#define CONTENT_TYPE NcmContentType_Meta
#elif defined(NXDT_FUZZ_NACP)
#define CONTENT_TYPE NcmContentType_Control
#else
#define CONTENT_TYPE NcmContentType_Program
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    if (!ncaAllocateCryptoBuffer()) abort();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    NcaContext *nca = calloc(1, sizeof(NcaContext));
    if (!nca) return 0;
    shim_set_content(0, data, size);
    shim_set_content(1, NULL, 0);

    NcmContentMetaKey key = { .id = 0x0100000000010000ULL, .version = 0x10000, .type = NcmContentMetaType_Application };
    NcmContentInfo info = {0};
    info.content_type = CONTENT_TYPE;
    ncmU64ToContentInfoSize(size, &info);
    if (ncaInitializeContext(nca, NcmStorageId_SdCard, HashFileSystemPartitionType_None, &key, &info, NULL))
    {
#if defined(NXDT_FUZZ_CNMT)
        ContentMetaContext cnmt = {0};
        if (cnmtInitializeContext(&cnmt, nca))
        {
            cnmtGenerateAuthoringToolXml(&cnmt, nca, 1);
            cnmtFreeContext(&cnmt);
        }
#elif defined(NXDT_FUZZ_NACP)
        NacpContext nacp = {0};
        if (nacpInitializeContext(&nacp, nca))
        {
            nacpGenerateAuthoringToolXml(&nacp, 0x10000, 0);
            nacpGenerateNcaPatch(&nacp, true, true, true, true);
            nacpFreeContext(&nacp);
        }
#else
        ProgramInfoContext pi = {0};
        if (programInfoInitializeContext(&pi, nca))
        {
            programInfoGenerateAuthoringToolXml(&pi);
            programInfoFreeContext(&pi);
        }
#endif
    }
    free(nca);
    return 0;
}
