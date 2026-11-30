/* Host shim for nxdumptool's core: libnx (ARM-only, Horizon services) replaced by host stand-ins. */
#ifndef NXDT_SHIM_H
#define NXDT_SHIM_H
#include <stddef.h>
#include <stdint.h>
/* Serve NCA content <idx> (content_id.c[0]) from this buffer through ncmContentStorageReadContentIdFile(). */
void shim_set_content(unsigned idx, const uint8_t *data, size_t size);
#endif
