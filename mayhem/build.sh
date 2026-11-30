#!/usr/bin/env bash
#
# mayhem/build.sh — host (x86_64) build of nxdumptool's core parsers for fuzzing.
#
# Upstream only builds for the Nintendo Switch (devkitA64 + libnx). The parsers in source/core/*.c are
# plain C over libnx *types*, so they are compiled here against the real libnx / libnxtc / libusbhsfs
# headers (pinned in the image under /opt/toolchains/deps) plus mayhem/shim: a few stand-in headers
# for newlib/ARM-only bits and shim.c, which replaces the Horizon services they call (content storage
# reads are served from the fuzz input; AES is identity and hashes are zero so the parsers past the
# crypto layer are reachable).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"

DEPS=/opt/toolchains/deps
cd "$SRC"

DEFS=(-std=gnu2x -D_GNU_SOURCE -D__SWITCH__
      '-DAPP_TITLE="nxdumptool"' '-DAPP_AUTHOR="DarkMatterCore"' '-DAPP_VERSION="2.0.0"'
      '-DGIT_REV="host"' '-DGIT_BRANCH="rewrite"' '-DGIT_COMMIT="host"' '-DBUILD_TIMESTAMP="0"'
      -DVERSION_MAJOR=2 -DVERSION_MINOR=0 -DVERSION_MICRO=0 -D__getline=getline
      -I"$SRC/mayhem/shim/include" -I"$SRC/mayhem/shim"
      -I"$DEPS/libnx-34f912a/src/nx/include" -I"$DEPS/libnxtc-aa0a375/src/include" -I"$DEPS/libusbhsfs-3c69fc7/src/include"
      -I"$SRC/include" -I"$SRC/include/core" -w)

CORE_SRCS=(nca pfs romfs nca_storage bktr lz4 aes save cnmt nacp program_info npdm nso zbic)

# build_core <objdir> <cflags...>: compile the core parsers + shim into <objdir>.
build_core() {
  local out="$1"; shift
  mkdir -p "$out"
  local pids=()
  for s in "${CORE_SRCS[@]}"; do
    $CC "$@" "${DEFS[@]}" -c "source/core/$s.c" -o "$out/$s.o" & pids+=($!)
  done
  $CC "$@" "${DEFS[@]}" -c mayhem/shim/shim.c -o "$out/shim.o" & pids+=($!)
  $CC "$@" "${DEFS[@]}" -c mayhem/shim/shim_keys.c -o "$out/shim_keys.o" & pids+=($!)
  for p in "${pids[@]}"; do wait "$p"; done
}

B="$SRC/mayhem/build"

# 1) Sanitized + instrumented core for the fuzz targets.
# shellcheck disable=SC2086
build_core "$B/fuzz" $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link
# shellcheck disable=SC2086
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/fuzz/lsan_off.o"
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"
FUZZ_OBJS=("$B"/fuzz/{nca,pfs,romfs,nca_storage,bktr,lz4,aes,save,cnmt,nacp,program_info,npdm,nso,zbic,shim,lsan_off}.o)

# fuzz_keys compiles the real keys.c into its harness; every other target links the zero-key stand-in.
# fuzz_save likewise compiles save.c into its harness (fopen -> the fuzz input), so it skips save.o.
# fuzz_cnmt / fuzz_nacp / fuzz_program_info share one harness source, selected by a define.
declare -A HSRC=([fuzz_nca]=fuzz_nca [fuzz_bktr]=fuzz_bktr [fuzz_save]=fuzz_save
                 [fuzz_cnmt]=fuzz_nca_content [fuzz_nacp]=fuzz_nca_content [fuzz_program_info]=fuzz_nca_content
                 [fuzz_keys]=fuzz_keys)
# save.h's save_header_t is #pragma pack(1), and save.c accesses its embedded ivfc_save_hdr_t (offset 0x344)
# through an 8-byte-aligned pointer type, so every well-formed savefile trips UBSan's alignment check in
# save_ivfc_storage_init() before the file table is reached. Unaligned loads are fine on x86_64 and on the
# console's AArch64, so only that one check is relaxed, only for the fuzz_save TU (harness + save.c).
declare -A HDEF=([fuzz_cnmt]=-DNXDT_FUZZ_CNMT [fuzz_nacp]=-DNXDT_FUZZ_NACP [fuzz_program_info]=-DNXDT_FUZZ_PROGRAM_INFO
                 [fuzz_save]=-fno-sanitize=alignment)
LIBS=(-lmbedcrypto -lz -lpthread -lm)

# 2) Each harness twice: libFuzzer binary + run-once standalone reproducer.
for h in fuzz_nca fuzz_bktr fuzz_save fuzz_cnmt fuzz_nacp fuzz_program_info fuzz_keys; do
  KEYS_OBJ=("$B/fuzz/shim_keys.o"); [ "$h" = fuzz_keys ] && KEYS_OBJ=()
  OBJS=(); for o in "${FUZZ_OBJS[@]}"; do [ "$h" = fuzz_save ] && [ "$o" = "$B/fuzz/save.o" ] || OBJS+=("$o"); done
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${DEFS[@]}" ${HDEF[$h]:-} -c "mayhem/harnesses/${HSRC[$h]}.c" -o "$B/fuzz/$h.o"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz/$h.o" "${OBJS[@]}" ${KEYS_OBJ[@]+"${KEYS_OBJ[@]}"} "${LIBS[@]}" -o "$SRC/$h"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz/standalone_main.o" "$B/fuzz/$h.o" "${OBJS[@]}" ${KEYS_OBJ[@]+"${KEYS_OBJ[@]}"} "${LIBS[@]}" -o "$SRC/$h-standalone"
done

# 3) Known-answer self test (normal flags, independent of the fuzz build), run by mayhem/test.sh.
# shellcheck disable=SC2086
build_core "$B/test" -O1 $COVERAGE_FLAGS
# shellcheck disable=SC2086
$CC -O1 $COVERAGE_FLAGS "${DEFS[@]}" mayhem/harnesses/nxdt_selftest.c "$B"/test/{nca,pfs,romfs,nca_storage,bktr,lz4,aes,shim,shim_keys}.o "${LIBS[@]}" -o "$SRC/nxdt_selftest"
