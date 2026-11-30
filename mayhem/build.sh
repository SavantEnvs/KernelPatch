#!/usr/bin/env bash
#
# mayhem/build.sh — build kptools (tools/) for fuzzing and for the functional oracle.
#
# kptools' parsers call exit() on malformed input (tools_loge_exit), so every target is a
# file-input target: the real kptools CLI built with afl-clang-fast + ASan/UBSan (Mayhemfile
# `afl: true`; an AFL binary is its own reproducer, so no -standalone). One extra file-input
# driver (mayhem/harnesses/repack_main.c) calls repack_bootimg() with a fixed kernel file,
# because the CLI's `repack` reads ./kernel from the cwd.
#
# Outputs (all under mayhem/out/, gitignored by mayhem/.gitignore):
#   mayhem/out/fuzz/kptools          sanitized + AFL-instrumented CLI
#   mayhem/out/fuzz/kptools_repack   sanitized + AFL-instrumented repack driver
#   mayhem/out/oracle/kptools        normal-flags CLI used by mayhem/test.sh
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}"
: "${AFL_CC:=afl-clang-fast}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export AFL_QUIET=1

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT/inc" "$OUT/fuzz/obj" "$OUT/oracle/obj"

# tools/*.c include "preset.h", which lives in kernel/include/ next to freestanding libc stand-ins
# that must not shadow the system headers, so only preset.h is copied onto the include path
# (what upstream's Windows CI does).
cp -f "$SRC/kernel/include/preset.h" "$OUT/inc/preset.h"

SRCS=(image.c kallsym.c kptools.c order.c insn.c patch.c symbol.c kpm.c common.c bootimg.c x86_64.c)
LIB_SRCS=()
while IFS= read -r f; do LIB_SRCS+=("${f#tools/}"); done < <(cd "$SRC" && ls tools/lib/*/*.c | LC_ALL=C sort)
DEFS=(-I"$OUT/inc" -I"$SRC/tools" -I"$SRC/tools/lib" -DBZ_NO_STDIO -DXZ_DEC_ANY_CHECK -D_GNU_SOURCE)

# compile <cc> <objdir> <flags...> — compiles every kptools source into <objdir>, in parallel.
compile() {
  local cc="$1" objdir="$2"; shift 2
  local s
  for s in "${SRCS[@]}" "${LIB_SRCS[@]}"; do
    local o="$objdir/$(echo "$s" | tr '/' '_' | sed 's/\.c$/.o/')" extra=""
    # The vendored SHA-1/SHA-256 (tools/lib/sha) pack bytes with `data[i] << 24` on a promoted int,
    # which UBSan's shift check reports on every hash (every boot.img repack computes one), hiding
    # everything after it. Only the shift check is relaxed, and only for these two files.
    case "$s" in lib/sha/*) [ -n "$SANITIZER_FLAGS" ] && [ "$cc" = "$AFL_CC" ] && extra="-fno-sanitize=shift" ;; esac
    echo "$cc -c $* $extra ${DEFS[*]} $SRC/tools/$s -o $o"
  done | xargs -P "$MAYHEM_JOBS" -I{} sh -c '{}'
}

# 1) Fuzz build: the whole project with the sanitizers + DWARF 3, AFL-instrumented.
FUZZ_FLAGS="-std=gnu11 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS"
compile "$AFL_CC" "$OUT/fuzz/obj" $FUZZ_FLAGS
$AFL_CC $FUZZ_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/fuzz/lsan_off.o"
$AFL_CC $FUZZ_FLAGS -c "${DEFS[@]}" "$SRC/mayhem/harnesses/repack_main.c" -o "$OUT/fuzz/repack_main.o"
LIBOBJS=$(ls "$OUT"/fuzz/obj/*.o | grep -v '/kptools\.o$')
$AFL_CC $FUZZ_FLAGS -o "$OUT/fuzz/kptools" $LIBOBJS "$OUT/fuzz/obj/kptools.o" "$OUT/fuzz/lsan_off.o" -lz -lm
$AFL_CC $FUZZ_FLAGS -o "$OUT/fuzz/kptools_repack" $LIBOBJS "$OUT/fuzz/repack_main.o" "$OUT/fuzz/lsan_off.o" -lz -lm

# 2) Oracle build: upstream's normal flags (tools/Makefile), no sanitizers, for mayhem/test.sh.
ORACLE_FLAGS="-std=gnu11 -O2 $COVERAGE_FLAGS"
compile "$CC" "$OUT/oracle/obj" $ORACLE_FLAGS
$CC $ORACLE_FLAGS -o "$OUT/oracle/kptools" "$OUT"/oracle/obj/*.o -lz $COVERAGE_FLAGS

ls -l "$OUT/fuzz/kptools" "$OUT/fuzz/kptools_repack" "$OUT/oracle/kptools"
