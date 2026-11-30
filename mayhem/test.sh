#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# kptools has no upstream test suite; these are known-answer tests of the real CLI (the oracle build
# from build.sh, normal flags) on the committed fixtures in mayhem/fixtures/ (gen_fixtures.py made them).
KP="$SRC/mayhem/out/oracle/kptools"
FX="$SRC/mayhem/fixtures"
[ -x "$KP" ] || { echo "missing $KP — run mayhem/build.sh first" >&2; emit_ctrf kptools-kat 0 1; exit 1; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/kptest.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
passed=0; failed=0
# Each test runs in a subshell; tests that write files (dump_ikconfig writes ./temp.gz) cd to $WORK.
check() { # check <name> <command...>: the command must succeed (its own assertions inside)
  local name="$1"; shift
  if ( set -e; "$@" ) >"$WORK/log" 2>&1; then echo "PASS $name"; passed=$((passed+1))
  else echo "FAIL $name"; sed 's/^/    /' "$WORK/log" | tail -20; failed=$((failed+1)); fi
}
has() { grep -qxF -- "$2" <<<"$1" || { echo "expected line: $2"; echo "got:"; echo "$1"; return 1; }; }

t_sha1() { [ "$("$KP" sha1 "$FX/Image")" = "$(sha1sum "$FX/Image" | cut -d' ' -f1)" ]; }
t_unpack() { d="$WORK/unpack"; mkdir -p "$d"; cd "$d"; "$KP" unpack "$FX/boot.img"; cmp kernel "$FX/Image"; }
t_repack() {
  d="$WORK/repack"; mkdir -p "$d"; cd "$d"; cp "$FX/boot.img" boot.img; cp "$FX/Image.repacked" kernel
  "$KP" repack boot.img; [ -s new-boot.img ]; rm kernel
  "$KP" unpack new-boot.img; cmp kernel "$FX/Image.repacked"
}
t_ikconfig() { cd "$WORK"; out="$("$KP" -f -i "$FX/Image")"; diff <(sed -n '/^Kernel config start/,$p' <<<"$out" | tail -n +2) "$FX/config.txt"; }
t_list_kernel() {
  out="$("$KP" -l -i "$FX/Image")"
  has "$out" "banner=Linux version 5.10.0-kptest (mayhem@fuzz) (clang version 19) #1 SMP PREEMPT Mon Nov 30 00:00:00 UTC 2026"
  has "$out" "patched=false"
}
t_kpm() {
  out="$("$KP" -l -M "$FX/kptest.kpm")"
  has "$out" "name=kptest"; has "$out" "version=1.2.3"; has "$out" "license=GPL v2"; has "$out" "author=mayhem"
}
t_kpimg() { out="$("$KP" -l -k "$FX/kpimg")"; has "$out" "version=0xd"; has "$out" "compile_time=2026-11-30 00:00:00"; has "$out" "arch=arm64"; }
t_bzimage() {
  cd "$WORK"; "$KP" unpack-bzimage "$FX/bzImage" flat.bin; cmp flat.bin "$FX/bzImage.flat"
  "$KP" repack-bzimage "$FX/bzImage" re.bz; "$KP" unpack-bzimage re.bz flat2.bin; cmp flat2.bin "$FX/bzImage.flat"
}
t_dump_banner() {
  out="$("$KP" -d -i "$FX/Image" 2>&1 || true)"
  grep -qF "linux_banner offset: 0x2000" <<<"$out"; grep -qF "kernel version major: 5, minor: 10, patch: 0" <<<"$out"
}
t_not_patched() { ! "$KP" -u -i "$FX/Image" -o "$WORK/u.img" && [ ! -e "$WORK/u.img" ]; }

t_unpack_codecs() { # kernels compressed with each vendored decompressor unpack to Image-small
  for c in lz4frame lz4legacy xz bzip2 v4-lz4; do
    d="$WORK/unpack-$c"; mkdir -p "$d"; cd "$d"; "$KP" unpack "$FX/seed-boot-$c.img"; cmp kernel "$FX/Image-small"
  done
}
t_dump_tokens() {
  out="$("$KP" -d -i "$FX/seed-Image-kallsyms-tokens" 2>&1 || true)"
  grep -qF "kallsyms_token_table offset: 0x00000a00" <<<"$out"; grep -qF "kallsyms_token_index offset: 0x00000ce0" <<<"$out"
}
t_list_patched() {
  out="$("$KP" -l -i "$FX/seed-Image-patched")"
  has "$out" "patched=true"; has "$out" "superkey=oldsuperkey"; has "$out" "num=2"
  has "$out" "name=kptest"; has "$out" "args=mode=fuzz"; has "$out" "description=kptools fixture"; has "$out" "type=shell"
}
t_unpatch() { "$KP" -u -i "$FX/seed-Image-patched" -o "$WORK/unpatched.img"; cmp "$WORK/unpatched.img" "$FX/Image-small"; }
t_resetkey() {
  "$KP" -r -i "$FX/seed-Image-patched" -s newkey42 -o "$WORK/rekeyed.img"
  out="$("$KP" -l -i "$WORK/rekeyed.img")"; has "$out" "superkey=newkey42"
}

check sha1-known-answer t_sha1
check unpack-bootimg-gzip t_unpack
check repack-bootimg-roundtrip t_repack
check ikconfig-extract t_ikconfig
check list-kernel-info t_list_kernel
check list-kpm-info t_kpm
check list-kpimg-info t_kpimg
check bzimage-unpack-repack t_bzimage
check dump-banner-version t_dump_banner
check unpatch-rejects-unpatched t_not_patched
check unpack-bootimg-codecs t_unpack_codecs
check dump-kallsyms-token-tables t_dump_tokens
check list-patched-image t_list_patched
check unpatch-restores-kernel t_unpatch
check resetkey-rewrites-superkey t_resetkey

emit_ctrf kptools-kat "$passed" "$failed" 0
