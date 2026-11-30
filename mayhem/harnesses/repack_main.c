/*
 * File-input driver for `kptools repack <boot.img>`.
 *
 * The CLI calls repack_bootimg(argv[2], "kernel", "new-boot.img"), reading the replacement kernel
 * from ./kernel in the cwd. A fuzzing run has no such file, so this driver makes the same call with
 * a fixed replacement kernel and output path inside a private mkdtemp() dir under $TMPDIR, and
 * removes them afterwards: each run depends only on the input file (argv[1]).
 * repack_bootimg() exit()s on some malformed headers, which is why this is a file-input target; the
 * cleanup is registered with atexit() so those exits don't leave the temp dir behind either.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "bootimg.h"
#include "common.h"

static char g_dir[4096], g_kernel[4200], g_out[4200];

static void cleanup(void)
{
    if (g_out[0]) unlink(g_out);
    if (g_kernel[0]) unlink(g_kernel);
    if (g_dir[0]) rmdir(g_dir);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <boot.img>\n", argv[0]);
        return 2;
    }
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    char *dir = g_dir, *kernel = g_kernel, *out = g_out;
    snprintf(dir, sizeof(g_dir), "%s/kprepack.XXXXXX", tmp);
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        dir[0] = 0;
        return 2;
    }
    snprintf(kernel, sizeof(g_kernel), "%s/kernel", dir);
    snprintf(out, sizeof(g_out), "%s/new-boot.img", dir);
    atexit(cleanup);

    /* Fixed replacement kernel: an arm64 Image header ("ARM\x64" at 0x38) + a banner, 8 KiB. */
    static uint8_t k[8192];
    memset(k, 0, sizeof(k));
    k[0] = 0x00; k[1] = 0x02; k[2] = 0x00; k[3] = 0x14; /* b #0x800 */
    memcpy(k + 0x38, "ARM\x64", 4);
    const char *banner = "Linux version 5.10.0-kptest (mayhem@fuzz) #1 SMP PREEMPT\n";
    memcpy(k + 0x1000, banner, strlen(banner));
    FILE *f = fopen(kernel, "wb");
    if (!f || fwrite(k, 1, sizeof(k), f) != sizeof(k)) {
        perror("write kernel");
        return 2;
    }
    fclose(f);

    set_log_enable(true);
    int rc = repack_bootimg(argv[1], kernel, out);
    return rc ? 1 : 0; /* cleanup() runs via atexit */
}
