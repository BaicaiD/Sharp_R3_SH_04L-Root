/* ksu_exec — bootstrap into BakaSU ksu SELinux domain on 4.14 LKM late-load.
 * Uses the magic reboot supercall to obtain a ksu fd, then GRANT_ROOT to
 * enter u:r:ksu:s0, before execv-ing the given command.
 * Usage: ksu_exec <cmd> [args...]
 */
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: ksu_exec <cmd> [args...]\n"); return 2; }
    int fd = -1;
    long r = syscall(__NR_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd);
    if (r < 0 || fd < 0) { fprintf(stderr, "ksu install fd failed: rc=%ld errno=%d\n", r, errno); return 1; }
    if (ioctl(fd, 0x4b01, 0) < 0) { fprintf(stderr, "GRANT_ROOT failed: errno=%d (%s)\n", errno, strerror(errno)); return 1; }
    close(fd);
    execv(argv[1], argv + 1);
    fprintf(stderr, "execv %s failed: %s\n", argv[1], strerror(errno));
    return 127;
}
