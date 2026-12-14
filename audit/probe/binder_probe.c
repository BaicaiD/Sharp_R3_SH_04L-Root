/* binder_probe.c —— shell 能不能真的用 binder（决定 binder 类 CVE 是否可打） */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

#define BINDER_WRITE_READ _IOWR('b', 1, struct binder_write_read)
#define BINDER_VERSION    _IOWR('b', 9, struct binder_version)
#define BC_ENTER_LOOPER   0x0000000c
#define BC_EXIT_LOOPER    0x0000000d
#define BC_INCREFS         0x00000001

struct binder_write_read {
    long write_size, write_consumed;
    unsigned long write_buffer;
    long read_size, read_consumed;
    unsigned long read_buffer;
};
struct binder_version { int protocol_version; };

int main(void)
{
    const char *paths[] = {"/dev/binder", "/dev/hwbinder", "/dev/vndbinder", NULL};
    setvbuf(stdout, NULL, _IONBF, 0);
    for (int i = 0; paths[i]; i++) {
        int fd = open(paths[i], O_RDWR | O_CLOEXEC);
        if (fd < 0) { printf("%-16s open  errno=%d (%s)\n", paths[i], errno, strerror(errno)); continue; }

        struct binder_version v; memset(&v, 0, sizeof(v));
        int r = ioctl(fd, BINDER_VERSION, &v);
        printf("%-16s open ok, VERSION ret=%d proto=%d\n", paths[i], r, v.protocol_version);

        void *map = mmap(NULL, 128 * 1024, PROT_READ, MAP_PRIVATE, fd, 0);
        printf("%-16s mmap=%s\n", paths[i], map == MAP_FAILED ? strerror(errno) : "ok");

        uint32_t cmd[2] = {BC_ENTER_LOOPER, 0};
        struct binder_write_read bwr; memset(&bwr, 0, sizeof(bwr));
        bwr.write_size = 4;
        bwr.write_buffer = (unsigned long)cmd;
        r = ioctl(fd, BINDER_WRITE_READ, &bwr);
        printf("%-16s BC_ENTER_LOOPER ret=%d errno=%d\n", paths[i], r, r < 0 ? errno : 0);

        cmd[0] = BC_INCREFS;
        cmd[1] = 0;                         /* handle 0 = context manager */
        bwr.write_consumed = 0;
        bwr.read_consumed = 0;
        bwr.read_size = 0;
        bwr.write_size = 8;
        r = ioctl(fd, BINDER_WRITE_READ, &bwr);
        printf("%-16s BC_INCREFS(0) ret=%d errno=%d\n", paths[i], r, r < 0 ? errno : 0);
        close(fd);
    }
    return 0;
}
