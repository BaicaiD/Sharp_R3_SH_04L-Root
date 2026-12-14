/* binder_node_stress.c —— 压 binder_node 的"属主已死 + 对端仍持引用"窗口
 *
 * 目标：binder_node_release() 在 proc 死亡时把 node->proc 置 NULL 并把 node 交给
 * kref；只要还有 ref，node 不该被释放。测试点就是让属主进程在 servicemanager
 * 释放 transaction buffer（binder_transaction_buffer_release → binder_dec_node）
 * 之前/之后死掉，看有没有窗口。
 *
 * 每个 round：
 *   fork → 子进程 open binder / ENTER_LOOPER / 发一条带 BINDER_TYPE_BINDER
 *   的事务给 handle 0 → 立刻 _exit()（proc 拆掉，node->proc = NULL）
 *   父进程稍等，让 servicemanager 消费并释放 buffer。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>

typedef uint64_t bsize_t;
typedef uint64_t bptr_t;

struct binder_write_read { bsize_t write_size, write_consumed; bptr_t write_buffer;
                           bsize_t read_size, read_consumed; bptr_t read_buffer; };
struct binder_transaction_data {
    union { uint32_t handle; bptr_t ptr; } target;
    bptr_t cookie;
    uint32_t code, flags;
    int32_t sender_pid;
    uint32_t sender_euid;
    bsize_t data_size, offsets_size;
    union { struct { bptr_t buffer, offsets; } ptr; uint8_t buf[8]; } data;
};
struct flat_binder_object { uint32_t type, flags; union { bptr_t binder; uint32_t handle; }; bptr_t cookie; };

#define BINDER_WRITE_READ _IOWR('b', 1, struct binder_write_read)
#define BC_TRANSACTION    _IOW('c', 0, struct binder_transaction_data)
#define BC_ENTER_LOOPER   _IO('c', 12)
#define T_BINDER 0x73622a85u

static int one_round(void)
{
    int fd = open("/dev/binder", O_RDWR | O_NONBLOCK);
    if (fd < 0) return -1;
    void *m = mmap(NULL, 1 << 20, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) { close(fd); return -2; }

    uint32_t wbuf[32];
    struct binder_write_read b;
    memset(&b, 0, sizeof(b));
    b.write_size = 4; b.write_buffer = (bptr_t)(uintptr_t)wbuf;
    wbuf[0] = BC_ENTER_LOOPER;
    ioctl(fd, BINDER_WRITE_READ, &b);

    static struct flat_binder_object fbo;
    memset(&fbo, 0, sizeof(fbo));
    fbo.type = T_BINDER;
    fbo.binder = (bptr_t)(uintptr_t)&fbo;
    static bsize_t off;
    off = 0;

    struct binder_transaction_data t;
    memset(&t, 0, sizeof(t));
    t.target.handle = 0;
    t.code = 0;
    t.data_size = sizeof(fbo);
    t.offsets_size = sizeof(bsize_t);
    t.data.ptr.buffer = (bptr_t)(uintptr_t)&fbo;
    t.data.ptr.offsets = (bptr_t)(uintptr_t)&off;

    memset(wbuf, 0, sizeof(wbuf));
    wbuf[0] = BC_TRANSACTION;
    memcpy((uint8_t *)wbuf + 4, &t, sizeof(t));
    memset(&b, 0, sizeof(b));
    b.write_size = 4 + (int)sizeof(t);
    b.write_buffer = (bptr_t)(uintptr_t)wbuf;
    int rc = ioctl(fd, BINDER_WRITE_READ, &b);
    int e = errno;
    return rc < 0 ? -e : 0;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int loops = getenv("LOOP") ? atoi(getenv("LOOP")) : 100;
    int gap = getenv("GAP_US") ? atoi(getenv("GAP_US")) : 200;
    int ok = 0, fail = 0;

    for (int i = 0; i < loops; i++) {
        pid_t p = fork();
        if (p == 0) {
            int rc = one_round();
            if (rc != 0) _exit(3);
            _exit(0);                 /* 立刻退：node->proc 变 NULL，ref 还在 sm 手里 */
        }
        int st = 0;
        waitpid(p, &st, 0);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 0) ok++; else fail++;
        if (gap) usleep(gap);
        if ((i & 63) == 0) printf("[n] round=%d ok=%d fail=%d\n", i, ok, fail);
    }
    printf("[n] done loops=%d ok=%d fail=%d\n", loops, ok, fail);
    return 0;
}
