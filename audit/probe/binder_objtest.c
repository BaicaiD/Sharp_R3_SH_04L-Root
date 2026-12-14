/* binder_objtest.c —— 对 servicemanager 提交各类 binder 对象，压
 * binder_transaction() / binder_transaction_buffer_release() 的对象生命周期。
 *
 * 已知协议（本轮真机确认）：
 *   BC_ENTER_LOOPER = _IO('c',12)            → BR_NOOP
 *   BC_TRANSACTION  = _IOW('c',0,txn)        → BR_TRANSACTION_COMPLETE + BR_REPLY
 *   BC_FREE_BUFFER  = _IOW('c',3,bptr)
 *
 * 每个 case 都：write 事务 → 轮询读 → 对每个 transaction buffer 做 BC_FREE_BUFFER，
 * 也就是把"释放路径"跑到。OBJ=<n> 选类型，LOOP=<n> 重复次数。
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
struct flat_binder_object {
    uint32_t type, flags;
    union { bptr_t binder; uint32_t handle; };
    bptr_t cookie;
};

#define BINDER_WRITE_READ _IOWR('b', 1, struct binder_write_read)
#define BC_TRANSACTION    _IOW('c', 0, struct binder_transaction_data)
#define BC_FREE_BUFFER    _IOW('c', 3, bptr_t)
#define BC_ENTER_LOOPER   _IO('c', 12)
#define BC_INCREFS        _IOW('c', 4, uint32_t)
#define BR_TRANSACTION    _IOR('r', 2, struct binder_transaction_data)
#define BR_REPLY          _IOR('r', 3, struct binder_transaction_data)

#define T_BINDER 0x73622a85u
#define T_HANDLE 0x73682a85u
#define T_FD     0x66642a85u

static int g_fd;

static int wr(void *w, int wlen, void *r, int rlen, int *used)
{
    struct binder_write_read b;
    memset(&b, 0, sizeof(b));
    b.write_size = wlen; b.write_buffer = (bptr_t)(uintptr_t)w;
    b.read_size = rlen;  b.read_buffer = (bptr_t)(uintptr_t)r;
    errno = 0;
    int rc = ioctl(g_fd, BINDER_WRITE_READ, &b);
    if (used) *used = (int)b.read_consumed;
    return rc < 0 ? -errno : 0;
}

/* 读侧：把 transaction buffer 全部 free 掉 */
static int drain(uint8_t *r, int n, int free_bufs)
{
    int i = 0, bufs = 0;
    while (i + 4 <= n) {
        uint32_t cmd; memcpy(&cmd, r + i, 4);
        if (cmd == BR_TRANSACTION || cmd == BR_REPLY) {
            struct binder_transaction_data t;
            if (i + 4 + (int)sizeof(t) > n) break;
            memcpy(&t, r + i + 4, sizeof(t));
            if (free_bufs && t.data.ptr.buffer) {
                uint8_t w[16]; uint32_t f = BC_FREE_BUFFER;
                memcpy(w, &f, 4); memcpy(w + 4, &t.data.ptr.buffer, 8);
                wr(w, 12, NULL, 0, NULL);
                bufs++;
            }
            i += 4 + (int)sizeof(t);
        } else i += 4;
    }
    return bufs;
}

static void pump(int ms)
{
    uint8_t rbuf[2048];
    for (int k = 0; k < ms / 10 + 1; k++) {
        usleep(10000);
        int used = 0;
        if (wr(NULL, 0, rbuf, sizeof(rbuf), &used) == 0 && used)
            drain(rbuf, used, 1);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *dev = getenv("DEV"); if (!dev) dev = "/dev/binder";
    int type = getenv("OBJ") ? atoi(getenv("OBJ")) : 0;      /* 0=binder 1=handle 2=fd */
    int loops = getenv("LOOP") ? atoi(getenv("LOOP")) : 1;

    g_fd = open(dev, O_RDWR | O_NONBLOCK);
    if (g_fd < 0) { printf("open errno=%d\n", errno); return 1; }
    mmap(NULL, 1 << 20, PROT_READ, MAP_PRIVATE, g_fd, 0);

    uint8_t rbuf[2048];
    uint32_t wbuf[32];
    wbuf[0] = BC_ENTER_LOOPER;
    printf("[o] ENTER_LOOPER rc=%d\n", wr(wbuf, 4, rbuf, sizeof(rbuf), NULL));
    pump(30);

    /* 构造对象 */
    struct flat_binder_object fbo; memset(&fbo, 0, sizeof(fbo));
    if (type == 0) { fbo.type = T_BINDER; fbo.binder = (bptr_t)(uintptr_t)&fbo; }
    else if (type == 1) { fbo.type = T_HANDLE; fbo.handle = 0xdead; }
    else { fbo.type = T_FD;            fbo.handle = 17; }

    bsize_t off = 0;
    for (int i = 0; i < loops; i++) {
        struct binder_transaction_data t; memset(&t, 0, sizeof(t));
        t.target.handle = 0;
        t.code = 0;
        t.data_size = sizeof(fbo);
        t.offsets_size = sizeof(bsize_t);
        t.data.ptr.buffer = (bptr_t)(uintptr_t)&fbo;
        t.data.ptr.offsets = (bptr_t)(uintptr_t)&off;

        memset(wbuf, 0, sizeof(wbuf));
        wbuf[0] = BC_TRANSACTION;
        memcpy((uint8_t *)wbuf + 4, &t, sizeof(t));
        int rc = wr(wbuf, 4 + (int)sizeof(t), NULL, 0, NULL);
        printf("[o] #%d obj=%d txn rc=%d\n", i, type, rc);
        pump(20);
    }
    printf("[o] done obj=%d loops=%d\n", type, loops);
    return 0;
}
