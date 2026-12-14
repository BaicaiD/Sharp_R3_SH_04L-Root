/* binder_probe2.c —— 把 binder 协议跑到"能自己建节点 + 收发事务"
 *
 * 上一版的问题：BC_* 不是裸数字，是 _IOW('c', n, ...) 编码的：
 *   BC_TRANSACTION  = _IOW('c', 0, struct binder_transaction_data)
 *   BC_FREE_BUFFER  = _IOW('c', 3, binder_uintptr_t)
 *   BC_ENTER_LOOPER = _IOW('c', 12, void)      ← 裸 12 会 -EINVAL
 *
 * 流程：
 *   1) open + mmap 1MiB
 *   2) BC_ENTER_LOOPER
 *   3) BC_TRANSACTION → handle 0（servicemanager），data 里塞一个
 *      BINDER_TYPE_BINDER 的 flat_binder_object ⇒ 内核为我们建 binder_node
 *   4) 读 BR_*，把 transaction_buffer 用 BC_FREE_BUFFER 还回去
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

typedef uint64_t bsize_t;
typedef uint64_t bptr_t;

struct binder_write_read {
    bsize_t write_size, write_consumed;
    bptr_t  write_buffer;
    bsize_t read_size, read_consumed;
    bptr_t  read_buffer;
};
struct binder_object_header { uint32_t type; };
struct flat_binder_object {
    struct binder_object_header hdr;
    uint32_t flags;
    union { bptr_t binder; uint32_t handle; };
    bptr_t cookie;
};
struct binder_transaction_data {
    union { uint32_t handle; bptr_t ptr; } target;
    bptr_t cookie;
    uint32_t code, flags;
    int32_t sender_pid;
    uint32_t sender_euid;
    bsize_t data_size, offsets_size;
    union { struct { bptr_t buffer, offsets; } ptr; uint8_t buf[8]; } data;
};

#define BINDER_WRITE_READ _IOWR('b', 1, struct binder_write_read)
#define BC_TRANSACTION  _IOW('c', 0, struct binder_transaction_data)
#define BC_REPLY        _IOW('c', 1, struct binder_transaction_data)
#define BC_FREE_BUFFER  _IOW('c', 3, bptr_t)
#define BC_ACQUIRE      _IOW('c', 5, uint32_t)
#define BC_ENTER_LOOPER _IO('c', 12)
#define BR_TRANSACTION  _IOR('r', 2, struct binder_transaction_data)
#define BR_REPLY        _IOR('r', 3, struct binder_transaction_data)
#define BINDER_TYPE_BINDER 0x73622a85u

static int g_fd = -1;

static int wr(uint32_t *w, int wlen, uint8_t *r, int rlen, int *rused)
{
    struct binder_write_read b;
    memset(&b, 0, sizeof(b));
    b.write_size = wlen;
    b.write_buffer = (bptr_t)(uintptr_t)w;
    b.read_size = rlen;
    b.read_buffer = (bptr_t)(uintptr_t)r;
    errno = 0;
    int rc = ioctl(g_fd, BINDER_WRITE_READ, &b);
    if (rused) *rused = (int)b.read_consumed;
    return rc < 0 ? -errno : 0;
}

static void dump_read(uint8_t *r, int n)
{
    int i = 0;
    while (i + 4 <= n) {
        uint32_t cmd;
        memcpy(&cmd, r + i, 4);
        if (cmd == BC_FREE_BUFFER /* 占位：同一个数才走下面的解析 */) { i += 4; continue; }
        printf("        [br] cmd=0x%08x @%d\n", cmd, i);
        if (cmd == BR_TRANSACTION || cmd == BR_REPLY) {
            struct binder_transaction_data t;
            if (i + 4 + (int)sizeof(t) <= n) {
                memcpy(&t, r + i + 4, sizeof(t));
                printf("        [br] code=0x%x data_size=%llu buf=0x%llx\n",
                       t.code, (unsigned long long)t.data_size,
                       (unsigned long long)t.data.ptr.buffer);
                uint32_t f = BC_FREE_BUFFER;
                uint8_t dummy[64];
                bptr_t h = t.data.ptr.buffer;
                uint8_t w[16];
                memcpy(w, &f, 4);
                memcpy(w + 4, &h, 8);
                wr((uint32_t *)w, 12, dummy, sizeof(dummy), NULL);
            }
            i += 4 + (int)sizeof(t);
        } else {
            i += 4;
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *dev = getenv("DEV");
    if (!dev) dev = "/dev/binder";
    g_fd = open(dev, O_RDWR | O_NONBLOCK);
    if (g_fd < 0) { printf("open errno=%d\n", errno); return 1; }
    void *map = mmap(NULL, 1 << 20, PROT_READ, MAP_PRIVATE, g_fd, 0);
    printf("[b] dev=%s fd=%d mmap=%s\n", dev, g_fd, map == MAP_FAILED ? "FAIL" : "ok");

    uint8_t rbuf[4096];
    uint32_t wbuf[32];
    int used = 0;

    wbuf[0] = BC_ENTER_LOOPER;
    int rc = wr(wbuf, 4, rbuf, sizeof(rbuf), &used);
    printf("[b] BC_ENTER_LOOPER rc=%d used=%d\n", rc, used);
    if (rc) return 1;
    if (used) dump_read(rbuf, used);

    /* 先看 handle 0（context manager）在不在 */
    memset(wbuf, 0, sizeof(wbuf));
    wbuf[0] = BC_ACQUIRE;
    wbuf[1] = 0;
    used = 0;
    rc = wr(wbuf, 8, rbuf, sizeof(rbuf), &used);
    printf("[b] BC_ACQUIRE(0) rc=%d used=%d\n", rc, used);

    if (getenv("EMPTY")) {          /* 空事务二分：先不管 flat_binder_object */
        struct binder_transaction_data e;
        memset(&e, 0, sizeof(e));
        e.target.handle = 0;
        e.code = 0;
        e.data_size = 0;
        e.offsets_size = 0;
        memset(wbuf, 0, sizeof(wbuf));
        wbuf[0] = BC_TRANSACTION;
        memcpy((uint8_t *)wbuf + 4, &e, sizeof(e));
        used = 0;
        rc = wr(wbuf, 4 + (int)sizeof(e), rbuf, sizeof(rbuf), &used);
        printf("[b] BC_TRANSACTION(empty) rc=%d used=%d\n", rc, used);
        if (used) dump_read(rbuf, used);
        printf("[b] done\n");
        return 0;
    }

    /* 建一个自己的 binder 节点，投给 handle 0 */
    struct flat_binder_object fbo;
    memset(&fbo, 0, sizeof(fbo));
    fbo.hdr.type = BINDER_TYPE_BINDER;
    fbo.binder = (bptr_t)(uintptr_t)&fbo;
    fbo.cookie = 0x41414141;

    bsize_t off = 0;
    struct binder_transaction_data t;
    memset(&t, 0, sizeof(t));
    t.target.handle = 0;
    t.code = 1;
    t.data_size = sizeof(fbo);
    t.offsets_size = sizeof(bsize_t);
    t.data.ptr.buffer = (bptr_t)(uintptr_t)&fbo;
    t.data.ptr.offsets = (bptr_t)(uintptr_t)&off;

    memset(wbuf, 0, sizeof(wbuf));
    wbuf[0] = BC_TRANSACTION;
    memcpy((uint8_t *)wbuf + 4, &t, sizeof(t));

    used = 0;
    rc = wr(wbuf, 4 + (int)sizeof(t), rbuf, sizeof(rbuf), &used);
    printf("[b] BC_TRANSACTION(handle0) rc=%d used=%d\n", rc, used);
    if (used) dump_read(rbuf, used);

    /* 再读一次，看有没有还没取的 BR_* */
    used = 0;
    rc = wr(NULL, 0, rbuf, sizeof(rbuf), &used);
    printf("[b] drain rc=%d used=%d\n", rc, used);
    if (used) dump_read(rbuf, used);

    printf("[b] done\n");
    return 0;
}
