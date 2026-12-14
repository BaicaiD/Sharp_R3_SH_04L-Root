/* kgsl_surface.c —— 用 shell 身份逐项打 kgsl ioctl，看 SELinux 到底放行哪些入口
 *
 * 目的：在挑下一个 CVE 之前先量出"能进哪些门"。
 *   0x02 GETPROPERTY     基础可用性
 *   0x13 DRAWCTXT_CREATE 建 GPU 上下文（命令流的门票）
 *   0x45 GPUOBJ_ALLOC    建 kgsl_mem_entry（kmalloc-512，见下）
 *   0x47 GPUOBJ_INFO     回读 gpuaddr/va
 *   0x4A GPU_COMMAND     提交命令（VBO/sparse 绑定的前提）
 *   0x50 SPARSE_PHYS_ALLOC / 0x52 SPARSE_VIRT_ALLOC / 0x54 SPARSE_BIND
 *                        sparse 绑定树路径（_sparse_add_to_bind_tree，
 *                        cur_bindings / bind_tree 就在这里）
 *   0x46/0x51/0x53 释放
 *
 * sizeof(struct kgsl_mem_entry)（arm64 手算）≈ 0x138 = 312 ⇒ **kmalloc-512**
 *   kref 4 | memdesc 0x88 | priv_data | rb_node | id | priv | pending_free
 *   metadata[65] | work_struct 0x20 | bind_lock | rb_root
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>

#define KGSL_IOC_TYPE 0x09

struct kgsl_device_getproperty { unsigned int type; void *value; unsigned int sizebytes; };
struct kgsl_drawctxt_create { unsigned int flags; unsigned int drawctxt_id; };
struct kgsl_gpuobj_alloc {
    uint64_t size, flags, va_len, mmapsize;
    unsigned int id, metadata_len;
    uint64_t metadata;
};
struct kgsl_gpuobj_info {
    uint64_t gpuaddr, flags, size, va_len, va_addr;
    unsigned int id;
};
struct kgsl_gpuobj_free {
    uint64_t flags;
    uint64_t priv;
    unsigned int id, type, len;
};
struct kgsl_gpu_command {
    uint64_t flags;
    uint64_t cmdlist;
    unsigned int cmdsize, numcmds;
    uint64_t objlist;
    unsigned int objsize, numobjs;
    uint64_t synclist;
    unsigned int syncsize, numsyncs;
    unsigned int context_id, timestamp;
};
struct kgsl_sparse_phys_alloc { uint64_t size, pagesize, flags; unsigned int id; };
struct kgsl_sparse_virt_alloc { uint64_t size, pagesize, flags, gpuaddr; unsigned int id; };
struct kgsl_sparse_bind { uint64_t list; unsigned int id, size, count; };
struct kgsl_sparse_bind_object {
    uint64_t offset, size, gpuaddr, flags;
    unsigned int id, pad;
};

#define IOCTL_KGSL_DEVICE_GETPROPERTY _IOWR(KGSL_IOC_TYPE, 0x02, struct kgsl_device_getproperty)
#define IOCTL_KGSL_DRAWCTXT_CREATE    _IOWR(KGSL_IOC_TYPE, 0x13, struct kgsl_drawctxt_create)
#define IOCTL_KGSL_GPUOBJ_ALLOC       _IOWR(KGSL_IOC_TYPE, 0x45, struct kgsl_gpuobj_alloc)
#define IOCTL_KGSL_GPUOBJ_FREE        _IOW (KGSL_IOC_TYPE, 0x46, struct kgsl_gpuobj_free)
#define IOCTL_KGSL_GPUOBJ_INFO        _IOWR(KGSL_IOC_TYPE, 0x47, struct kgsl_gpuobj_info)
#define IOCTL_KGSL_GPU_COMMAND        _IOWR(KGSL_IOC_TYPE, 0x4A, struct kgsl_gpu_command)
#define IOCTL_KGSL_SPARSE_PHYS_ALLOC  _IOWR(KGSL_IOC_TYPE, 0x50, struct kgsl_sparse_phys_alloc)
#define IOCTL_KGSL_SPARSE_PHYS_FREE   _IOW (KGSL_IOC_TYPE, 0x51, struct kgsl_gpuobj_free)
#define IOCTL_KGSL_SPARSE_VIRT_ALLOC  _IOWR(KGSL_IOC_TYPE, 0x52, struct kgsl_sparse_virt_alloc)
#define IOCTL_KGSL_SPARSE_VIRT_FREE   _IOW (KGSL_IOC_TYPE, 0x53, struct kgsl_gpuobj_free)
#define IOCTL_KGSL_SPARSE_BIND        _IOW (KGSL_IOC_TYPE, 0x54, struct kgsl_sparse_bind)

#define KGSL_MEMFLAGS_GPUREADWRITE 0x1000000ULL
#define KGSL_MEMFLAGS_SPARSE_PHYS  0x20000000ULL
#define KGSL_MEMFLAGS_SPARSE_VIRT  0x40000000ULL
#define KGSL_SPARSE_BIND           0x1ULL

static int g_fd = -1;

static int do_ioctl(const char *name, unsigned long req, void *arg)
{
    errno = 0;
    int r = ioctl(g_fd, req, arg);
    int e = errno;
    printf("%-28s ret=%d errno=%d (%s)\n", name, r, r < 0 ? e : 0,
           r < 0 ? strerror(e) : "ok");
    return r;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[kgsl] uid=%d euid=%d gid=%d\n", getuid(), geteuid(), getgid());

    g_fd = open("/dev/kgsl-3d0", O_RDWR);
    if (g_fd < 0) {
        printf("[kgsl] open failed errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }
    printf("[kgsl] open /dev/kgsl-3d0 fd=%d\n", g_fd);

    /* 0x02 GPU_VERSION */
    struct kgsl_device_getproperty gp;
    memset(&gp, 0, sizeof(gp));
    unsigned int version = 0;
    gp.type = 0x01;                 /* KGSL_PROP_GPU_VERSION? 只做可用性探测 */
    gp.value = &version;
    gp.sizebytes = sizeof(version);
    do_ioctl("GETPROPERTY(0x02)", IOCTL_KGSL_DEVICE_GETPROPERTY, &gp);
    printf("        version=0x%08x\n", version);

    /* 0x13 建上下文 */
    struct kgsl_drawctxt_create dc;
    memset(&dc, 0, sizeof(dc));
    /* adreno_drawctxt_create: 必须同时带 PREAMBLE(0x10) 与 NO_GMEM_ALLOC(0x2)，
     * 否则 "legacy context switch not supported" -> -EINVAL */
    dc.flags = 0x12;
    int r = do_ioctl("DRAWCTXT_CREATE(0x13)", IOCTL_KGSL_DRAWCTXT_CREATE, &dc);
    unsigned int ctxt = dc.drawctxt_id;
    printf("        ctxt_id=0x%x\n", ctxt);

    /* 0x45 普通对象 */
    struct kgsl_gpuobj_alloc ga;
    memset(&ga, 0, sizeof(ga));
    ga.size = 0x1000;
    ga.flags = KGSL_MEMFLAGS_GPUREADWRITE;
    r = do_ioctl("GPUOBJ_ALLOC(0x45)", IOCTL_KGSL_GPUOBJ_ALLOC, &ga);
    printf("        id=0x%x va_len=0x%llx mmapsize=0x%llx\n", ga.id,
           (unsigned long long)ga.va_len, (unsigned long long)ga.mmapsize);

    if (ga.id) {
        struct kgsl_gpuobj_info gi;
        memset(&gi, 0, sizeof(gi));
        gi.id = ga.id;
        do_ioctl("GPUOBJ_INFO(0x47)", IOCTL_KGSL_GPUOBJ_INFO, &gi);
        printf("        gpuaddr=0x%llx size=0x%llx va_addr=0x%llx\n",
               (unsigned long long)gi.gpuaddr, (unsigned long long)gi.size,
               (unsigned long long)gi.va_addr);
    }

    /* 0x4A 提交命令（零命令，只验证门是否开着） */
    struct kgsl_gpu_command gc;
    memset(&gc, 0, sizeof(gc));
    gc.context_id = ctxt;
    do_ioctl("GPU_COMMAND(0x4A)", IOCTL_KGSL_GPU_COMMAND, &gc);

    /* 0x50 / 0x52 sparse */
    struct kgsl_sparse_phys_alloc sp;
    memset(&sp, 0, sizeof(sp));
    sp.size = 0x10000;
    sp.pagesize = 0x1000;
    sp.flags = KGSL_MEMFLAGS_SPARSE_PHYS | KGSL_MEMFLAGS_GPUREADWRITE;
    do_ioctl("SPARSE_PHYS_ALLOC(0x50)", IOCTL_KGSL_SPARSE_PHYS_ALLOC, &sp);
    printf("        phys_id=0x%x\n", sp.id);

    struct kgsl_sparse_virt_alloc sv;
    memset(&sv, 0, sizeof(sv));
    sv.size = 0x10000;
    sv.pagesize = 0x1000;
    sv.flags = KGSL_MEMFLAGS_SPARSE_VIRT | KGSL_MEMFLAGS_GPUREADWRITE;
    do_ioctl("SPARSE_VIRT_ALLOC(0x52)", IOCTL_KGSL_SPARSE_VIRT_ALLOC, &sv);
    printf("        virt_id=0x%x gpuaddr=0x%llx\n", sv.id, (unsigned long long)sv.gpuaddr);

    /* 0x54 绑定：phys 进 virt 的 bind_tree（cur_bindings++） */
    if (sv.id && sp.id) {
        struct kgsl_sparse_bind_object bo;
        memset(&bo, 0, sizeof(bo));
        bo.offset = 0;
        bo.size = 0x1000;
        bo.flags = KGSL_SPARSE_BIND;
        bo.id = sp.id;
        struct kgsl_sparse_bind sb;
        memset(&sb, 0, sizeof(sb));
        sb.list = (uint64_t)(uintptr_t)&bo;
        sb.id = sv.id;
        sb.size = 0x1000;
        sb.count = 1;
        do_ioctl("SPARSE_BIND(0x54)", IOCTL_KGSL_SPARSE_BIND, &sb);
    }

    /* 清理 */
    if (sv.id) {
        struct kgsl_gpuobj_free f;
        memset(&f, 0, sizeof(f));
        f.id = sv.id;
        do_ioctl("SPARSE_VIRT_FREE(0x53)", IOCTL_KGSL_SPARSE_VIRT_FREE, &f);
    }
    if (sp.id) {
        struct kgsl_gpuobj_free f;
        memset(&f, 0, sizeof(f));
        f.id = sp.id;
        do_ioctl("SPARSE_PHYS_FREE(0x51)", IOCTL_KGSL_SPARSE_PHYS_FREE, &f);
    }
    if (ga.id) {
        struct kgsl_gpuobj_free f;
        memset(&f, 0, sizeof(f));
        f.id = ga.id;
        do_ioctl("GPUOBJ_FREE(0x46)", IOCTL_KGSL_GPUOBJ_FREE, &f);
    }
    if (ctxt) {
        unsigned int c = ctxt;
        errno = 0;
        int rr = ioctl(g_fd, _IOW(KGSL_IOC_TYPE, 0x14, unsigned int), &c);
        printf("%-28s ret=%d errno=%d (%s)\n", "DRAWCTXT_DESTROY(0x14)", rr,
               rr < 0 ? errno : 0, rr < 0 ? strerror(errno) : "ok");
    }

    close(g_fd);
    printf("[kgsl] done\n");
    return 0;
}
