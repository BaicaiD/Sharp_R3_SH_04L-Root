/*
 * The gaps between these sources and a modern NDK sysroot.
 *
 * All of them are the same shape: things glibc's headers leak transitively and bionic's do not, so the
 * files compile against the glibc the author used and not against the NDK.
 *
 *  - `uint` (sys/types.h) and the `__u64`/`__u32` kernel aliases (linux/types.h) are used bare.
 *  - `__user` is the sparse annotation; on a normal build it is empty but must at least exist.
 *  - The sources carry their own `cpu_set_t` plus `CPU_SET`/`CPU_ZERO`, written for an NDK that had
 *    neither. Current bionic has both, so the local typedef collides; the guard added in
 *    adreno_kernel.c keys on `CPU_ZERO`.
 *
 * Forced in with -include so only that one guard touches an upstream file.
 */
#ifndef OPENEXPLOIT_KGSL_COMPAT_H
#define OPENEXPLOIT_KGSL_COMPAT_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <linux/types.h>

#ifndef __user
#define __user
#endif

#ifndef PAGE_SIZE
#define PAGE_SIZE ((size_t)sysconf(_SC_PAGESIZE))
#endif

#endif