/* keytest.c —— 10 行探针：确认本机 add_key(user) 是否可用（用于 kmalloc-256 喷） */
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#define KEY_SPEC_PROCESS_KEYRING (-2)
int main(void) {
    char buf[240];
    memset(buf, 0x41, sizeof(buf));
    errno = 0;
    long r = syscall(__NR_add_key, "user", "k.64560", buf, (size_t)sizeof(buf),
                     (unsigned long)KEY_SPEC_PROCESS_KEYRING);
    printf("add_key(user,240) ret=%ld errno=%d (%s)\n", r, errno, strerror(errno));
    return 0;
}
