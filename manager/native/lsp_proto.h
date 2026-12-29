/* lsp_proto.h — lspd / su / lspctl 共享的协议与 socket 工具
 *
 * 控制通道: abstract unix socket "\0lsp_su"
 * 请求: 一行文本, \n 结尾, 字段以 \t 分隔
 *   exec\t<cwd>\t<argv0>\t<argv1>...   以 root 执行 (IO 走 SCM_RIGHTS 传来的 fd)
 *   status | list | grant\t<uid> | revoke\t<uid> | log\t<n> | stop | ping
 * exec 应答: 1 字节 'K' + SCM_RIGHTS(io fd), 或 'D' + 原因行;
 *           子进程结束后控制通道再发 4 字节小端退出码。
 */
#ifndef LSP_PROTO_H
#define LSP_PROTO_H

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stddef.h>

#define LSPD_DIR   "/data/local/tmp/lspd"
#define LSP_SOCK_NAME "lsp_su"
#define MAX_LINE_SAFE 16384

static inline socklen_t lsp_abstract_addr(struct sockaddr_un *sa, const char *name) {
  memset(sa, 0, sizeof(*sa));
  sa->sun_family = AF_UNIX;
  sa->sun_path[0] = '\0'; /* abstract namespace */
  strncpy(sa->sun_path + 1, name, sizeof(sa->sun_path) - 2);
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));
}

static inline int lsp_connect(void) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  struct sockaddr_un sa;
  socklen_t len = lsp_abstract_addr(&sa, LSP_SOCK_NAME);
  if (connect(fd, (struct sockaddr *)&sa, len) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static inline int lsp_write_all(int fd, const void *buf, size_t n) {
  const char *p = (const char *)buf;
  while (n) {
    ssize_t w = write(fd, p, n);
    if (w < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (w == 0) return -1;
    p += w;
    n -= (size_t)w;
  }
  return 0;
}

/* 读一行（不含 \n），超时秒数 timeout_s（0=无限）。返回长度，-1 失败/EOF。 */
static inline ssize_t lsp_read_line(int fd, char *buf, size_t cap, int timeout_s) {
  if (timeout_s > 0) {
    struct timeval tv = {timeout_s, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  }
  size_t n = 0;
  while (n + 1 < cap) {
    char c;
    ssize_t r = read(fd, &c, 1);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (r == 0) break;
    if (c == '\n') break;
    buf[n++] = c;
  }
  buf[n] = '\0';
  return (ssize_t)n;
}

/* 发送 1 字节 ack 'K' 并附带 fd（SCM_RIGHTS） */
static inline int lsp_send_fd(int sock, int fd) {
  char c = 'K';
  struct iovec iov = {.iov_base = &c, .iov_len = 1};
  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
  } u;
  memset(&u, 0, sizeof(u));
  struct msghdr msg = {0};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = u.buf;
  msg.msg_controllen = sizeof(u.buf);
  struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cm), &fd, sizeof(int));
  ssize_t r;
  do {
    r = sendmsg(sock, &msg, 0);
  } while (r < 0 && errno == EINTR);
  return r == 1 ? 0 : -1;
}

/* 接收 1 字节 ack；若为 'K' 则取出附带的 fd。返回 fd，-1 拒绝/失败。 */
static inline int lsp_recv_fd(int sock) {
  char c = 0;
  struct iovec iov = {.iov_base = &c, .iov_len = 1};
  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
  } u;
  memset(&u, 0, sizeof(u));
  struct msghdr msg = {0};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = u.buf;
  msg.msg_controllen = sizeof(u.buf);
  ssize_t r;
  do {
    r = recvmsg(sock, &msg, 0);
  } while (r < 0 && errno == EINTR);
  if (r != 1) return -1;
  if (c != 'K') return -1;
  struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
  if (!cm || cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS ||
      cm->cmsg_len != CMSG_LEN(sizeof(int)))
    return -1;
  int fd = -1;
  memcpy(&fd, CMSG_DATA(cm), sizeof(int));
  return fd;
}

#endif /* LSP_PROTO_H */