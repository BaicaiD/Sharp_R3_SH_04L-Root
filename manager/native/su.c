/* su — lspd 的 root 客户端（标准 su 语义的子集）
 *
 *   su                 交互式 root shell（socket 承载，行式）
 *   su -c 'command'    以 root 执行一条命令
 *   su -s /path/sh     指定 shell
 *   su -C /dir         指定工作目录
 *
 * 退出码透传。未授权/daemon 未运行时给出明确提示。
 */
#include "lsp_proto.h"

#include <poll.h>
#include <termios.h>
#include <sys/ioctl.h>

static struct termios g_orig_tio;
static int g_tio_saved = 0;

static void restore_tty(void) {
  if (g_tio_saved) {
    tcsetattr(0, TCSANOW, &g_orig_tio);
    g_tio_saved = 0;
  }
}

static void usage(void) {
  fprintf(stderr,
          "usage: su [-c command] [-s shell] [-C cwd]\n"
          "  lspd userspace temporary root (SH-04L)\n");
}

int main(int argc, char **argv) {
  const char *cmd = NULL;
  const char *shell = "/system/bin/sh";
  const char *cwd = NULL;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-c") && i + 1 < argc) {
      cmd = argv[++i];
    } else if (!strcmp(argv[i], "-s") && i + 1 < argc) {
      shell = argv[++i];
    } else if (!strcmp(argv[i], "-C") && i + 1 < argc) {
      cwd = argv[++i];
    } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
      usage();
      return 0;
    } else if (!strcmp(argv[i], "0") || !strcmp(argv[i], "root")) {
      /* 兼容 `su 0 -c ...` 写法，忽略 */
    } else {
      fprintf(stderr, "su: unknown argument: %s\n", argv[i]);
      usage();
      return 2;
    }
  }

  char cwdbuf[512];
  if (!cwd) {
    if (getcwd(cwdbuf, sizeof(cwdbuf))) cwd = cwdbuf;
    else cwd = "/";
  }

  int conn = lsp_connect();
  if (conn < 0) {
    fprintf(stderr,
            "su: lspd not running (temporary root lost after reboot)\n"
            "    open LSP Root Manager and run the exploit first\n");
    return 1;
  }

  /* 组装 exec 请求 */
  char req[MAX_LINE_SAFE];
  int off = snprintf(req, sizeof(req), "exec\t%s\t%s", cwd, shell);
  if (cmd) {
    off += snprintf(req + off, sizeof(req) - off, "\t-c\t%s", cmd);
  }
  if (off < 0 || (size_t)off >= sizeof(req) - 2) {
    fprintf(stderr, "su: command too long\n");
    close(conn);
    return 2;
  }
  req[off++] = '\n';
  if (lsp_write_all(conn, req, (size_t)off) < 0) {
    fprintf(stderr, "su: request failed\n");
    close(conn);
    return 1;
  }

  /* 应答：'K' + SCM_RIGHTS(io fd) 在同一条 sendmsg 里，必须用 recvmsg
   * 一次取出（纯 read() 会丢掉控制消息里的 fd）。拒绝时 daemon 发
   * 'D' + 原因行，lsp_recv_fd 消费 'D' 后返回 -1，再读原因。 */
  int io = lsp_recv_fd(conn);
  if (io < 0) {
    char reason[512];
    ssize_t n = lsp_read_line(conn, reason, sizeof(reason), 5);
    fprintf(stderr, "su: %s\n",
            n > 0 ? reason : "permission denied or daemon error");
    close(conn);
    return 1;
  }

  /* 交互式时把本地 tty 设为 raw，让按键即时透传 */
  if (isatty(0) && !cmd) {
    if (tcgetattr(0, &g_orig_tio) == 0) {
      struct termios raw = g_orig_tio;
      cfmakeraw(&raw);
      tcsetattr(0, TCSANOW, &raw);
      g_tio_saved = 1;
      atexit(restore_tty);
    }
  }

  /* 双向转发 stdin <-> io */
  struct pollfd p[2] = {{.fd = 0, .events = POLLIN}, {.fd = io, .events = POLLIN}};
  char buf[8192];
  for (;;) {
    int pr = poll(p, 2, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (p[0].fd >= 0 && (p[0].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t n = read(0, buf, sizeof(buf));
      if (n <= 0) {
        shutdown(io, SHUT_WR); /* 通知子进程 stdin EOF */
        p[0].fd = -1;
      } else if (lsp_write_all(io, buf, (size_t)n) < 0) {
        p[0].fd = -1;
      }
    }
    if (p[1].fd >= 0 && (p[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t n = read(io, buf, sizeof(buf));
      if (n <= 0) {
        p[1].fd = -1;
      } else {
        lsp_write_all(1, buf, (size_t)n);
      }
    }
    if (p[0].fd < 0 && p[1].fd < 0) break;
  }

  /* 子进程退出码（4 字节小端） */
  uint32_t code = 1;
  size_t got = 0;
  ssize_t r;
  while (got < 4) {
    r = read(conn, (char *)&code + got, 4 - got);
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (r == 0) break;
    got += (size_t)r;
  }
  close(io);
  close(conn);
  restore_tty();
  return got == 4 ? (int)code : 1;
}