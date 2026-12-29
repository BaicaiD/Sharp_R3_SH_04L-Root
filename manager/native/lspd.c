/* lspd — SH-04L 用户态临时 root daemon
 *
 * 由 lsp_gl 提权后以 root 拉起:
 *   LSP_EXEC_CMD="/data/local/tmp/lspd/lspd <manager_uid>" ./lsp_gl --lsp
 *
 * 职责:
 *   - 监听 abstract socket "\0lsp_su"
 *   - SO_PEERCRED 取调用方 uid，按白名单授权 exec（su 语义）
 *   - grant/revoke/list/status/log/stop 管理接口（仅 uid 0 / 2000 / manager）
 *   - exec: fork 子进程 setresuid(0,0,0)+execvp，IO 经 SCM_RIGHTS 传递
 *
 * 重启后一切失效（内核态 root 不持久），需重新提权。
 */
#include "lsp_proto.h"

#include <stdarg.h>
#include <signal.h>
#include <time.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <grp.h>

#define GRANTS_FILE LSPD_DIR "/grants"
#define LOG_FILE    LSPD_DIR "/lspd.log"
#define PID_FILE    LSPD_DIR "/lspd.pid"
#define MAX_LINE    8192
#define MAX_ARGS    256

static int g_manager_uid = -1;
static FILE *g_log = NULL;

static void logmsg(const char *fmt, ...) {
  if (!g_log) return;
  time_t t = time(NULL);
  struct tm tm;
  localtime_r(&t, &tm);
  char ts[32];
  strftime(ts, sizeof(ts), "%m-%d %H:%M:%S", &tm);
  fprintf(g_log, "[%s] ", ts);
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_log, fmt, ap);
  va_end(ap);
  fputc('\n', g_log);
  fflush(g_log);
}

static int uid_is_mgmt(int uid) {
  return uid == 0 || uid == 2000 || (g_manager_uid >= 0 && uid == g_manager_uid);
}

static int uid_granted(int uid) {
  FILE *f = fopen(GRANTS_FILE, "r");
  if (!f) return 0;
  char line[64];
  int ok = 0;
  while (fgets(line, sizeof(line), f)) {
    if ((int)strtol(line, NULL, 10) == uid) { ok = 1; break; }
  }
  fclose(f);
  return ok;
}

static int uid_allowed_exec(int uid) {
  return uid_is_mgmt(uid) || uid_granted(uid);
}

static void reply(int conn, const char *fmt, ...) {
  char buf[MAX_LINE];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  lsp_write_all(conn, buf, strlen(buf));
}

/* ---- 管理请求 ---- */

static void grants_rewrite(int uid, int add) {
  int uids[1024];
  int n = 0;
  FILE *f = fopen(GRANTS_FILE, "r");
  if (f) {
    char line[64];
    while (n < 1024 && fgets(line, sizeof(line), f)) {
      int u = (int)strtol(line, NULL, 10);
      if (u > 0 && u != uid) uids[n++] = u;
    }
    fclose(f);
  }
  if (add && n < 1024) uids[n++] = uid;
  f = fopen(GRANTS_FILE, "w");
  if (!f) return;
  for (int i = 0; i < n; i++) fprintf(f, "%d\n", uids[i]);
  fclose(f);
}

static int count_grants(void) {
  FILE *f = fopen(GRANTS_FILE, "r");
  if (!f) return 0;
  char line[64];
  int n = 0;
  while (fgets(line, sizeof(line), f)) n++;
  fclose(f);
  return n;
}

static void handle_mgmt(int conn, const char *line, int uid) {
  if (!strcmp(line, "ping")) {
    reply(conn, "pong\n");
  } else if (!strcmp(line, "status")) {
    char enf[8] = "?";
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
    if (fd >= 0) {
      ssize_t r = read(fd, enf, sizeof(enf) - 1);
      if (r > 0) enf[r] = 0;
      close(fd);
    }
    reply(conn,
          "lspd 1.0 (SH-04L userspace temporary root)\n"
          "daemon_uid=0\ndaemon_pid=%d\nselinux_enforce=%s\n"
          "manager_uid=%d\ngrants=%d\n",
          (int)getpid(), enf, g_manager_uid, count_grants());
  } else if (!strcmp(line, "list")) {
    FILE *f = fopen(GRANTS_FILE, "r");
    if (f) {
      char l[64];
      while (fgets(l, sizeof(l), f)) {
        int u = (int)strtol(l, NULL, 10);
        if (u > 0) reply(conn, "grant\t%d\n", u);
      }
      fclose(f);
    }
    reply(conn, "end\n");
  } else if (!strncmp(line, "grant\t", 6) || !strncmp(line, "revoke\t", 7)) {
    int add = line[0] == 'g';
    int u = (int)strtol(line + (add ? 6 : 7), NULL, 10);
    if (!uid_is_mgmt(uid)) {
      reply(conn, "ERR permission denied (uid=%d)\n", uid);
    } else if (u <= 0 || u == 2000 || u == 0) {
      reply(conn, "ERR invalid uid %d\n", u);
    } else {
      grants_rewrite(u, add);
      logmsg("%s uid=%d by uid=%d", add ? "grant" : "revoke", u, uid);
      reply(conn, "OK %s %d\n", add ? "granted" : "revoked", u);
    }
  } else if (!strncmp(line, "log\t", 4) || !strcmp(line, "log")) {
    int n = 100;
    if (line[3] == '\t') n = (int)strtol(line + 4, NULL, 10);
    if (n <= 0 || n > 5000) n = 100;
    FILE *f = fopen(LOG_FILE, "r");
    if (!f) { reply(conn, "(no log)\n"); return; }
    /* 环形缓存最后 n 行 */
    char **ring = calloc((size_t)n, sizeof(char *));
    int pos = 0, total = 0;
    char l[MAX_LINE];
    while (fgets(l, sizeof(l), f)) {
      free(ring[pos]);
      ring[pos] = strdup(l);
      pos = (pos + 1) % n;
      total++;
    }
    fclose(f);
    int start = total < n ? 0 : pos;
    int cnt = total < n ? total : n;
    for (int i = 0; i < cnt; i++) {
      const char *s = ring[(start + i) % n];
      if (s) lsp_write_all(conn, s, strlen(s));
    }
    for (int i = 0; i < n; i++) free(ring[i]);
    free(ring);
  } else if (!strcmp(line, "stop")) {
    if (!uid_is_mgmt(uid)) {
      reply(conn, "ERR permission denied (uid=%d)\n", uid);
    } else {
      logmsg("stop requested by uid=%d", uid);
      reply(conn, "OK stopping\n");
      unlink(PID_FILE);
      exit(0);
    }
  } else {
    reply(conn, "ERR unknown request\n");
  }
}

/* ---- exec 请求（在 fork 出的 handler 进程里执行） ---- */

static void handle_exec(int conn, char *line, int peer_uid) {
  /* line: exec\t<cwd>\t<argv0>\t<argv1>... */
  char *fields[MAX_ARGS + 2];
  int nf = 0;
  char *save = NULL;
  for (char *tok = strtok_r(line, "\t", &save); tok && nf < MAX_ARGS + 1;
       tok = strtok_r(NULL, "\t", &save))
    fields[nf++] = tok;
  /* fields[0]="exec", fields[1]=cwd, fields[2..]=argv */
  if (nf < 3) {
    reply(conn, "Dbad exec request\n");
    return;
  }
  const char *cwd = fields[1];
  char **argv = &fields[2];
  int argc = nf - 2;
  argv[argc] = NULL;

  if (!uid_allowed_exec(peer_uid)) {
    logmsg("DENY exec uid=%d cmd=%s", peer_uid, argv[0]);
    reply(conn, "Duid %d not granted (use LSP Root Manager to grant)\n", peer_uid);
    return;
  }

  int io[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, io) < 0) {
    reply(conn, "Dsocketpair failed errno=%d\n", errno);
    return;
  }
  if (lsp_send_fd(conn, io[1]) < 0) {
    reply(conn, "Dsend fd failed\n");
    close(io[0]);
    close(io[1]);
    return;
  }
  close(io[1]);

  signal(SIGCHLD, SIG_DFL); /* handler 内要 waitpid 自己的子进程 */
  pid_t pid = fork();
  if (pid < 0) {
    reply(conn, "Dfork failed errno=%d\n", errno);
    close(io[0]);
    return;
  }
  if (pid == 0) {
    close(conn);
    dup2(io[0], 0);
    dup2(io[0], 1);
    dup2(io[0], 2);
    if (io[0] > 2) close(io[0]);
    setgroups(0, NULL);
    setresgid(0, 0, 0);
    setresuid(0, 0, 0);
    if (cwd[0] && strcmp(cwd, "-") != 0) {
      if (chdir(cwd) != 0) { /* cwd 不可用时退回 / */
        chdir("/");
      }
    }
    execvp(argv[0], argv);
    fprintf(stderr, "lspd: exec %s failed: %s\n", argv[0], strerror(errno));
    _exit(127);
  }
  close(io[0]);

  char joined[1024];
  int off = 0;
  for (int i = 0; i < argc && off < (int)sizeof(joined) - 2; i++)
    off += snprintf(joined + off, sizeof(joined) - off, "%s%s", i ? " " : "", argv[i]);
  joined[off] = 0;
  logmsg("exec uid=%d pid=%d: %s", peer_uid, (int)pid, joined);

  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  int code = WIFEXITED(status) ? WEXITSTATUS(status)
                             : (128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0));
  uint32_t le = (uint32_t)code; /* arm64 小端 */
  lsp_write_all(conn, &le, 4);
  logmsg("exec pid=%d exit=%d", (int)pid, code);
}

/* ---- 启动 ---- */

static void daemonize(void) {
  pid_t p = fork();
  if (p < 0) _exit(1);
  if (p > 0) _exit(0);
  setsid();
  p = fork();
  if (p < 0) _exit(1);
  if (p > 0) _exit(0);
  if (chdir("/") != 0) {}
  umask(077);
  int dn = open("/dev/null", O_RDWR);
  if (dn >= 0) {
    dup2(dn, 0);
    if (dn > 0) close(dn);
  }
  g_log = fopen(LOG_FILE, "a");
  if (!g_log) g_log = fopen("/dev/null", "w");
  /* 日志允许 shell 读取（便于重启后排障）；grants 仍为 0600 */
  fchmod(fileno(g_log), 0644);
  dup2(fileno(g_log), 1);
  dup2(fileno(g_log), 2);
}

int main(int argc, char **argv) {
  if (getuid() != 0) {
    fprintf(stderr, "lspd: must be started as root via lsp_gl LSP_EXEC_CMD\n");
    return 1;
  }
  if (argc > 1) g_manager_uid = (int)strtol(argv[1], NULL, 10);

  mkdir(LSPD_DIR, 0755);

  int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (lfd < 0) {
    fprintf(stderr, "lspd: socket errno=%d\n", errno);
    return 1;
  }
  struct sockaddr_un sa;
  socklen_t slen = lsp_abstract_addr(&sa, LSP_SOCK_NAME);
  if (bind(lfd, (struct sockaddr *)&sa, slen) < 0) {
    if (errno == EADDRINUSE) {
      printf("lspd already running\n");
      return 0;
    }
    fprintf(stderr, "lspd: bind errno=%d\n", errno);
    return 1;
  }
  if (listen(lfd, 16) < 0) {
    fprintf(stderr, "lspd: listen errno=%d\n", errno);
    return 1;
  }

  daemonize();

  FILE *pf = fopen(PID_FILE, "w");
  if (pf) {
    fprintf(pf, "%d\n", (int)getpid());
    fclose(pf);
  }
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_IGN); /* handler 进程自动回收 */
  logmsg("lspd started pid=%d manager_uid=%d", (int)getpid(), g_manager_uid);

  for (;;) {
    int conn = accept(lfd, NULL, NULL);
    if (conn < 0) {
      if (errno == EINTR) continue;
      logmsg("accept failed errno=%d", errno);
      break;
    }
    struct ucred cr = {0};
    socklen_t cl = sizeof(cr);
    if (getsockopt(conn, SOL_SOCKET, SO_PEERCRED, &cr, &cl) < 0) {
      close(conn);
      continue;
    }
    char line[MAX_LINE];
    ssize_t n = lsp_read_line(conn, line, sizeof(line), 5);
    if (n <= 0) {
      close(conn);
      continue;
    }
    if (!strncmp(line, "exec\t", 5)) {
      pid_t h = fork();
      if (h == 0) {
        close(lfd);
        handle_exec(conn, line, (int)cr.uid);
        close(conn);
        _exit(0);
      }
      close(conn); /* 主循环不持有 exec 连接 */
    } else {
      handle_mgmt(conn, line, (int)cr.uid);
      close(conn);
    }
  }
  close(lfd);
  unlink(PID_FILE);
  return 0;
}