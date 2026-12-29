/* lspctl — lspd 管理 CLI（shell/adb 下使用）
 *
 *   lspctl status          daemon 状态
 *   lspctl list            已授权 uid 列表
 *   lspctl grant <uid>     授权某 uid 使用 su
 *   lspctl revoke <uid>    撤销授权
 *   lspctl log [n]         最近 n 行日志（默认 100）
 *   lspctl stop            停止 daemon（本次开机内的 root 会话结束）
 *   lspctl ping            探测 daemon 是否存活
 */
#include "lsp_proto.h"

static void usage(void) {
  fprintf(stderr,
          "usage: lspctl <status|list|grant UID|revoke UID|log [N]|stop|ping>\n");
}

int main(int argc, char **argv) {
  if (argc < 2) {
    usage();
    return 2;
  }
  char req[MAX_LINE_SAFE];
  int off = 0;
  const char *op = argv[1];
  if (!strcmp(op, "grant") || !strcmp(op, "revoke")) {
    if (argc < 3) {
      usage();
      return 2;
    }
    off = snprintf(req, sizeof(req), "%s\t%s\n", op, argv[2]);
  } else if (!strcmp(op, "log")) {
    off = snprintf(req, sizeof(req), "log\t%s\n", argc > 2 ? argv[2] : "100");
  } else if (!strcmp(op, "status") || !strcmp(op, "list") ||
             !strcmp(op, "stop") || !strcmp(op, "ping")) {
    off = snprintf(req, sizeof(req), "%s\n", op);
  } else {
    usage();
    return 2;
  }
  if (off < 0 || (size_t)off >= sizeof(req)) {
    fprintf(stderr, "lspctl: request too long\n");
    return 2;
  }

  int conn = lsp_connect();
  if (conn < 0) {
    fprintf(stderr, "lspctl: lspd not running (run the exploit first)\n");
    return 1;
  }
  if (lsp_write_all(conn, req, (size_t)off) < 0) {
    fprintf(stderr, "lspctl: send failed\n");
    close(conn);
    return 1;
  }
  char buf[8192];
  ssize_t n;
  while ((n = read(conn, buf, sizeof(buf))) > 0) {
    lsp_write_all(1, buf, (size_t)n);
  }
  close(conn);
  return 0;
}