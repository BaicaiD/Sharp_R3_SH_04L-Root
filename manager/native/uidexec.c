/* uidexec — 测试辅助：以指定 uid 运行程序（需 root 调用）
 * 用法: uidexec <uid> <program> [args...]
 * 仅用于验证 lspd 白名单拒绝/放行逻辑。
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <grp.h>

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: uidexec <uid> <program> [args...]\n");
    return 2;
  }
  int uid = atoi(argv[1]);
  setgroups(0, NULL);
  if (setresgid(uid, uid, uid) != 0 || setresuid(uid, uid, uid) != 0) {
    perror("setresuid");
    return 1;
  }
  execvp(argv[2], &argv[2]);
  perror("execvp");
  return 127;
}