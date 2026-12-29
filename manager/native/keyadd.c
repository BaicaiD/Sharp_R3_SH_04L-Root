/* keyadd — 向 builtin_trusted_keys 注入模块签名证书（需 root + restrict_link 已被清零）
 *
 * 用法: keyadd <cert.der> [description]
 * 自动从 /proc/keys 找 .builtin_trusted_keys 的 serial，然后 add_key(2)。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>

#ifndef __NR_add_key
#define __NR_add_key 217 /* arm64 */
#endif
#ifndef KEY_SPEC_PROCESS_KEYRING
#define KEY_SPEC_PROCESS_KEYRING -2
#endif

static long find_builtin_serial(void) {
  FILE *f = fopen("/proc/keys", "r");
  if (!f) { perror("/proc/keys"); return -1; }
  char line[512];
  long serial = -1;
  while (fgets(line, sizeof(line), f)) {
    if (strstr(line, "builtin_trusted_keys")) {
      serial = strtol(line, NULL, 16);
      break;
    }
  }
  fclose(f);
  return serial;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: keyadd <cert.der> [description]\n");
    return 2;
  }
  const char *desc = argc > 2 ? argv[2] : "lsp_module_signing";
  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror(argv[1]); return 1; }
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  void *buf = malloc(sz);
  if (fread(buf, 1, sz, f) != (size_t)sz) { fprintf(stderr, "read fail\n"); return 1; }
  fclose(f);

  long serial = find_builtin_serial();
  if (serial <= 0) {
    fprintf(stderr, "keyadd: .builtin_trusted_keys not found in /proc/keys\n");
    return 1;
  }
  fprintf(stderr, "keyadd: builtin keyring serial=%ld\n", serial);

  long ret = syscall(__NR_add_key, "asymmetric", desc, buf, sz, serial);
  if (ret < 0) {
    perror("add_key");
    return 1;
  }
  printf("added key serial=%ld\n", ret);
  return 0;
}