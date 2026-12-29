/* kopatch — 把 .ko 的未定义符号改写为 SHN_ABS 绝对地址（Kagerou patch_ko.py 的 C 移植）
 *
 * 用法: kopatch <in.ko> <syms.txt> <kbase_hex> <out.ko>
 *   syms.txt 每行: "<name> <offset_from_text_hex>"
 *
 * 原理: 4.14 内核不导出 BakaSU 需要的 ~226 个符号，且 CONFIG_MODULE_FORCE_LOAD=n。
 * 把每个未定义符号的 st_shndx 改成 SHN_ABS、st_value 改成 kbase+offset，
 * 模块加载器就把它当本地定义直接重定位，绕过导出表与 CRC 检查。
 * 模块自带空 __versions 节（MODPOST 生成），check_version 对每个符号
 * 找不到版本条目时 pr_warn_once 后放行，故无需 Module.symvers。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define SHN_ABS 0xFFF1
#define SHT_SYMTAB 2

typedef struct { char name[128]; uint64_t off; } sym_t;

static sym_t *syms;
static int nsyms;

static int load_syms(const char *path) {
  FILE *f = fopen(path, "r");
  if (!f) { perror(path); return -1; }
  int cap = 4096;
  syms = malloc(cap * sizeof(sym_t));
  char line[256];
  while (fgets(line, sizeof(line), f)) {
    char name[128]; char off[64];
    if (sscanf(line, "%127s %63s", name, off) != 2) continue;
    if (nsyms >= cap) { cap *= 2; syms = realloc(syms, cap * sizeof(sym_t)); }
    strncpy(syms[nsyms].name, name, 127);
    syms[nsyms].name[127] = 0;
    syms[nsyms].off = strtoull(off, NULL, 16);
    nsyms++;
  }
  fclose(f);
  return 0;
}

static int find_sym(const char *name, uint64_t *off) {
  for (int i = 0; i < nsyms; i++)
    if (!strcmp(syms[i].name, name)) { *off = syms[i].off; return 1; }
  return 0;
}

static uint16_t rd16(const uint8_t *p) { return p[0] | (p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return p[0] | (p[1]<<8) | (p[2]<<16) | ((uint32_t)p[3]<<24); }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p+4) << 32); }
static void wr16(uint8_t *p, uint16_t v) { p[0]=v&255; p[1]=v>>8; }
static void wr64(uint8_t *p, uint64_t v) { for (int i=0;i<8;i++) p[i]=(v>>(8*i))&255; }

int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: kopatch <in.ko> <syms.txt> <kbase_hex> <out.ko>\n");
    return 2;
  }
  uint64_t kbase = strtoull(argv[3], NULL, 16);
  if (load_syms(argv[2]) < 0) return 1;

  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror(argv[1]); return 1; }
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *data = malloc(sz);
  if (fread(data, 1, sz, f) != (size_t)sz) { fprintf(stderr, "read fail\n"); return 1; }
  fclose(f);

  if (memcmp(data, "\x7f" "ELF", 4) || data[4] != 2 || data[5] != 1) {
    fprintf(stderr, "not ELF64 LE\n"); return 1;
  }
  uint64_t e_shoff = rd64(data + 0x28);
  uint16_t e_shentsize = rd16(data + 0x3A);
  uint16_t e_shnum = rd16(data + 0x3C);

  int patched = 0, unresolved = 0;
  for (int i = 0; i < e_shnum; i++) {
    uint8_t *sh = data + e_shoff + (uint64_t)i * e_shentsize;
    if (rd32(sh + 4) != SHT_SYMTAB) continue;
    uint64_t symoff = rd64(sh + 0x18);
    uint64_t symsz = rd64(sh + 0x20);
    uint64_t entsize = rd64(sh + 0x38) ? rd64(sh + 0x38) : 24;
    uint32_t link = rd32(sh + 0x28);
    uint8_t *strsh = data + e_shoff + (uint64_t)link * e_shentsize;
    uint64_t stroff = rd64(strsh + 0x18);
    for (uint64_t k = 0; k < symsz / entsize; k++) {
      uint8_t *st = data + symoff + k * entsize;
      uint32_t st_name = rd32(st);
      uint16_t st_shndx = rd16(st + 6);
      if (st_shndx != 0 || st_name == 0) continue;
      const char *name = (const char *)(data + stroff + st_name);
      uint64_t off;
      if (!find_sym(name, &off)) {
        fprintf(stderr, "UNRESOLVED: %s\n", name);
        unresolved++;
        continue;
      }
      wr16(st + 6, SHN_ABS);
      wr64(st + 8, kbase + off);
      patched++;
    }
  }

  FILE *o = fopen(argv[4], "wb");
  if (!o) { perror(argv[4]); return 1; }
  fwrite(data, 1, sz, o);
  fclose(o);
  fprintf(stderr, "patched %d symbols, unresolved %d (kbase=%#llx)\n",
          patched, unresolved, (unsigned long long)kbase);
  return unresolved ? 3 : 0;
}