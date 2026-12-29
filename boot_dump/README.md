# boot_dump —— SH-04L boot_a 分区提取物（已保存）

> 提取时间：2026-12-29 · 设备：AQUOS R3 SH-04L（`4.14.190-perf #5` / Android 11 / SELinux Enforcing）
> 提取方式：新链 `--lsp` 拿 root + `LSPRIV_PERMISSIVE=1` 临时关闭 SELinux enforcing 后 `dd` 块设备

## 文件清单

| 文件 | 大小 | MD5 | 说明 |
|---|---:|---|---|
| `boot_a.img` | 100,663,296 B（96 MiB） | `ca40ff5db1ddc998aeca0e00aa843805` | `/dev/block/sde28`（`boot_a`）整分区原始镜像 |
| `boot_a.kernel` | 41,814,032 B | `d052c3e89e68ca4f672a7c1b6e9e5107` | boot 头切出的内核：裸 arm64 **Image**（+0x38 处 `ARMd` magic） |
| `boot_a.ramdisk` | 11,942,816 B | `46bce451c85f6322be4a2e25cf1c1d15` | boot 头切出的 ramdisk：**gzip**（`1f 8b 08`） |

SHA-256：

```
1f261b501ccd0c52673f0ddd2e5aacb6a544e9698da2861b42cac50a55bf76bb  boot_a.kernel
16c757b73abc1a86eb7eb074b3dfcfc5906d8031db7be2fee6e051ec8b656bdd  boot_a.ramdisk
5a8e71e969095e26500537c003427dd6ef88c84ac8a8c63147fff12f3ffc7c47  boot_a.img
```

## boot image 头（解析自 `boot_a.img` 前 4096 字节）

```
magic          ANDROID!
header_version 2
page_size      4096
kernel_size    0x27e0810  (41,814,032)
kernel_addr    0x00008000
ramdisk_size   0xb63ba0   (11,942,816)
ramdisk_addr   0x01000000
```

布局（page_size=4096）：`[0x0000] header` → `[0x1000] kernel`（41,814,032 B，到 0x27e1810）
→ 4K 对齐后 `ramdisk`（gzip，11,942,816 B）→ 其余为 second / dtbo / dtb 等。

## 怎么提取出来的（复现步骤）

设备是 A/B 分区：`boot_a -> /dev/block/sde28`，`boot_b -> /dev/block/sde29`，各 196608 扇区（96 MiB）。

```bash
# 1) 用新链拿 root（LSPRIV_PERMISSIVE=1 会把内存里的 selinux enforcing 写 0）
#    并在 root shell 里 dd（输出文件先用 shell 身份建成 0666，绕过 CAP_DAC_OVERRIDE 缺失）

# 普通 shell 身份先建占位文件
adb shell 'touch /data/local/tmp/boot_a.img; chmod 666 /data/local/tmp/boot_a.img'

# root shell（permissive）里读块设备 → 写进那个 0666 文件
adb shell 'cd /data/local/tmp && printf "dd if=/dev/block/sde28 of=/data/local/tmp/boot_a.img bs=1M\nexit\n" \
  | LSPRIV_PERMISSIVE=1 LSP_EXEC_SHELL=1 ./lsp_gl --lsp'

# 2) 取回本机并切分
adb pull /data/local/tmp/boot_a.img boot_a.img
python3 - <<'PY'
import struct
d=open("boot_a.img","rb").read()
ksize,ksize2 = struct.unpack_from("<I",d,8)[0], None
ksize=struct.unpack_from("<I",d,8)[0]
rsize=struct.unpack_from("<I",d,16)[0]
pg=struct.unpack_from("<I",d,36)[0]
open("boot_a.kernel","wb").write(d[pg:pg+ksize])
off=pg+((ksize+pg-1)//pg)*pg
open("boot_a.ramdisk","wb").write(d[off:off+rsize])
PY
```

### 过程中踩到的两点（详见 docs/11 §4）

1. **只拿 root 还不够**：`SELinux enforcing` 下 `shell` 域无权读块设备（`dd /dev/block/sde28` 报 `Permission denied`）。
   需要 `LSPRIV_PERMISSIVE=1` 把 `selinux_state.enforcing` 写 0（内存态，重启恢复）。
2. **root 后 `CapEff` 为 0**：cred 上 `cap_permitted/effective/bset`（`+0x30/+0x38/+0x40`）读回都是 `0x1ffffffffff`，
   但 `exec` 出来的 shell `CapPrm/CapEff` 仍是 0 —— 没有 `CAP_DAC_OVERRIDE`，写 `/data/local/tmp`（属主 shell 2000、0771）会被拒。
   绕过：先用 shell 身份建 `0666` 文件，root 对它按「other」位写入即可；读块设备本身只要 `uid=0`（属主是 root:root 0600）。
   （`CapEff` 在 exec 后丢失的原因尚未查明，见 docs/11 §8 待办。）

> 提取后已把设备上的临时文件删除并重启，SELinux 恢复 `enforcing=1`。

## 备注

- `boot_a.kernel` 是未压缩 arm64 Image，可直接用 `tools/find_kallsyms.py` 复核符号表（与 `~/sym/kernel.elf` 对照）。
- 96 MiB 的 `boot_a.img` 恰好低于 GitHub 单文件 100 MiB 硬限制（100 MiB = 104,857,600 B），因此直接入库；
  如需存 `boot_b` 或更大分区（system/vendor 等），建议用 GitHub Release 附件或 Git LFS。
- 分区表信息来自 `/dev/block/bootdevice/by-name/`（boot_a=sde28, boot_b=sde29, dtbo_a=sde44, dtbo_b=sde45）。
