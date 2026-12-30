# SH-04L 预装精简记录

> 面向 docomo SH-04L（Android 11 / `4.14.190-perf #5`）的**可逆**精简方案。
> 全部操作仅使用 `pm disable-user --user 0`，**不删除 APK、不改动 `/product` 分区**，随时可 `pm enable` 恢复。

## 原则

1. **只停用，不卸载**：系统 APK 仍在原分区，恢复只需一条命令。
2. **避开开机关键链路**：以下三类一律不动
   - 所有 `/product/overlay/` 下的 RRO 资源覆盖包（约 30 个，负责系统主题、栏位、资源）
   - 所有 `android.uid.system` / `PERSISTENT` 常驻服务（省电、指纹、Fota、显示、日志等）
   - 开机向导与防水检测：`jp.co.sharp.android.usbchargingalart`（`Detect moisture`，防水/进水提示页本体）、`jp.co.sharp.android.setupwizard`、`com.google.android.setupwizard`、`jp.co.sharp.android.kittingservice`、`jp.co.sharp.android.kittingsuw`
3. **保留硬件与核心体验**：相机、AQUOS 桌面、FeliCa 钱包（`com.felicanetworks.mfc`）、拨号、短信、移动网络、NFC 设置。

## 已停用清单（共 43 个）

### A. docomo 账户与设置入口（2）

| 包名 | 用途 |
| :--- | :--- |
| `com.nttdocomo.android.accountauthenticator` | 设置中的「docomo 账户」入口（当前无登录账户） |
| `com.nttdocomo.android.docomoset` | 设置中的「docomo service/cloud」入口 |

### B. docomo 推送、云、备份与定位（17）

| 包名 | 用途 |
| :--- | :--- |
| `com.nttdocomo.android.pf.dcmippushaggregator` | IP 推送聚合 |
| `com.nttdocomo.android.pf.dcmwappush` | WAP Push 助手 |
| `com.nttdocomo.android.atf` | AUTO-GPS 自动定位 |
| `com.nttdocomo.android.cloudset` | docomo 云设置 |
| `com.nttdocomo.android.databackup` | docomo 数据备份 |
| `com.nttdocomo.android.accountwipe` | docomo 账户擦除服务 |
| `com.nttdocomo.android.idmanager` | d 账户管理 |
| `com.nttdocomo.android.applicationmanager` | docomo 应用管理与推荐 |
| `com.nttdocomo.android.devicehelp` | 设备帮助 / 远程支持 |
| `com.nttdocomo.android.osv` | 版本检查服务 |
| `com.nttdocomo.android.felicaremotelock` | FeliCa 远程锁定 |
| `com.nttdocomo.android.phonemotion` | 通话动作 |
| `com.nttdocomo.android.voiceeditor` | 语音编辑 |
| `com.nttdocomo.android.screenlockservice` | docomo 锁屏服务 |
| `jp.co.nttdocomo.bridgelauncher` | docomo 启动桥接 |
| `jp.co.nttdocomo.lcsapp` | docomo 位置服务 |
| `com.nttdocomo.android.initialization` | docomo 初始化 |

### C. docomo 安全 / 其他预装（6）

| 包名 | 用途 |
| :--- | :--- |
| `com.nttdocomo.android.wipe` | docomo 数据擦除 |
| `com.nttdocomo.android.remotelock` | docomo 远程锁定 |
| `com.nttdocomo.android.anmane2` | 安心经理 |
| `jp.co.nttdocomo.anshinmode` | 安心模式过滤 |
| `com.nttdocomo.android.apnsw` | APN 切换器 |
| `jp.co.omronsoft.android.decoemojimanager_docomo` | 装饰表情管理 |

### D. Sharp 日本本地捆绑（15）

| 包名 | 用途 |
| :--- | :--- |
| `jp.co.sharp.android.iwnnime.ml` | iWnn 日文输入法 |
| `jp.co.sharp.android.LockWeatherWidget` | 锁屏天气 |
| `jp.co.sharp.android.kittingapp` | 开箱引导 App |
| `jp.co.sharp.android.preincontentscopy` | 首次开机预置内容复制 |
| `jp.co.sharp.android.settingDefaultHome` | 默认桌面设置 |
| `jp.co.sharp.android.friendlink` | 亲友定位 |
| `jp.co.sharp.android.gaming` | Sharp 游戏中心 |
| `jp.co.sharp.android.locationattribution` | 位置归属 |
| `jp.co.sharp.android.locationinfoquoter2` | 位置信息引用 |
| `jp.co.sharp.android.migratepicture` | 换机图片迁移 |
| `jp.co.sharp.android.restoreguide` | 恢复引导 |
| `jp.co.sharp.android.restorescreen` | 恢复画面 |
| `jp.co.sharp.android.service.hikarieffect` | 光效服务 |
| `jp.co.sharp.android.shinstructionmanual04lb` | 日文说明书（04LB） |
| `jp.co.sharp.android.shinstructionmanual04lc` | 日文说明书（04LC） |

### E. Google 不常用预装（3）

`com.google.android.apps.tachyon`（Duo）、`com.google.android.apps.bard`（Bard）、`com.google.android.videos`（Play 影视）。

## 通知精简（不禁用应用）

「SIM 1 支持高清」由 `org.codeaurora.ims`（`ims_services_channel_0`）发出，是唯一通知渠道：

```bash
adb shell 'su -c "appops set org.codeaurora.ims POST_NOTIFICATION ignore"'
adb shell 'su -c "cmd notification snooze --for 31536000000 \"0|org.codeaurora.ims|1000|null|10272\""'
```

仅屏蔽通知显示，**不影响 VoLTE / HD 通话功能**；设置已写入 `/data/system/appops.xml` 与 `/data/system/notification_policy.xml`，重启后持久。

## 操作命令

**停用单个**：

```bash
adb shell 'su -c "pm disable-user --user 0 <包名>"'
```

**恢复单个**：

```bash
adb shell 'su -c "pm enable <包名>"'
```

**一键恢复 / 一键停用本清单全部 43 项**：使用 [`debloat.sh`](debloat.sh)

```bash
adb push docs/debloat/debloat.sh /data/local/tmp/
adb shell 'su -c "sh /data/local/tmp/debloat.sh restore"'   # 恢复全部（默认，安全优先）
adb shell 'su -c "sh /data/local/tmp/debloat.sh disable"'   # 停用全部
```

## 重启实测（2026-12-30）

停用 43 项 + 屏蔽 IMS 通知后重启：

- 30 秒完成开机，`zygote64` / `zygote32` / `system_server` 全部正常
- 移动网络 `IN_SERVICE`，语音与数据注册正常
- 防水检测 `usbchargingalart`、开机向导、Kitting 服务全部保持启用
- 43 项停用状态完整保留；「SIM 1 支持高清」通知未再出现
- 重新执行 Atoll 提权交接（6 秒恢复 UI）与「引导 LSPosed」后，`su` = `u:r:ksu:s0`、`Enforcing`、`zygisk_lsposed` 正常挂载、`unable to stat` 崩溃 0 次
