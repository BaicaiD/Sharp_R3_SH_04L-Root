// ILspUserService.aidl — 运行在 Shizuku 特权进程（shell uid 2000）里的服务接口
//
// destroy() 的 transaction code 必须是 16777115（Shizuku 规定），
// AIDL 里写 16777114（生成器会 +FIRST_CALL_TRANSACTION）。
// 其余方法编号自定义，客户端与服务端用同一份 AIDL 即可。
package com.sh04l.lspmanager;

interface ILspUserService {
    void destroy() = 16777114;

    // 把 APK 自带的 native 二进制写到 /data/local/tmp/lspd/（分块追加）
    void writeFile(String path, in byte[] data, boolean append) = 0;

    // chmod 755 全部二进制，返回 ls 结果
    String setup() = 1;

    // 运行 lsp_gl --lsp；permissive=true 时附带 LSPRIV_PERMISSIVE=1；
    // 提权成功后以 root 拉起 lspd，managerUid 记入 daemon 白名单策略
    String exploit(boolean permissive, int managerUid) = 2;

    // 以 shell 身份运行 lspctl <args>
    String ctl(String args) = 3;

    // 以 shell 身份运行任意 sh 命令（例如 su -c id 测试）
    String sh(String cmd) = 4;

    // 交接模式：带 LSP_KEYRING_OPEN=1 跑 lsp_gl --lsp，
    // 提权后以 root 执行 /data/local/tmp/bakasu/handoff_bakasu.sh 完成
    // keyadd → insmod BakaSU LKM → ksud install → 停 lspd 的授权交接。
    String exploitBakasu(int managerUid) = 5;

    // late-load 下的模块管理：merge|zygote|lsposed|list|remove <id>|update <id>
    // 通过 BakaSU su 以 root 执行 /data/local/tmp/bakasu/ksu_modules.sh
    String module(String args) = 6;
}