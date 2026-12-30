package com.sh04l.lspmanager;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * 运行在 Shizuku 拉起的特权进程里（adb 启动时为 shell uid 2000，
 * SELinux 上下文 u:r:shell:s0，与 adb shell 相同 —— exploit 已验证可跑）。
 *
 * 注意：这里不是普通应用进程，没有可用的 Context 生命周期，
 * 只用 java.io / Runtime.exec 这类基础能力。
 */
public class LspUserService extends ILspUserService.Stub {

    private static final String DIR = "/data/local/tmp/lspd";
    private static final String BAKASU_DIR = "/data/local/tmp/bakasu";
    private static final String LIVE_LOG = BAKASU_DIR + "/atoll_live.log";
    private static final String[] KAGEROU_ASSETS = {
            "kernelsu.ko", "ksu_syms.tsv", "modsign.key", "modsign.der",
            "keyadd", "ksud", "ksu_exec", "magiskpolicy", "ksu_enforce.sh",
            "ksu_load.sh", "ksu_modules.sh", "manager.apk"
    };
    private static final String[] ENV_BASE = {
            "PATH=/product/bin:/apex/com.android.runtime/bin:/system/bin:/system/xbin:/vendor/bin:/odm/bin",
            "HOME=/data/local/tmp",
            "TMPDIR=/data/local/tmp",
    };

    private Context ctx;

    public LspUserService() {
    }

    public LspUserService(Context context) {
        // Shizuku v13 会优先尝试带 Context 的构造函数
        this.ctx = context;
    }

    @Override
    public void destroy() {
        System.exit(0);
    }

    @Override
    public void writeFile(String path, byte[] data, boolean append) throws android.os.RemoteException {
        try {
            File f = new File(path);
            File parent = f.getParentFile();
            if (parent != null) parent.mkdirs();
            FileOutputStream fos = new FileOutputStream(f, append);
            fos.write(data);
            fos.close();
        } catch (Exception e) {
            throw new android.os.RemoteException("writeFile " + path + ": " + e);
        }
    }

    @Override
    public String setup() {
        return run(new String[]{"/system/bin/sh", "-c",
                "chmod 755 " + DIR + "/lsp_gl " + DIR + "/lspd " + DIR + "/su " + DIR + "/lspctl"
                        + " && ls -la " + DIR}, ENV_BASE, "/data/local/tmp");
    }

    @Override
    public String exploit(boolean permissive, int managerUid) {
        List<String> env = new ArrayList<>();
        for (String e : ENV_BASE) env.add(e);
        // 提权成功后由 lsp_gl fork+exec 以 root 拉起 daemon
        env.add("LSP_EXEC_CMD=" + DIR + "/lspd " + managerUid);
        if (permissive) env.add("LSPRIV_PERMISSIVE=1");
        // 输出同时落盘，内核崩溃重启后仍可排障
        String out = run(new String[]{"/system/bin/sh", "-c",
                DIR + "/lsp_gl --lsp > " + DIR + "/last_exploit.log 2>&1; rc=$?; "
                        + "cat " + DIR + "/last_exploit.log; exit $rc"},
                env.toArray(new String[0]), DIR);
        // 顺手确认 daemon 是否已就绪
        String st = run(new String[]{DIR + "/lspctl", "status"}, ENV_BASE, "/data/local/tmp");
        return out + "\n----- lspctl status -----\n" + st;
    }

    private InputStream openAsset(String name) throws Exception {
        if (ctx != null) return ctx.getAssets().open(name);
        InputStream in = getClass().getClassLoader().getResourceAsStream("assets/" + name);
        if (in == null) throw new java.io.FileNotFoundException("assets/" + name);
        return in;
    }

    /** 释放 APK 内置的 Kagerou 模式组件到 /data/local/tmp/bakasu（shell 可读） */
    private String stageKagerouAssets() throws Exception {
        new File(BAKASU_DIR).mkdirs();
        StringBuilder sb = new StringBuilder();
        for (String name : KAGEROU_ASSETS) {
            InputStream in = openAsset(name);
            File out = new File(BAKASU_DIR, name);
            FileOutputStream fos = new FileOutputStream(out);
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) fos.write(buf, 0, n);
            fos.close();
            in.close();
            sb.append(name).append('(').append(out.length()).append(") ");
        }
        run(new String[]{"/system/bin/sh", "-c",
                "chmod 755 " + BAKASU_DIR + "/keyadd " + BAKASU_DIR + "/ksud " + BAKASU_DIR + "/ksu_exec "
                        + BAKASU_DIR + "/magiskpolicy " + BAKASU_DIR + "/ksu_enforce.sh "
                        + BAKASU_DIR + "/ksu_load.sh " + BAKASU_DIR + "/ksu_modules.sh; "
                        + "chmod 600 " + BAKASU_DIR + "/modsign.key"},
                ENV_BASE, "/data/local/tmp");
        return sb.toString();
    }

    /** 设备端按当次 kbase 补丁符号表并用内置私钥签名（等价 VM 的 kopatch + sign-file） */
    private String prepareModule(String kbase) throws Exception {
        Map<String, Long> syms = ElfPatch.loadSyms(new File(BAKASU_DIR, "ksu_syms.tsv"));
        long base = Long.parseUnsignedLong(kbase.substring(2), 16);
        int n = ElfPatch.patch(new File(BAKASU_DIR, "kernelsu.ko"),
                new File(BAKASU_DIR, "kernelsu.patched.ko"), syms, base);
        ModuleSigner.sign(new File(BAKASU_DIR, "kernelsu.patched.ko"),
                new File(BAKASU_DIR, "kernelsu.ko"),
                new File(BAKASU_DIR, "modsign.key"),
                new File(BAKASU_DIR, "modsign.der"));
        writeFile(BAKASU_DIR + "/.kbase", kbase.getBytes("US-ASCII"), false);
        return "patched " + n + " symbols, signed with device-side PKCS#7 (kbase=" + kbase + ")";
    }

    private void writeLocalLog(String name, String text) {
        try {
            FileOutputStream fos = new FileOutputStream(new File(BAKASU_DIR, name));
            fos.write(text.getBytes("US-ASCII"));
            fos.close();
        } catch (Exception ignored) {
        }
    }

    private static String parseKbase(String text) {
        int i = text.indexOf("kaslr_base=0x");
        if (i < 0) i = text.indexOf("kbase=0x");
        if (i < 0) return null;
        int s = text.indexOf("0x", i);
        int e = s + 2;
        while (e < text.length()) {
            char c = text.charAt(e);
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) e++;
            else break;
        }
        return e > s + 2 ? text.substring(s, e) : null;
    }

    /** Kagerou 模式交接：APK 自带 .ko/符号表/签名密钥/ksud/策略脚本，
     *  提权后由设备端 ElfPatch + ModuleSigner 补丁签名，全程免 PC。 */
    @Override
    public String exploitBakasu(int managerUid) {
        StringBuilder sb = new StringBuilder();
        try {
            sb.append("[assets] ").append(stageKagerouAssets()).append('\n');
        } catch (Exception e) {
            return "[ERROR] stage assets: " + e;
        }
        List<String> env = new ArrayList<>();
        for (String e : ENV_BASE) env.add(e);
        env.add("LSPRIV_PERMISSIVE=1");
        env.add("LSP_KEYRING_OPEN=1");
        env.add("LSP_EXEC_CMD=" + BAKASU_DIR + "/ksu_load.sh " + managerUid);
        String out = run(new String[]{"/system/bin/sh", "-c",
                DIR + "/lsp_gl --lsp > " + DIR + "/last_exploit.log 2>&1; rc=$?; "
                        + "cat " + DIR + "/last_exploit.log; exit $rc"},
                env.toArray(new String[0]), DIR, true);
        sb.append(out).append("\n----- BakaSU handoff -----\n");
        // LSP_EXEC_CMD 是 fork 出的异步子进程，需等待它写出状态
        String st = "";
        for (int i = 0; i < 20; i++) {
            st = run(new String[]{"/system/bin/sh", "-c",
                    "cat " + BAKASU_DIR + "/handoff.status 2>/dev/null"}, ENV_BASE, "/data/local/tmp");
            if (st.contains("NEED_PREPARE") || st.contains("OK kbase=") || st.contains("FAIL ")) break;
            try { Thread.sleep(1000); } catch (InterruptedException ignored) {}
        }
        sb.append("--- handoff.status ---\n").append(st).append('\n');

        if (st.contains("NEED_PREPARE") || st.contains("RUNNING")) {
            String kbase = parseKbase(st);
            if (kbase == null) {
                String log = run(new String[]{"/system/bin/sh", "-c",
                        "grep kaslr_base " + DIR + "/last_exploit.log | head -1"},
                        ENV_BASE, "/data/local/tmp");
                kbase = parseKbase(log);
            }
            if (kbase == null) return sb.toString() + "\n[ERROR] kbase unavailable";
            try {
                String prep = prepareModule(kbase);
                sb.append("\n[prepare] ").append(prep).append('\n');
                writeLocalLog("prepare.log", prep);
            } catch (Exception e) {
                writeLocalLog("prepare.log", "ERROR " + e);
                return sb.toString() + "[ERROR] prepare module: " + e;
            }
            // ksu_load.sh 结尾 lspctl stop 会停掉 lspd，导致 lspd/su 等不到响应而挂住并持有输出管道。
            // 以 setsid 脱离管道后台执行，随后仅轮询 handoff.status 判定完成，成功后立即返回 UI。
            run(new String[]{"/system/bin/sh", "-c",
                    "rm -f " + BAKASU_DIR + "/handoff.status"}, ENV_BASE, "/data/local/tmp");
            run(new String[]{"/system/bin/sh", "-c",
                    "setsid " + DIR + "/su -c '" + BAKASU_DIR + "/ksu_load.sh "
                            + managerUid + "' </dev/null >/dev/null 2>&1 &"},
                    ENV_BASE, "/data/local/tmp");
            sb.append("[handoff] 后台启动 ksu_load.sh\n");
            for (int i = 0; i < 15; i++) {
                String fin = run(new String[]{"/system/bin/sh", "-c",
                        "cat " + BAKASU_DIR + "/handoff.status 2>/dev/null"}, ENV_BASE, "/data/local/tmp");
                if (fin.contains("OK kbase=") || fin.contains("FAIL ")) break;
                try { Thread.sleep(1000); } catch (InterruptedException ignored) {}
            }
        }
        sb.append("\n----- final status -----\n");
        sb.append(run(new String[]{"/system/bin/sh", "-c",
                "cat " + BAKASU_DIR + "/handoff.status 2>/dev/null; "
                        + "grep '^kernelsu ' /proc/modules 2>/dev/null; getenforce; "
                        + "tail -30 " + BAKASU_DIR + "/handoff.log 2>/dev/null"},
                ENV_BASE, "/data/local/tmp"));
        return sb.toString();
    }

    /** 探测可用的 root 通道：优先 BakaSU 的 /system/bin/su，其次用户态 lspd/su。 */
    private String detectRoot() {
        String[] cands = {"/system/bin/su", DIR + "/su"};
        for (String c : cands) {
            String o = run(new String[]{"/system/bin/sh", "-c", c + " -c id 2>&1"},
                    ENV_BASE, "/data/local/tmp");
            if (o.contains("uid=0")) return c;
        }
        return null;
    }

    /** late-load 模块管理（移植 Kagerou ksu_modules.sh）：
     *  merge | zygote | lsposed | list | remove <id> | update <id> */
    @Override
    public String module(String args) {
        if (args == null) return "[ERROR] empty args";
        String safe = args.trim();
        if (!safe.matches("[a-z]+( [A-Za-z0-9._-]+)?")) return "[ERROR] invalid args";
        try {
            if (!new File(BAKASU_DIR, "ksu_modules.sh").exists()) {
                stageKagerouAssets();
            }
        } catch (Exception e) {
            return "[ERROR] stage assets: " + e;
        }
        String root = detectRoot();
        if (root == null) {
            return "[ERROR] root 不可用：先点「一键提权并交接给 BakaSU」或「一键提权」";
        }
        String cmd = root + " -c '" + BAKASU_DIR + "/ksu_modules.sh " + safe + "' 2>&1";
        return run(new String[]{"/system/bin/sh", "-c", cmd}, ENV_BASE, "/data/local/tmp", true);
    }

    @Override
    public String ctl(String args) {
        return run(new String[]{"/system/bin/sh", "-c", DIR + "/lspctl " + args},
                ENV_BASE, "/data/local/tmp");
    }

    @Override
    public String sh(String cmd) {
        return run(new String[]{"/system/bin/sh", "-c", cmd}, ENV_BASE, "/data/local/tmp");
    }

    private synchronized void appendLive(String line) {
        try {
            FileOutputStream fos = new FileOutputStream(LIVE_LOG, true);
            fos.write((line + "\n").getBytes("UTF-8"));
            fos.close();
        } catch (Exception ignored) {
        }
    }

    /** 同步执行命令，收集 stdout+stderr，最长等待 300 秒。 */
    private String run(String[] cmd, String[] env, String dir) {
        return run(cmd, env, dir, false);
    }

    /** live=true 时逐行写入 LIVE_LOG，供 UI 在执行过程中实时轮询显示。 */
    private String run(String[] cmd, String[] env, String dir, boolean live) {
        return run(cmd, env, dir, live, 300);
    }

    /** 带自定义超时；超时时清理继承输出管道的挂起子进程（如 lspd/su）。 */
    private String run(String[] cmd, String[] env, String dir, boolean live, long timeoutSec) {
        if (live) {
            try {
                new File(LIVE_LOG).getParentFile().mkdirs();
                new FileOutputStream(LIVE_LOG, false).close();
            } catch (Exception ignored) {
            }
        }
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(cmd, env, new File(dir));
            final InputStream out = p.getInputStream();
            final InputStream err = p.getErrorStream();
            final StringBuilder sb = new StringBuilder();
            Thread t1 = drain(out, sb, live);
            Thread t2 = drain(err, sb, live);
            boolean done = p.waitFor(timeoutSec, TimeUnit.SECONDS);
            if (!done) {
                try {
                    Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c",
                            "pkill -9 -f 'lspd/su -c' 2>/dev/null"});
                } catch (Exception ignored) {
                }
                p.destroyForcibly();
                t1.join(1500);
                t2.join(1500);
                return sb + "\n[TIMEOUT >" + timeoutSec + "s, killed]";
            }
            t1.join(3000);
            t2.join(3000);
            return "[exit=" + p.exitValue() + "]\n" + sb;
        } catch (Exception e) {
            return "[ERROR] " + e;
        } finally {
            if (p != null) p.destroy();
        }
    }

    private Thread drain(final InputStream is, final StringBuilder sb, final boolean live) {
        Thread t = new Thread(() -> {
            try {
                BufferedReader br = new BufferedReader(new InputStreamReader(is));
                String line;
                while ((line = br.readLine()) != null) {
                    synchronized (sb) {
                        sb.append(line).append('\n');
                    }
                    if (live) appendLive(line);
                }
            } catch (Exception ignored) {
            }
        });
        t.setDaemon(true);
        t.start();
        return t;
    }
}