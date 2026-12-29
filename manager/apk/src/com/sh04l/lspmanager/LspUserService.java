package com.sh04l.lspmanager;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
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
    private static final String[] ENV_BASE = {
            "PATH=/product/bin:/apex/com.android.runtime/bin:/system/bin:/system/xbin:/vendor/bin:/odm/bin",
            "HOME=/data/local/tmp",
            "TMPDIR=/data/local/tmp",
    };

    public LspUserService() {
    }

    public LspUserService(Context context) {
        // Shizuku v13 会优先尝试带 Context 的构造函数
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

    @Override
    public String ctl(String args) {
        return run(new String[]{"/system/bin/sh", "-c", DIR + "/lspctl " + args},
                ENV_BASE, "/data/local/tmp");
    }

    @Override
    public String sh(String cmd) {
        return run(new String[]{"/system/bin/sh", "-c", cmd}, ENV_BASE, "/data/local/tmp");
    }

    /** 同步执行命令，收集 stdout+stderr，最长等待 300 秒。 */
    private String run(String[] cmd, String[] env, String dir) {
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(cmd, env, new File(dir));
            final InputStream out = p.getInputStream();
            final InputStream err = p.getErrorStream();
            final StringBuilder sb = new StringBuilder();
            Thread t1 = drain(out, sb);
            Thread t2 = drain(err, sb);
            boolean done = p.waitFor(300, TimeUnit.SECONDS);
            if (!done) {
                p.destroyForcibly();
                t1.join(1000);
                t2.join(1000);
                return sb + "\n[TIMEOUT >300s, killed]";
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

    private Thread drain(final InputStream is, final StringBuilder sb) {
        Thread t = new Thread(() -> {
            try {
                BufferedReader br = new BufferedReader(new InputStreamReader(is));
                String line;
                while ((line = br.readLine()) != null) {
                    synchronized (sb) {
                        sb.append(line).append('\n');
                    }
                }
            } catch (Exception ignored) {
            }
        });
        t.setDaemon(true);
        t.start();
        return t;
    }
}