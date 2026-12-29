package com.sh04l.lspmanager;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Process;
import android.text.method.ScrollingMovementMethod;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import rikka.shizuku.Shizuku;

/**
 * LSP Root Manager — SH-04L 用户态临时 root 管理器。
 *
 * 链条：Shizuku(shell) → UserService → lsp_gl --lsp（内核提权）
 *       → LSP_EXEC_CMD 以 root 拉起 lspd → 本 APK 通过 lspctl 管理授权。
 *
 * 重启后内核 root 与 Shizuku 均失效，需重新执行。
 */
public class MainActivity extends Activity {

    private static final String DIR = "/data/local/tmp/lspd";
    private static final String[] NATIVES = {"lsp_gl", "lspd", "su", "lspctl"};
    private static final int PERM_REQ = 1001;

    private final ExecutorService io = Executors.newCachedThreadPool();
    private final Handler ui = new Handler(Looper.getMainLooper());

    private ILspUserService svc;
    private boolean serviceBound = false;
    private boolean exploiting = false;

    private TextView tvShizuku, tvRoot, tvLog, tvGrantHint;
    private Button btnPerm, btnExploit, btnStop, btnTest, btnAppTest, btnRefresh, btnLog;
    private LinearLayout appList;

    private final Set<Integer> grantedUids = new HashSet<>();

    // ---- Shizuku 回调 ----

    private final Shizuku.OnBinderReceivedListener binderReceived = this::onShizukuReady;
    private final Shizuku.OnBinderDeadListener binderDead = () -> ui.post(() -> {
        svc = null;
        serviceBound = false;
        setShizukuStatus("Shizuku 已断开（重启后需重新启动 Shizuku）", false);
        setRootStatus("未知", false);
    });
    private final Shizuku.OnRequestPermissionResultListener permResult = (req, grant) -> ui.post(() -> {
        if (req != PERM_REQ) return;
        if (grant == PackageManager.PERMISSION_GRANTED) {
            setShizukuStatus("Shizuku 已授权，正在绑定特权服务…", true);
            bindUserService();
        } else {
            setShizukuStatus("Shizuku 授权被拒绝", false);
        }
    });

    private final ServiceConnection conn = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            svc = ILspUserService.Stub.asInterface(binder);
            serviceBound = true;
            ui.post(() -> {
                setShizukuStatus("Shizuku 就绪（shell 特权服务已绑定）", true);
                refreshRootStatus();
                refreshGrantsAndApps();
            });
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            svc = null;
            serviceBound = false;
            ui.post(() -> setShizukuStatus("特权服务断开", false));
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();

        Shizuku.addBinderReceivedListenerSticky(binderReceived);
        Shizuku.addBinderDeadListener(binderDead);
        Shizuku.addRequestPermissionResultListener(permResult);

        if (!Shizuku.pingBinder()) {
            setShizukuStatus("Shizuku 未运行 — 点「启动教程」查看 adb 启动命令", false);
        }
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeBinderReceivedListener(binderReceived);
        Shizuku.removeBinderDeadListener(binderDead);
        Shizuku.removeRequestPermissionResultListener(permResult);
        super.onDestroy();
    }

    private void onShizukuReady() {
        ui.post(() -> {
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                setShizukuStatus("Shizuku 已授权，正在绑定特权服务…", true);
                bindUserService();
            } else {
                setShizukuStatus("Shizuku 已连接，等待授权 → 点「请求授权」", false);
            }
        });
    }

    private void bindUserService() {
        if (serviceBound) return;
        try {
            Shizuku.UserServiceArgs args =
                    new Shizuku.UserServiceArgs(new ComponentName(this, LspUserService.class))
                            .daemon(true)
                            .processNameSuffix("lsp")
                            .tag("lsp-manager")
                            .version(1)
                            .debuggable(false);
            Shizuku.bindUserService(args, conn);
        } catch (Throwable t) {
            setShizukuStatus("绑定特权服务失败: " + t, false);
        }
    }

    // ---- UI 构建 ----

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private TextView text(String s, float sp, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(0xFF202124);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private LinearLayout card(String title) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackgroundColor(0xFFF5F6F8);
        c.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(12);
        c.setLayoutParams(lp);
        c.addView(text(title, 15, true));
        return c;
    }

    private Button button(String label, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setOnClickListener(l);
        return b;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.WHITE);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(18), dp(18), dp(30));
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        root.addView(text("LSP Root Manager", 24, true));
        TextView sub = text("SH-04L · 用户态临时 Root · 重启后失效", 12, false);
        sub.setTextColor(0xFF5F6368);
        root.addView(sub);

        // Shizuku 区
        LinearLayout c1 = card("① Shizuku（shell 权限载体）");
        tvShizuku = text("检测中…", 13, false);
        c1.addView(tvShizuku);
        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        btnPerm = button("请求授权", v -> {
            try {
                if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                    bindUserService();
                } else {
                    Shizuku.requestPermission(PERM_REQ);
                }
            } catch (Throwable t) {
                toast("Shizuku 未运行: " + t.getMessage());
            }
        });
        Button btnHelp = button("启动教程", v -> showHelp());
        row1.addView(btnPerm);
        row1.addView(btnHelp);
        c1.addView(row1);
        root.addView(c1);

        // Root 区
        LinearLayout c2 = card("② 内核提权 + Root Daemon");
        tvRoot = text("未运行", 13, false);
        c2.addView(tvRoot);
        btnExploit = button("⚡ 一键提权（运行 exploit 并启动 lspd）", v -> runExploit());
        LinearLayout.LayoutParams bigLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bigLp.topMargin = dp(6);
        btnExploit.setLayoutParams(bigLp);
        c2.addView(btnExploit);
        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        btnTest = button("测试 su", v -> runSuTest());
        btnAppTest = button("本应用身份测 su", v -> runAppSuTest());
        btnStop = button("停止 Root", v -> runStop());
        btnRefresh = button("刷新状态", v -> refreshRootStatus());
        row2.addView(btnTest);
        row2.addView(btnAppTest);
        row2.addView(btnStop);
        row2.addView(btnRefresh);
        c2.addView(row2);
        root.addView(c2);

        // 授权区
        LinearLayout c3 = card("③ 应用授权（su 白名单）");
        tvGrantHint = text("打开开关 = 允许该应用通过 su 获取 root。\nuid 0 / shell(2000) / 本管理器默认放行。", 12, false);
        tvGrantHint.setTextColor(0xFF5F6368);
        c3.addView(tvGrantHint);
        appList = new LinearLayout(this);
        appList.setOrientation(LinearLayout.VERTICAL);
        c3.addView(appList);
        root.addView(c3);

        // 日志区
        LinearLayout c4 = card("④ 日志");
        btnLog = button("刷新日志", v -> refreshLog());
        c4.addView(btnLog);
        tvLog = new TextView(this);
        tvLog.setTypeface(Typeface.MONOSPACE);
        tvLog.setTextSize(10);
        tvLog.setTextColor(0xFF303134);
        tvLog.setTextIsSelectable(true);
        tvLog.setMovementMethod(new ScrollingMovementMethod());
        tvLog.setMaxHeight(dp(320));
        c4.addView(tvLog);
        root.addView(c4);

        // 说明
        TextView footer = text(
                "说明：\n" +
                "· 本方案为「用户态临时 root」：exploit 改写当前进程 cred，lspd 以 root 常驻并提供 su 授权。重启后全部失效，重新点「一键提权」即可。\n" +
                "· SukiSU / KernelSU / BakaSU 需要内核态 hook（本机 CONFIG_MODULE_SIG_FORCE=y 且 bootloader 已锁，无法加载），故由本 APK 充当管理器。\n" +
                "· Android 上没有 iOS 意义的「越狱」，对应术语是 root / 提权。\n" +
                "· adb shell 里使用：/data/local/tmp/lspd/su -c '命令'，或 export PATH=/data/local/tmp/lspd:$PATH 后直接用 su。\n" +
                "· 第三方 root 应用若只找 /system/bin/su 则无法发现本 su（/system 只读），需支持自定义 su 路径或改用 Shizuku。",
                11, false);
        footer.setTextColor(0xFF5F6368);
        LinearLayout.LayoutParams flp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        flp.topMargin = dp(16);
        footer.setLayoutParams(flp);
        root.addView(footer);

        setContentView(scroll);
    }

    private void setShizukuStatus(String s, boolean ok) {
        tvShizuku.setText(s);
        tvShizuku.setTextColor(ok ? 0xFF188038 : 0xFFB3261E);
    }

    private void setRootStatus(String s, boolean ok) {
        tvRoot.setText(s);
        tvRoot.setTextColor(ok ? 0xFF188038 : 0xFFB3261E);
    }

    private void toast(String s) {
        ui.post(() -> Toast.makeText(this, s, Toast.LENGTH_SHORT).show());
    }

    private void appendLog(String s) {
        ui.post(() -> tvLog.append(s + "\n"));
    }

    private void showHelp() {
        String cmd = "adb shell sh /sdcard/Android/data/moe.shizuku.privileged.api/start.sh";
        new AlertDialog.Builder(this)
                .setTitle("启动 Shizuku")
                .setMessage("每次开机后 Shizuku 都需要重新启动：\n\n" +
                        "方式 A（电脑 adb，USB 或无线均可）：\n" + cmd + "\n\n" +
                        "方式 B（Android 11+ 无线调试，无需电脑）：\n" +
                        "开发者选项 → 无线调试 → 在 Shizuku 里点「通过无线调试启动」→ 配对。\n\n" +
                        "启动后回到本页面点「请求授权」。")
                .setPositiveButton("复制 adb 命令", (d, w) -> {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    cm.setPrimaryClip(ClipData.newPlainText("shizuku", cmd));
                    toast("已复制");
                })
                .setNegativeButton("关闭", null)
                .show();
    }

    // ---- 业务动作 ----

    private boolean requireService() {
        if (svc == null) {
            toast("特权服务未绑定：先启动 Shizuku 并授权");
            return false;
        }
        return true;
    }

    private void runExploit() {
        if (!requireService() || exploiting) return;
        exploiting = true;
        ui.post(() -> {
            btnExploit.setEnabled(false);
            btnExploit.setText("提权中…（10~60 秒，保持亮屏）");
            tvLog.setText("");
        });
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                appendLog("[1/4] 传输二进制到 " + DIR + " …");
                String libDir = getApplicationInfo().nativeLibraryDir;
                for (String name : NATIVES) {
                    File f = new File(libDir, "lib" + name + ".so");
                    byte[] data = readAll(f);
                    // binder 单事务上限约 1MB，按 256KB 分块
                    int chunk = 256 * 1024;
                    for (int off = 0; off < data.length; off += chunk) {
                        int len = Math.min(chunk, data.length - off);
                        byte[] part = new byte[len];
                        System.arraycopy(data, off, part, 0, len);
                        s.writeFile(DIR + "/" + name, part, off > 0);
                    }
                    appendLog("  " + name + " (" + data.length + " B) OK");
                }
                appendLog("[2/4] chmod…\n" + s.setup());
                appendLog("[3/4] 运行 lsp_gl --lsp（LSPRIV_PERMISSIVE=1 + LSP_EXEC_CMD=lspd）…");
                String out = s.exploit(true, Process.myUid());
                appendLog(out);
                appendLog("[4/4] 完成。");
            } catch (Throwable t) {
                appendLog("[ERROR] " + t);
            } finally {
                exploiting = false;
                ui.post(() -> {
                    btnExploit.setEnabled(true);
                    btnExploit.setText("⚡ 一键提权（运行 exploit 并启动 lspd）");
                });
                refreshRootStatus();
            }
        });
    }

    private byte[] readAll(File f) throws Exception {
        FileInputStream fis = new FileInputStream(f);
        byte[] buf = new byte[(int) f.length()];
        int off = 0;
        while (off < buf.length) {
            int n = fis.read(buf, off, buf.length - off);
            if (n < 0) break;
            off += n;
        }
        fis.close();
        return buf;
    }

    private void runSuTest() {
        if (!requireService()) return;
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                String out = s.sh(DIR + "/su -c id");
                appendLog("----- su -c id -----\n" + out);
                toast(out.contains("uid=0") ? "su 测试成功：uid=0" : "su 测试失败，见日志");
            } catch (Throwable t) {
                appendLog("[ERROR] " + t);
            }
        });
    }

    /** 以本应用自己的 uid（非 shell）直接执行 APK 自带的 su，
     *  验证白名单授权：未授权应被拒绝，授权后返回 uid=0。 */
    private void runAppSuTest() {
        io.execute(() -> {
            try {
                File su = new File(getApplicationInfo().nativeLibraryDir, "libsu.so");
                java.lang.Process p = Runtime.getRuntime().exec(
                        new String[]{su.getAbsolutePath(), "-c", "id"});
                StringBuilder sb = new StringBuilder();
                java.io.BufferedReader br = new java.io.BufferedReader(
                        new java.io.InputStreamReader(p.getInputStream()));
                java.io.BufferedReader er = new java.io.BufferedReader(
                        new java.io.InputStreamReader(p.getErrorStream()));
                String line;
                while ((line = br.readLine()) != null) sb.append(line).append('\n');
                while ((line = er.readLine()) != null) sb.append(line).append('\n');
                boolean done = p.waitFor(15, java.util.concurrent.TimeUnit.SECONDS);
                if (!done) p.destroyForcibly();
                String out = "[exit=" + (done ? p.exitValue() : -1) + "]\n" + sb;
                appendLog("----- 本应用身份(uid=" + Process.myUid() + ") su -c id -----\n" + out);
                toast(out.contains("uid=0") ? "本应用 su 成功：uid=0"
                        : out.contains("not granted") ? "被拒绝（未授权，符合预期）"
                        : "见日志");
            } catch (Throwable t) {
                appendLog("[ERROR] app su: " + t);
            }
        });
    }

    private void runStop() {
        if (!requireService()) return;
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                appendLog("----- stop -----\n" + s.ctl("stop"));
            } catch (Throwable t) {
                appendLog("[ERROR] " + t);
            }
            refreshRootStatus();
        });
    }

    private void refreshRootStatus() {
        if (svc == null) {
            ui.post(() -> setRootStatus("未知（特权服务未绑定）", false));
            return;
        }
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                String ping = s.ctl("ping");
                boolean alive = ping.contains("pong");
                String detail = alive ? s.ctl("status") : "lspd 未运行 — 点「一键提权」";
                ui.post(() -> setRootStatus(
                        alive ? "ROOT 运行中\n" + detail.replace("[exit=0]\n", "")
                              : detail,
                        alive));
            } catch (Throwable t) {
                ui.post(() -> setRootStatus("查询失败: " + t, false));
            }
        });
    }

    private void refreshLog() {
        if (!requireService()) return;
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                String out = s.ctl("log 150");
                ui.post(() -> tvLog.setText(out));
            } catch (Throwable t) {
                appendLog("[ERROR] " + t);
            }
        });
    }

    private void refreshGrantsAndApps() {
        if (svc == null) return;
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                String list = s.ctl("list");
                Set<Integer> grants = new HashSet<>();
                for (String line : list.split("\n")) {
                    if (line.startsWith("grant\t")) {
                        try {
                            grants.add(Integer.parseInt(line.substring(6).trim()));
                        } catch (NumberFormatException ignored) {
                        }
                    }
                }
                PackageManager pm = getPackageManager();
                List<ApplicationInfo> apps = pm.getInstalledApplications(0);
                List<ApplicationInfo> sorted = new ArrayList<>(apps);
                Collections.sort(sorted, (a, b) ->
                        String.valueOf(a.loadLabel(pm)).compareToIgnoreCase(String.valueOf(b.loadLabel(pm))));
                ui.post(() -> {
                    grantedUids.clear();
                    grantedUids.addAll(grants);
                    buildAppRows(sorted);
                });
            } catch (Throwable t) {
                appendLog("[ERROR] load apps: " + t);
            }
        });
    }

    private void buildAppRows(List<ApplicationInfo> apps) {
        appList.removeAllViews();
        PackageManager pm = getPackageManager();
        int shown = 0;
        for (ApplicationInfo ai : apps) {
            // 只列用户可见应用，避免系统组件刷屏
            if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
            final int uid = ai.uid;
            String label = String.valueOf(ai.loadLabel(pm));

            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(6), 0, dp(6));

            TextView tv = new TextView(this);
            tv.setText(label + "\nuid=" + uid + "  " + ai.packageName);
            tv.setTextSize(12);
            tv.setTextColor(0xFF202124);
            LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            tv.setLayoutParams(tlp);
            row.addView(tv);

            Switch sw = new Switch(this);
            sw.setChecked(grantedUids.contains(uid));
            sw.setOnCheckedChangeListener((CompoundButton b, boolean checked) -> {
                if (svc == null) {
                    toast("特权服务未绑定");
                    b.setChecked(!checked);
                    return;
                }
                final ILspUserService s = svc;
                io.execute(() -> {
                    try {
                        String out = s.ctl((checked ? "grant " : "revoke ") + uid);
                        boolean ok = out.contains("OK");
                        if (ok) {
                            if (checked) grantedUids.add(uid);
                            else grantedUids.remove(uid);
                        }
                        toast((ok ? "已" : "失败：") + (checked ? "授权 " : "撤销 ") + label);
                        if (!ok) ui.post(() -> b.setChecked(!checked));
                    } catch (Throwable t) {
                        toast("失败: " + t.getMessage());
                        ui.post(() -> b.setChecked(!checked));
                    }
                });
            });
            row.addView(sw);
            appList.addView(row);
            shown++;
        }
        if (shown == 0) {
            appList.addView(text("（没有可列出的用户应用）", 12, false));
        }
    }
}