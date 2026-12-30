package com.sh04l.lspmanager;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Process;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import rikka.shizuku.Shizuku;

/**
 * Atoll — SH-04L 临时 Root 授权管理器。
 *
 * 唯一提权链路：Shizuku(shell) → UserService → lsp_gl --lsp（内核提权 + 打开 keyring）
 * → 设备端 ELF 补丁 + PKCS#7 签名 → keyadd → insmod BakaSU LKM → ksud install → 停 lspd。
 * 授权完全交给 BakaSU，模块通过 late-load 手动装载。重启后失效，需重新执行。
 */
public class MainActivity extends Activity {

    private static final String DIR = "/data/local/tmp/lspd";
    private static final String BAKASU_DIR = "/data/local/tmp/bakasu";
    private static final String GITHUB_URL = "https://github.com/BaicaiD/Sharp_R3_SH_04L-Root";
    private static final int PERM_REQ = 1001;

    // 对齐本机 LSPosed 的 Material You 绿色主题色板（从真机界面采样）
    private static final int BG_PAGE = 0xFFEDEFE2;
    private static final int BG_CARD = 0xFFFAFAF0;
    private static final int BG_STROKE = 0xFFE2E5D6;
    private static final int BG_SOFT = 0xFFDCE7C9;
    private static final int PRIMARY = 0xFF475A2D;
    private static final int PRIMARY_CONTAINER = 0xFFDCE7C9;
    private static final int ON_PRIMARY_CONTAINER = 0xFF2E3B1B;
    private static final int TEXT_MAIN = 0xFF2A3026;
    private static final int TEXT_SUB = 0xFF616756;
    private static final int OK_BG = 0xFFDCE7C9;
    private static final int OK_FG = 0xFF2E3B1B;
    private static final int WARN_BG = 0xFFF6E6BD;
    private static final int WARN_FG = 0xFF7A5A16;

    private final ExecutorService io = Executors.newCachedThreadPool();
    private final Handler ui = new Handler(Looper.getMainLooper());

    private ILspUserService svc;
    private boolean serviceBound = false;
    private boolean exploiting = false;
    private boolean moduleBusy = false;
    private boolean modulesExpanded = false;

    private View pageMain, pageLog, pageAbout;
    private int currentPage = 0;

    private TextView tvBadge, tvShizukuRow, tvHandoff, tvModules, tvLog, tvDetailLog;
    private TextView tvValHandoff, tvValModule, tvValSelinux, tvValKbase, tvValManager;
    private TextView tvTabRun, tvTabDetail;
    private View barRun, barDetail;
    private Button btnShizuku, btnHandoff, btnZygote, btnZygisk, btnLsposed, btnModuleMgr;
    private LinearLayout modulePanel, moduleList;
    private ScrollView logScroll;
    private int logTab = 0;
    private boolean autoScrollLog = true;
    private volatile boolean liveRunning = false;
    private volatile int liveOffset = 0;
    private Thread liveThread;

    // ---- Shizuku 回调 ----

    private final Shizuku.OnBinderReceivedListener binderReceived = this::onShizukuReady;
    private final Shizuku.OnBinderDeadListener binderDead = () -> ui.post(() -> {
        svc = null;
        serviceBound = false;
        setShizukuRow(false);
        setBadge("未连接", false);
        tvValHandoff.setText("Shizuku 已断开");
    });
    private final Shizuku.OnRequestPermissionResultListener permResult = (req, grant) -> ui.post(() -> {
        if (req != PERM_REQ) return;
        if (grant == PackageManager.PERMISSION_GRANTED) {
            setShizukuRow(true);
            bindUserService();
        } else {
            setShizukuRow(false);
            toast("Shizuku 授权被拒绝");
        }
    });

    private final ServiceConnection conn = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            svc = ILspUserService.Stub.asInterface(binder);
            serviceBound = true;
            ui.post(() -> {
                setShizukuRow(true);
                refreshStatus();
                refreshModules();
                if (currentPage == 1) refreshLog();
            });
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            svc = null;
            serviceBound = false;
            ui.post(() -> {
                setShizukuRow(false);
                setBadge("服务断开", false);
            });
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG_PAGE);
        getWindow().setNavigationBarColor(BG_PAGE);
        buildUi();
        Shizuku.addBinderReceivedListenerSticky(binderReceived);
        Shizuku.addBinderDeadListener(binderDead);
        Shizuku.addRequestPermissionResultListener(permResult);
        onShizukuReady();
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeBinderReceivedListener(binderReceived);
        Shizuku.removeBinderDeadListener(binderDead);
        Shizuku.removeRequestPermissionResultListener(permResult);
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (currentPage != 0) {
            showPage(0);
        } else {
            super.onBackPressed();
        }
    }

    private void onShizukuReady() {
        ui.post(() -> {
            if (!Shizuku.pingBinder()) {
                setShizukuRow(false);
                setBadge("待连接", false);
                tvValHandoff.setText("Shizuku 未运行");
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                setShizukuRow(true);
                bindUserService();
            } else {
                setShizukuRow(false);
                tvValHandoff.setText("等待 Shizuku 授权");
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
                            .tag("atoll")
                            .version(1)
                            .debuggable(false);
            Shizuku.bindUserService(args, conn);
        } catch (Throwable t) {
            setShizukuRow(false);
            toast("绑定特权服务失败: " + t.getMessage());
        }
    }

    // ---- 基础 UI 组件 ----

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private GradientDrawable round(int color, int radiusDp, int strokeColor, int strokePx) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius((float) dp(radiusDp));
        if (strokePx > 0) d.setStroke(strokePx, strokeColor);
        return d;
    }

    private TextView text(String s, float sp, boolean bold, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private TextView text(String s, float sp, boolean bold) {
        return text(s, sp, bold, TEXT_MAIN);
    }

    private LinearLayout.LayoutParams lp(int topMarginDp) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(topMarginDp);
        return p;
    }

    private LinearLayout card(String title, String subtitle) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(round(BG_CARD, 16, BG_STROKE, 1));
        c.setPadding(dp(16), dp(16), dp(16), dp(16));
        c.setLayoutParams(lp(12));
        if (title != null) c.addView(text(title, 16, true));
        if (subtitle != null) {
            TextView st = text(subtitle, 12, false, TEXT_SUB);
            st.setLineSpacing(dp(2), 1f);
            st.setLayoutParams(lp(8));
            c.addView(st);
        }
        return c;
    }

    private View divider() {
        View v = new View(this);
        v.setBackgroundColor(BG_STROKE);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 1));
        return v;
    }

    private Button button(String label, int style, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setOnClickListener(l);
        b.setStateListAnimator(null);
        b.setMinWidth(0);
        b.setMinHeight(dp(44));
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setPadding(dp(12), dp(6), dp(12), dp(6));
        if (style == 0) {
            b.setBackground(round(PRIMARY, 999, 0, 0));
            b.setTextColor(Color.WHITE);
            b.setTextSize(14);
        } else if (style == 1) {
            b.setBackground(round(PRIMARY_CONTAINER, 999, 0, 0));
            b.setTextColor(ON_PRIMARY_CONTAINER);
            b.setTextSize(13);
        } else {
            b.setBackground(round(BG_PAGE, 999, 0xFF8A9378, 1));
            b.setTextColor(PRIMARY);
            b.setTextSize(13);
        }
        return b;
    }

    private LinearLayout actionRow(Button... btns) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        for (int i = 0; i < btns.length; i++) {
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i < btns.length - 1) p.rightMargin = dp(8);
            btns[i].setLayoutParams(p);
            row.addView(btns[i]);
        }
        return row;
    }

    /** LSPosed 风格圆形返回按钮。 */
    private TextView backButton() {
        TextView b = text("←", 22, false, PRIMARY);
        b.setGravity(Gravity.CENTER);
        b.setBackground(round(PRIMARY_CONTAINER, 999, 0, 0));
        b.setLayoutParams(new LinearLayout.LayoutParams(dp(44), dp(44)));
        b.setOnClickListener(v -> showPage(0));
        return b;
    }

    /** LSPosed 风格设置/关于列表项：统一 24dp 线性图标 + 标题 + 右箭头。 */
    private LinearLayout navRow(int iconRes, String title, View.OnClickListener l) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(16), dp(14), dp(16), dp(14));
        row.setBackground(round(BG_CARD, 0, 0, 0));
        row.setOnClickListener(l);
        ImageView ic = new ImageView(this);
        ic.setImageResource(iconRes);
        LinearLayout.LayoutParams icp = new LinearLayout.LayoutParams(dp(24), dp(24));
        icp.rightMargin = dp(12);
        ic.setLayoutParams(icp);
        row.addView(ic);
        TextView t = text(title, 15, true, TEXT_MAIN);
        t.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(t);
        ImageView chevron = new ImageView(this);
        chevron.setImageResource(R.drawable.ic_nav_chevron);
        chevron.setLayoutParams(new LinearLayout.LayoutParams(dp(20), dp(20)));
        row.addView(chevron);
        return row;
    }

    /** 一组列表项组成一张圆角白卡，中间带分割线。 */
    private LinearLayout navCard(LinearLayout... rows) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(round(BG_CARD, 16, BG_STROKE, 1));
        c.setClipToOutline(true);
        c.setLayoutParams(lp(12));
        for (int i = 0; i < rows.length; i++) {
            if (i > 0) {
                View d = divider();
                LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, 1);
                dlp.leftMargin = dp(16);
                d.setLayoutParams(dlp);
                c.addView(d);
            }
            c.addView(rows[i]);
        }
        return c;
    }

    private TextView chip(String s, boolean ok) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(11);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(ok ? OK_FG : WARN_FG);
        t.setBackground(round(ok ? OK_BG : WARN_BG, 8, 0, 0));
        t.setPadding(dp(10), dp(4), dp(10), dp(4));
        return t;
    }

    private TextView addKvRow(LinearLayout parent, String label, String value) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView l = text(label, 12, false, TEXT_SUB);
        l.setMinWidth(dp(76));
        row.addView(l);
        TextView v = text(value, 12, false, TEXT_MAIN);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(v);
        row.setLayoutParams(lp(8));
        parent.addView(row);
        return v;
    }

    // ---- 页面构建与切换 ----

    private void buildUi() {
        FrameLayout pages = new FrameLayout(this);
        pages.setBackgroundColor(BG_PAGE);
        pageMain = buildMainPage();
        pageLog = buildLogPage();
        pageAbout = buildAboutPage();
        pages.addView(pageMain);
        pages.addView(pageLog);
        pages.addView(pageAbout);
        showPage(0);
        setContentView(pages);
        getWindow().getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
    }

    private void showPage(int p) {
        currentPage = p;
        pageMain.setVisibility(p == 0 ? View.VISIBLE : View.GONE);
        pageLog.setVisibility(p == 1 ? View.VISIBLE : View.GONE);
        pageAbout.setVisibility(p == 2 ? View.VISIBLE : View.GONE);
        if (p == 1 && svc != null) {
            refreshLog();
            if (autoScrollLog) logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    private View buildMainPage() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG_PAGE);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(20), dp(16), dp(28));
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // 顶部 Large TopAppBar
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout titleBox = new LinearLayout(this);
        titleBox.setOrientation(LinearLayout.VERTICAL);
        titleBox.addView(text("Atoll", 28, true));
        titleBox.addView(text("SH-04L · 临时 Root 授权管理", 12, false, TEXT_SUB));
        titleBox.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(titleBox);
        tvBadge = chip("检测中", false);
        header.addView(tvBadge);
        root.addView(header);

        // 状态总览卡片
        LinearLayout cStatus = card("状态", null);
        LinearLayout shizukuRow = new LinearLayout(this);
        shizukuRow.setOrientation(LinearLayout.HORIZONTAL);
        shizukuRow.setGravity(Gravity.CENTER_VERTICAL);
        tvShizukuRow = text("Shizuku：检测中…", 13, false, TEXT_SUB);
        tvShizukuRow.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        shizukuRow.setLayoutParams(lp(8));
        shizukuRow.addView(tvShizukuRow);
        btnShizuku = button("连接", 2, v -> requestShizuku());
        shizukuRow.addView(btnShizuku);
        cStatus.addView(shizukuRow);
        View dStatus = divider();
        dStatus.setLayoutParams(lp(10));
        cStatus.addView(dStatus);
        tvValHandoff = addKvRow(cStatus, "授权交接", "检测中…");
        tvValModule = addKvRow(cStatus, "内核模块", "检测中…");
        tvValSelinux = addKvRow(cStatus, "SELinux", "检测中…");
        tvValKbase = addKvRow(cStatus, "KASLR", "检测中…");
        tvValManager = addKvRow(cStatus, "管理器", "检测中…");
        root.addView(cStatus);

        // 授权交接卡片（唯一提权入口）
        LinearLayout cHandoff = card("授权交接",
                "以临时 root 打开内核模块签名信任链，加载 BakaSU 内核模块并把 su 授权交给 BakaSU。");
        btnHandoff = button("提权并交接给 BakaSU", 0, v -> runHandoff());
        btnHandoff.setLayoutParams(lp(10));
        cHandoff.addView(btnHandoff);
        tvHandoff = text("未执行", 12, false, TEXT_SUB);
        tvHandoff.setTypeface(Typeface.MONOSPACE);
        tvHandoff.setTextIsSelectable(true);
        tvHandoff.setLayoutParams(lp(10));
        cHandoff.addView(tvHandoff);
        root.addView(cHandoff);

        // 模块卡片
        LinearLayout cMod = card("模块",
                "当前为 late-load 临时授权，需手动合并模块、引导 Zygisk / LSPosed 并重启 zygote。");
        tvModules = text("检测中…", 12, false, TEXT_SUB);
        tvModules.setLayoutParams(lp(8));
        cMod.addView(tvModules);

        btnZygote = button("重启 zygote", 1, v -> runModuleAction("重启 zygote", "zygote"));
        btnZygisk = button("引导 Zygisk", 1, v -> runModuleAction("引导 Zygisk", "zygisk"));
        LinearLayout rowZ = actionRow(btnZygote, btnZygisk);
        rowZ.setLayoutParams(lp(8));
        cMod.addView(rowZ);

        btnLsposed = button("引导 LSPosed", 0, v -> runModuleAction("引导 LSPosed", "lsposed"));
        btnLsposed.setLayoutParams(lp(8));
        cMod.addView(btnLsposed);

        btnModuleMgr = button("模块管理", 2, v -> {
            modulesExpanded = !modulesExpanded;
            modulePanel.setVisibility(modulesExpanded ? View.VISIBLE : View.GONE);
            if (modulesExpanded) refreshModules();
        });
        btnModuleMgr.setLayoutParams(lp(16));
        cMod.addView(btnModuleMgr);

        modulePanel = new LinearLayout(this);
        modulePanel.setOrientation(LinearLayout.VERTICAL);
        modulePanel.setVisibility(View.GONE);
        modulePanel.setLayoutParams(lp(8));
        modulePanel.addView(actionRow(
                button("合并更新", 1, v -> runModuleAction("合并模块", "merge")),
                button("刷新", 1, v -> refreshModules())));
        moduleList = new LinearLayout(this);
        moduleList.setOrientation(LinearLayout.VERTICAL);
        moduleList.setLayoutParams(lp(8));
        modulePanel.addView(moduleList);
        cMod.addView(modulePanel);
        root.addView(cMod);

        // 日志 / 关于 入口：参考 LSPosed 设置页，竖排列表项 + 小图标
        root.addView(navCard(
                navRow(R.drawable.ic_nav_log, "日志", v -> showPage(1)),
                navRow(R.drawable.ic_nav_about, "关于", v -> showPage(2))));

        TextView footer = text(
                "说明：\n" +
                "· 重启设备后临时 root、内核模块与 Zygisk 注入均失效，需重新打开 Atoll 点「提权并交接给 BakaSU」，再点「引导 LSPosed」。\n" +
                "· BakaSU 接管后 /system/bin/su 由其授权，第三方 root 应用请在 BakaSU 管理器中授权。\n" +
                "· 仅供自有设备安全研究使用。",
                11, false, TEXT_SUB);
        footer.setLineSpacing(dp(3), 1f);
        footer.setLayoutParams(lp(18));
        root.addView(footer);
        return scroll;
    }

    /** 日志独立页面：LSPosed 风格返回圆钮 + 大标题 + Tab + 全屏可滑动日志。 */
    private View buildLogPage() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG_PAGE);
        root.setPadding(dp(16), dp(20), dp(16), dp(20));

        root.addView(backButton());
        TextView title = text("日志", 28, true);
        title.setLayoutParams(lp(14));
        root.addView(title);

        // 操作行：清空 / 到底 / 刷新 / 复制
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setLayoutParams(lp(14));
        Button bClear = button("清空", 2, v -> {
            tvLog.setText("");
            liveOffset = 0;
        });
        Button bBottom = button("到底", 2, v -> {
            autoScrollLog = true;
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        });
        Button bRefresh = button("刷新", 2, v -> refreshLog());
        Button bCopy = button("复制", 2, v -> {
            String s = logTab == 0 ? tvLog.getText().toString() : tvDetailLog.getText().toString();
            if (s.trim().isEmpty()) {
                toast("日志为空");
                return;
            }
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("atoll_log", s));
            toast("已复制日志");
        });
        for (Button b : new Button[]{bClear, bBottom, bRefresh, bCopy}) {
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, dp(44), 1f);
            p.rightMargin = dp(8);
            b.setLayoutParams(p);
            row.addView(b);
        }
        root.addView(row);

        // Tab 行：运行日志 / 详细日志，选中项下方绿色指示条（LSPosed 风格）
        LinearLayout tabs = new LinearLayout(this);
        tabs.setOrientation(LinearLayout.HORIZONTAL);
        tabs.setLayoutParams(lp(18));
        LinearLayout tabRun = new LinearLayout(this);
        tabRun.setOrientation(LinearLayout.VERTICAL);
        tabRun.setLayoutParams(new LinearLayout.LayoutParams(0, dp(47), 1f));
        tvTabRun = text("运行日志", 14, true, PRIMARY);
        tvTabRun.setGravity(Gravity.CENTER);
        tvTabRun.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(44)));
        tabRun.addView(tvTabRun);
        barRun = new View(this);
        barRun.setBackgroundColor(PRIMARY);
        LinearLayout.LayoutParams br = new LinearLayout.LayoutParams(dp(48), dp(3));
        br.gravity = Gravity.CENTER_HORIZONTAL;
        barRun.setLayoutParams(br);
        tabRun.addView(barRun);

        LinearLayout tabDetail = new LinearLayout(this);
        tabDetail.setOrientation(LinearLayout.VERTICAL);
        tabDetail.setLayoutParams(new LinearLayout.LayoutParams(0, dp(47), 1f));
        tvTabDetail = text("详细日志", 14, false, TEXT_SUB);
        tvTabDetail.setGravity(Gravity.CENTER);
        tvTabDetail.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(44)));
        tabDetail.addView(tvTabDetail);
        barDetail = new View(this);
        barDetail.setBackgroundColor(PRIMARY);
        LinearLayout.LayoutParams bd = new LinearLayout.LayoutParams(dp(48), dp(3));
        bd.gravity = Gravity.CENTER_HORIZONTAL;
        barDetail.setLayoutParams(bd);
        tabDetail.addView(barDetail);

        tabs.addView(tabRun);
        tabs.addView(tabDetail);
        root.addView(tabs);
        root.addView(divider());
        tabRun.setOnClickListener(v -> setLogTab(0));
        tabDetail.setOnClickListener(v -> setLogTab(1));

        logScroll = new ScrollView(this);
        logScroll.setVerticalScrollBarEnabled(true);
        logScroll.setScrollbarFadingEnabled(false);
        logScroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        LinearLayout logBox = new LinearLayout(this);
        logBox.setOrientation(LinearLayout.VERTICAL);
        logBox.setPadding(0, dp(12), 0, dp(8));
        tvLog = text("暂无日志，执行提权或模块操作后实时显示…", 11, false, TEXT_SUB);
        tvLog.setTypeface(Typeface.MONOSPACE);
        tvLog.setTextIsSelectable(true);
        tvDetailLog = text("点「刷新」加载详细日志…", 11, false, TEXT_SUB);
        tvDetailLog.setTypeface(Typeface.MONOSPACE);
        tvDetailLog.setTextIsSelectable(true);
        tvDetailLog.setVisibility(View.GONE);
        logBox.addView(tvLog, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        logBox.addView(tvDetailLog, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        logScroll.addView(logBox, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        // 手动上滑时暂停自动滚动，滑回底部自动恢复
        logScroll.setOnTouchListener((v, e) -> {
            int a = e.getAction();
            if (a == MotionEvent.ACTION_DOWN) {
                autoScrollLog = false;
            } else if (a == MotionEvent.ACTION_UP || a == MotionEvent.ACTION_CANCEL) {
                View child = logScroll.getChildAt(0);
                autoScrollLog = child == null || logScroll.getScrollY() + logScroll.getHeight()
                        >= child.getHeight() - dp(8);
            }
            return false;
        });
        root.addView(logScroll);
        setLogTab(0);
        return root;
    }

    private void setLogTab(int tab) {
        logTab = tab;
        boolean run = tab == 0;
        tvLog.setVisibility(run ? View.VISIBLE : View.GONE);
        tvDetailLog.setVisibility(run ? View.GONE : View.VISIBLE);
        tvTabRun.setTextColor(run ? PRIMARY : TEXT_SUB);
        tvTabRun.setTypeface(Typeface.DEFAULT_BOLD);
        tvTabDetail.setTextColor(run ? TEXT_SUB : PRIMARY);
        tvTabDetail.setTypeface(run ? Typeface.DEFAULT : Typeface.DEFAULT_BOLD);
        barRun.setVisibility(run ? View.VISIBLE : View.INVISIBLE);
        barDetail.setVisibility(run ? View.INVISIBLE : View.VISIBLE);
        logScroll.post(() -> logScroll.scrollTo(0, 0));
    }

    /** 关于页面：LSPosed 风格居中图标 + 版本号 + GitHub 条目。 */
    private View buildAboutPage() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG_PAGE);
        root.setPadding(dp(16), dp(20), dp(16), dp(28));
        root.addView(backButton());
        TextView title = text("关于", 28, true);
        title.setLayoutParams(lp(14));
        root.addView(title);

        LinearLayout center = new LinearLayout(this);
        center.setOrientation(LinearLayout.VERTICAL);
        center.setGravity(Gravity.CENTER_HORIZONTAL);
        center.setLayoutParams(lp(52));
        ImageView icon = new ImageView(this);
        try {
            icon.setImageDrawable(getPackageManager().getApplicationIcon(getPackageName()));
        } catch (PackageManager.NameNotFoundException ignored) {
            icon.setImageDrawable(round(PRIMARY_CONTAINER, 999, 0, 0));
        }
        icon.setLayoutParams(new LinearLayout.LayoutParams(dp(104), dp(104)));
        center.addView(icon);
        TextView name = text("Atoll", 24, false);
        LinearLayout.LayoutParams np = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        np.topMargin = dp(16);
        name.setLayoutParams(np);
        center.addView(name);
        String ver = "1.0";
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            ver = pi.versionName + " (" + pi.versionCode + ")";
        } catch (PackageManager.NameNotFoundException ignored) {
        }
        TextView tvVer = text(ver, 13, false, TEXT_SUB);
        LinearLayout.LayoutParams vp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        vp.topMargin = dp(6);
        tvVer.setLayoutParams(vp);
        center.addView(tvVer);
        root.addView(center);

        root.addView(navCard(
                navRow(R.drawable.ic_nav_github, "访问 GitHub 页面", v -> {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(GITHUB_URL)));
                    } catch (Exception e) {
                        toast("无法打开浏览器");
                    }
                })));
        return root;
    }

    // ---- 状态与日志 ----

    private void setShizukuRow(boolean ok) {
        ui.post(() -> {
            tvShizukuRow.setText(ok ? "Shizuku：已就绪" : "Shizuku：未就绪");
            tvShizukuRow.setTextColor(ok ? OK_FG : TEXT_SUB);
            btnShizuku.setVisibility(ok ? View.GONE : View.VISIBLE);
        });
    }

    private void setBadge(String s, boolean ok) {
        ui.post(() -> {
            tvBadge.setText(s);
            tvBadge.setTextColor(ok ? OK_FG : WARN_FG);
            tvBadge.setBackground(round(ok ? OK_BG : WARN_BG, 8, 0, 0));
        });
    }

    private void toast(String s) {
        ui.post(() -> Toast.makeText(this, s, Toast.LENGTH_LONG).show());
    }

    private void appendLog(String s) {
        ui.post(() -> {
            tvLog.append(s + "\n");
            if (autoScrollLog) logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    /** 执行期间每 400ms 轮询服务端 live log，只追加新增行，实现实时输出。 */
    private void startLiveLog(final ILspUserService s) {
        stopLiveLog();
        liveRunning = true;
        liveOffset = 0;
        liveThread = new Thread(() -> {
            while (liveRunning) {
                try {
                    String txt = s.sh("cat " + BAKASU_DIR + "/atoll_live.log 2>/dev/null");
                    int idx = txt.indexOf('\n');
                    String body = idx >= 0 ? txt.substring(idx + 1) : "";
                    if (body.length() > liveOffset) {
                        final String add = body.substring(liveOffset);
                        liveOffset = body.length();
                        ui.post(() -> {
                            tvLog.append(add);
                            if (autoScrollLog) logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
                        });
                    }
                } catch (Throwable ignored) {
                }
                try { Thread.sleep(400); } catch (InterruptedException ignored) {}
            }
        });
        liveThread.setDaemon(true);
        liveThread.start();
    }

    private void stopLiveLog() {
        liveRunning = false;
        if (liveThread != null) {
            try { liveThread.join(1000); } catch (InterruptedException ignored) {}
            liveThread = null;
        }
    }

    private void requestShizuku() {
        try {
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                setShizukuRow(true);
                bindUserService();
            } else {
                Shizuku.requestPermission(PERM_REQ);
            }
        } catch (Throwable t) {
            showHelp();
        }
    }

    private void showHelp() {
        String cmd = "adb shell sh /sdcard/Android/data/moe.shizuku.privileged.api/start.sh";
        new AlertDialog.Builder(this)
                .setTitle("启动 Shizuku")
                .setMessage("每次开机后 Shizuku 都需要重新启动：\n\n" +
                        "方式 A（电脑 adb，USB 或无线均可）：\n" + cmd + "\n\n" +
                        "方式 B（Android 11+ 无线调试，无需电脑）：\n" +
                        "开发者选项 → 无线调试 → 在 Shizuku 里点「通过无线调试启动」→ 配对。\n\n" +
                        "启动后回到本页面点「连接」。")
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
            toast("特权服务未绑定：先启动 Shizuku 并点「连接」");
            return false;
        }
        return true;
    }

    private void runHandoff() {
        if (!requireService() || exploiting) return;
        exploiting = true;
        ui.post(() -> {
            btnHandoff.setEnabled(false);
            btnHandoff.setAlpha(0.55f);
            btnHandoff.setText("提权并交接中…（10~60 秒）");
            btnZygote.setEnabled(false);
            btnZygisk.setEnabled(false);
            btnLsposed.setEnabled(false);
            btnModuleMgr.setEnabled(false);
            tvHandoff.setText("正在释放组件、设备端补丁与签名…");
            tvLog.setText("");
        });
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                startLiveLog(s);
                String pre = s.sh("ls -l " + BAKASU_DIR + "/ksu_load.sh "
                        + BAKASU_DIR + "/keyadd " + BAKASU_DIR + "/modsign.der "
                        + BAKASU_DIR + "/kernelsu.ko 2>&1");
                appendLog("[交接] 组件检查:\n" + pre);
                String out = s.exploitBakasu(Process.myUid());
                appendLog("[交接] 完整输出:\n" + out);
                String st = s.sh("cat " + BAKASU_DIR + "/handoff.status 2>/dev/null");
                if (st.contains("OK kbase=")) {
                    ui.post(() -> toast("提权并交接成功，BakaSU 已接管"));
                } else {
                    ui.post(() -> toast("交接未完成，详情见日志"));
                }
            } catch (Throwable t) {
                appendLog("[ERROR] handoff: " + t);
                ui.post(() -> toast("交接失败：" + t.getMessage()));
            } finally {
                stopLiveLog();
                exploiting = false;
                ui.post(() -> {
                    btnHandoff.setEnabled(true);
                    btnHandoff.setAlpha(1f);
                    btnHandoff.setText("提权并交接给 BakaSU");
                    btnZygote.setEnabled(true);
                    btnZygisk.setEnabled(true);
                    btnLsposed.setEnabled(true);
                    btnModuleMgr.setEnabled(true);
                });
                refreshStatus();
                refreshModules();
            }
        });
    }

    private void refreshStatus() {
        if (svc == null) {
            ui.post(() -> tvValHandoff.setText("Shizuku 未授权"));
            return;
        }
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                String st = s.sh(
                        "echo ST=$(cat " + BAKASU_DIR + "/handoff.status 2>/dev/null); "
                                + "echo MOD=$(grep -c '^kernelsu ' /proc/modules 2>/dev/null); "
                                + "echo SEL=$(getenforce); "
                                + "echo KBASE=$(grep -o 'kaslr_base=0x[0-9a-fA-F]*' "
                                + DIR + "/last_exploit.log 2>/dev/null | head -1 | cut -d= -f2); "
                                + "echo MGR=$(pm list packages 2>/dev/null | grep -cE 'resukisu|bakasu')");
                java.util.Map<String, String> kv = new java.util.HashMap<>();
                for (String line : st.split("\n")) {
                    int eq = line.indexOf('=');
                    if (eq > 0) kv.put(line.substring(0, eq).trim(), line.substring(eq + 1).trim());
                }
                final String state = kv.getOrDefault("ST", "");
                final String mod = "1".equals(kv.get("MOD")) ? "kernelsu 已加载" : "未加载";
                final String sel = kv.getOrDefault("SEL", "未知");
                final String kbase = kv.getOrDefault("KBASE", "—");
                final String mgr = "1".equals(kv.get("MGR")) ? "BakaSU" : "未发现";
                final boolean ok = state.startsWith("OK kbase=") && "1".equals(kv.get("MOD"));
                final String handoffText = ok ? "提权交接成功 · BakaSU 已接管（" + kbase + "）"
                        : state.isEmpty() ? "尚未完成交接" : state;
                ui.post(() -> {
                    tvValHandoff.setText(ok ? "已交接" : state.isEmpty() ? "未交接" : state);
                    tvValModule.setText(mod);
                    tvValSelinux.setText(sel);
                    tvValKbase.setText(kbase);
                    tvValManager.setText(mgr);
                    tvHandoff.setText(handoffText);
                    setBadge(ok ? "BakaSU 已接管" : "未就绪", ok);
                });
            } catch (Throwable t) {
                ui.post(() -> {
                    tvValHandoff.setText("查询失败");
                    setBadge("查询失败", false);
                });
            }
        });
    }

    private void runModuleAction(String label, String args) {
        if (!requireService() || moduleBusy) return;
        moduleBusy = true;
        ui.post(() -> {
            tvModules.setText("执行中：" + label + "…（引导 LSPosed 约需 2~3 分钟，保持亮屏）");
            btnZygote.setEnabled(false);
            btnZygisk.setEnabled(false);
            btnLsposed.setEnabled(false);
            btnModuleMgr.setEnabled(false);
            tvLog.setText("");
        });
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                startLiveLog(s);
                String out = s.module(args);
                appendLog("[模块 · " + label + "] 完整输出:\n" + out);
                boolean ok = !out.contains("[ERROR]") && !out.contains("no zygote64")
                        && !out.contains("no lsposed module") && !out.contains("no ZygiskNext");
                ui.post(() -> toast((ok ? "完成：" : "失败：") + label + "，详情见日志"));
            } catch (Throwable t) {
                appendLog("[ERROR] module " + label + ": " + t);
                ui.post(() -> toast("失败：" + label + " — " + t.getMessage()));
            } finally {
                stopLiveLog();
                moduleBusy = false;
                ui.post(() -> {
                    btnZygote.setEnabled(true);
                    btnZygisk.setEnabled(true);
                    btnLsposed.setEnabled(true);
                    btnModuleMgr.setEnabled(true);
                });
                refreshModules();
            }
        });
    }

    private void refreshModules() {
        if (svc == null) {
            ui.post(() -> tvModules.setText("未知（特权服务未绑定）"));
            return;
        }
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                String out = s.module("list");
                ui.post(() -> {
                    if (out.contains("[ERROR]")) {
                        tvModules.setText(out.trim());
                        return;
                    }
                    final List<String[]> rows = new ArrayList<>();
                    boolean in = false;
                    for (String line : out.split("\n")) {
                        String t = line.trim();
                        if (t.equals("#BEGIN")) { in = true; continue; }
                        if (t.equals("#END")) break;
                        if (!in) continue;
                        String[] f = t.split("\t", -1);
                        if (f.length >= 8) rows.add(f);
                    }
                    tvModules.setText("已安装模块：" + rows.size() + " 个"
                            + (moduleBusy ? "（执行中…）" : ""));
                    if (modulesExpanded) buildModuleRows(rows);
                });
            } catch (Throwable t) {
                ui.post(() -> tvModules.setText("查询失败: " + t));
            }
        });
    }

    private String formatSizeKb(String kb) {
        try {
            long v = Long.parseLong(kb.trim());
            if (v >= 1024 * 1024) return String.format("%.1f GB", v / 1024.0 / 1024.0);
            if (v >= 1024) return String.format("%.2f MB", v / 1024.0);
            return v + " KB";
        } catch (Exception e) {
            return kb + " KB";
        }
    }

    private void buildModuleRows(List<String[]> rows) {
        moduleList.removeAllViews();
        if (rows.isEmpty()) {
            TextView empty = text("（暂无模块，安装后点「刷新」）", 12, false, TEXT_SUB);
            empty.setLayoutParams(lp(8));
            moduleList.addView(empty);
            return;
        }
        for (String[] f : rows) {
            final String id = f[0], name = f[1], ver = f[2], author = f[3];
            String state = f[5], mounted = f[6], updatable = f[7];
            StringBuilder info = new StringBuilder();
            info.append("版本：").append(ver.isEmpty() ? "?" : ver).append("   ")
                    .append("作者：").append(author.isEmpty() ? "?" : author).append("\n")
                    .append(formatSizeKb(f[4])).append("  ")
                    .append("状态：").append(state).append("  ")
                    .append("挂载：").append("1".equals(mounted) ? "是" : "否")
                    .append("1".equals(updatable) ? "  [待合并更新]" : "");

            LinearLayout item = new LinearLayout(this);
            item.setOrientation(LinearLayout.VERTICAL);
            item.setBackground(round(BG_SOFT, 12, 0, 0));
            item.setPadding(dp(12), dp(10), dp(12), dp(10));
            item.setLayoutParams(lp(8));
            item.addView(text(name, 14, true));
            TextView tvInfo = text(info.toString(), 11, false, TEXT_SUB);
            tvInfo.setPadding(0, dp(4), 0, dp(8));
            item.addView(tvInfo);

            Button btnUpdate = button("更新", 2, v -> runModuleAction("更新 " + name, "update " + id));
            btnUpdate.setEnabled("1".equals(updatable));
            Button btnRemove = button("卸载", 2, v -> new AlertDialog.Builder(this)
                    .setTitle("卸载 " + name + "？")
                    .setMessage("删除 /data/adb/modules/" + id)
                    .setPositiveButton("删除", (d, w) ->
                            runModuleAction("卸载 " + name, "remove " + id))
                    .setNegativeButton("取消", null)
                    .show());
            item.addView(actionRow(btnUpdate, btnRemove));
            moduleList.addView(item);
        }
    }

    private void refreshLog() {
        if (!requireService()) return;
        final ILspUserService s = svc;
        io.execute(() -> {
            try {
                String run = s.sh("tail -60 " + BAKASU_DIR + "/handoff.log 2>/dev/null; "
                        + "echo '--- prepare ---'; tail -10 " + BAKASU_DIR + "/prepare.log 2>/dev/null");
                String detail = s.sh("echo '--- prepare.log ---'; tail -80 "
                        + BAKASU_DIR + "/prepare.log 2>/dev/null; "
                        + "echo '--- last_exploit.log ---'; tail -40 " + DIR + "/last_exploit.log 2>/dev/null; "
                        + "echo '--- lspd-start.log ---'; tail -30 " + BAKASU_DIR + "/lspd-start.log 2>/dev/null");
                ui.post(() -> {
                    tvLog.setText(run);
                    tvDetailLog.setText(detail);
                    if (autoScrollLog) logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
                });
            } catch (Throwable t) {
                appendLog("[ERROR] " + t);
            }
        });
    }
}
