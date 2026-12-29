package com.sh04l.lspmanager;

import android.app.Application;
import rikka.shizuku.ShizukuProvider;

public class App extends Application {
    @Override
    public void onCreate() {
        // 本机没有 Sui，跳过自动初始化，避免多余弹窗
        ShizukuProvider.disableAutomaticSuiInitialization();
        super.onCreate();
    }
}