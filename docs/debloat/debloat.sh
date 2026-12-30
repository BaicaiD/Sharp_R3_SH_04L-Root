#!/bin/sh
# SH-04L 预装精简 / 一键恢复脚本
# 用法（在已 root 的设备上执行）：
#   adb push docs/debloat/debloat.sh /data/local/tmp/
#   adb shell 'sh /data/local/tmp/debloat.sh disable'   # 停用清单
#   adb shell 'sh /data/local/tmp/debloat.sh restore'   # 恢复清单
# 默认动作 = restore（安全优先）

PKGS="
com.google.android.apps.bard
com.google.android.apps.tachyon
com.google.android.videos
com.nttdocomo.android.accountauthenticator
com.nttdocomo.android.accountwipe
com.nttdocomo.android.anmane2
com.nttdocomo.android.apnsw
com.nttdocomo.android.applicationmanager
com.nttdocomo.android.atf
com.nttdocomo.android.cloudset
com.nttdocomo.android.databackup
com.nttdocomo.android.devicehelp
com.nttdocomo.android.docomoset
com.nttdocomo.android.felicaremotelock
com.nttdocomo.android.idmanager
com.nttdocomo.android.initialization
com.nttdocomo.android.osv
com.nttdocomo.android.pf.dcmippushaggregator
com.nttdocomo.android.pf.dcmwappush
com.nttdocomo.android.phonemotion
com.nttdocomo.android.remotelock
com.nttdocomo.android.screenlockservice
com.nttdocomo.android.voiceeditor
com.nttdocomo.android.wipe
jp.co.nttdocomo.anshinmode
jp.co.nttdocomo.bridgelauncher
jp.co.nttdocomo.lcsapp
jp.co.omronsoft.android.decoemojimanager_docomo
jp.co.sharp.android.LockWeatherWidget
jp.co.sharp.android.friendlink
jp.co.sharp.android.gaming
jp.co.sharp.android.iwnnime.ml
jp.co.sharp.android.kittingapp
jp.co.sharp.android.locationattribution
jp.co.sharp.android.locationinfoquoter2
jp.co.sharp.android.migratepicture
jp.co.sharp.android.preincontentscopy
jp.co.sharp.android.restoreguide
jp.co.sharp.android.restorescreen
jp.co.sharp.android.service.hikarieffect
jp.co.sharp.android.settingDefaultHome
jp.co.sharp.android.shinstructionmanual04lb
jp.co.sharp.android.shinstructionmanual04lc
"

MODE="${1:-restore}"
case "$MODE" in
  disable) ACTION="disable-user --user 0" ;;
  restore) ACTION="enable" ;;
  *)
    echo "usage: $0 [disable|restore]" >&2
    exit 1
    ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "need root: run via 'su -c' or on a rooted shell" >&2
  exit 1
fi

N=0
for p in $PKGS; do
  pm $ACTION "$p" >/dev/null 2>&1 && N=$((N + 1)) || echo "skip: $p"
done
echo "done: $MODE $N packages"
