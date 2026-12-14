#!/bin/bash
# run_probe.sh <ENV字符串> <观察秒数>
# 后台启动探针 -> 每 0.5s 探测设备是否还在 -> 掉线立即判 PANIC/REBOOT
ENVS="$1"; SECS="${2:-6}"
LOG=/data/local/tmp/exp.log

up0=$(timeout 4 adb shell 'cut -d" " -f1 /proc/uptime' 2>/dev/null | tr -d '\r\n')
timeout 5 adb shell "rm -f $LOG; cd /data/local/tmp && sh -c 'env $ENVS ./gpE' > $LOG 2>&1 &" >/dev/null 2>&1; sleep 0.4; timeout 4 adb shell 'ps -A 2>/dev/null | grep -c gpE'

n=$(( SECS * 2 ))
for i in $(seq 1 $n); do
  sleep 0.5
  st=$(timeout 3 adb get-state 2>/dev/null | tr -d '\r\n')
  if [ "$st" != "device" ]; then
    echo "[MON] DEVICE-GONE at ${i}x0.5s  => PANIC/REBOOT"
    exit 2
  fi
  up=$(timeout 3 adb shell 'cut -d" " -f1 /proc/uptime' 2>/dev/null | tr -d '\r\n')
  if [ -n "$up" ] && [ -n "$up0" ]; then
    if awk "BEGIN{exit !($up < $up0)}"; then
      echo "[MON] UPTIME-RESET ${up0}->${up}  => PANIC/REBOOT"
      exit 3
    fi
  fi
done

echo "[MON] device alive after ${SECS}s"
timeout 5 adb shell "cat $LOG" 2>/dev/null | grep -E "PRE|tgkill|WAIT_REQ|paint:|VERDICT|SURVIVED" | cut -c1-90 | tail -6
exit 0
# 追加：探针进程各线程状态（区分 D=内核阻塞 / R=用户态自旋）
P=$(timeout 4 adb shell "ps -A 2>/dev/null | grep gpE | head -1 | awk '{print \\$2}'" 2>/dev/null | tr -d '\r\n')
if [ -n "$P" ]; then
  echo "[MON] threads of pid=$P:"
  timeout 5 adb shell "cat /proc/$P/task/*/stat 2>/dev/null" 2>/dev/null | awk -F') ' '{split($1,a,"("); tid=a[2]; split($2,b," "); printf "  tid=%s state=%s wchan_unused\n", tid, b[1]}' | head -8
fi
