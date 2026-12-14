#!/bin/bash
SECS="${1:-30}"
up0=$(timeout 4 adb shell 'cut -d" " -f1 /proc/uptime' 2>/dev/null | tr -d '\r\n')
timeout 5 adb shell 'rm -f /data/local/tmp/gl.log; cd /data/local/tmp && ./ghostlock > /data/local/tmp/gl.log 2>&1 &' >/dev/null 2>&1
for i in $(seq 1 $((SECS*2))); do
  sleep 0.5
  st=$(timeout 3 adb get-state 2>/dev/null | tr -d '\r\n')
  [ "$st" != "device" ] && { echo "[MON] DEVICE-GONE at $((i/2))s => PANIC"; timeout 5 adb shell 'tail -6 /data/local/tmp/gl.log' 2>/dev/null; exit 2; }
  up=$(timeout 3 adb shell 'cut -d" " -f1 /proc/uptime' 2>/dev/null | tr -d '\r\n')
  [ -n "$up" ] && [ -n "$up0" ] && awk "BEGIN{exit !($up < $up0)}" && { echo "[MON] REBOOT ${up0}->${up}"; exit 3; }
done
echo "[MON] alive after ${SECS}s"
timeout 6 adb shell 'tail -18 /data/local/tmp/gl.log' 2>/dev/null
