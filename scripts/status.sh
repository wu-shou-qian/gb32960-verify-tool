#!/bin/bash
# 状态脚本：看进程是否还活着，并提示日志位置。

APP_HOME="$(cd "$(dirname "$0")/.." && pwd)"
PID_FILE="$APP_HOME/app.pid"
LOG_FILE="$APP_HOME/app.log"

if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  PID="$(cat "$PID_FILE")"
  echo "[状态] 运行中  PID=$PID"
  # 顺带显示进程详情（启动时间、内存等）
  ps -o pid,ppid,etime,rss,cmd -p "$PID" 2>/dev/null
else
  echo "[状态] 未运行"
fi
echo "日志：$LOG_FILE"
