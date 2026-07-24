#!/bin/bash
# 停止脚本：读出 PID 文件里的进程号，先优雅停（TERM），停不掉再强杀（KILL）。

APP_HOME="$(cd "$(dirname "$0")/.." && pwd)"
PID_FILE="$APP_HOME/app.pid"

if [ ! -f "$PID_FILE" ]; then
  echo "[停止] 未找到 $PID_FILE，可能未运行"
  exit 0
fi

PID="$(cat "$PID_FILE")"
if ! kill -0 "$PID" 2>/dev/null; then
  echo "[停止] 进程 $PID 不存在（可能已退出），清理 PID 文件"
  rm -f "$PID_FILE"
  exit 0
fi

# 先发 SIGTERM，给 JVM 优雅退出的机会
kill "$PID"
echo "[停止] 已发送停止信号给 PID=$PID，等待退出..."
for i in $(seq 1 10); do
  kill -0 "$PID" 2>/dev/null || break
  sleep 1
done

# 10 秒还没退就强杀
if kill -0 "$PID" 2>/dev/null; then
  kill -9 "$PID"
  echo "[停止] 超时，已强制杀掉 PID=$PID"
fi

rm -f "$PID_FILE"
echo "[停止] 完成"
