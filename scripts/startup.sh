#!/bin/bash
# 启动脚本：把 jar 用 nohup 丢到后台运行，断开 SSH 也不退出。
# 核心原理：nohup java -jar ... &  （忽略挂断信号 + 后台运行）+ 记录 PID。

# 定位项目根目录（本脚本在 scripts/ 下，根目录是它的上一级）
APP_HOME="$(cd "$(dirname "$0")/.." && pwd)"
PID_FILE="$APP_HOME/app.pid"
LOG_FILE="$APP_HOME/app.log"
PORT="${PORT:-8080}"   # 可用环境变量覆盖：PORT=9001 ./startup.sh

# 自动找 build/libs 下的 jar（不写死版本号）
JAR="$(ls "$APP_HOME"/build/libs/*.jar 2>/dev/null | head -1)"
if [ -z "$JAR" ]; then
  echo "[错误] 没找到 jar，请先在项目根目录执行 ./gradlew bootJar"
  exit 1
fi

# 若已在运行则不重复启动（kill -0 只探测进程是否存在，不真的发信号）
if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "[跳过] 已在运行 (PID=$(cat "$PID_FILE"))，如需重启用 ./restart.sh"
  exit 1
fi

# nohup：忽略 SIGHUP；&：后台运行；> ... 2>&1：stdout+stderr 都写进日志文件
nohup java -jar "$JAR" --server.port="$PORT" > "$LOG_FILE" 2>&1 &
echo $! > "$PID_FILE"   # $! = 刚启动的后台进程 PID，存起来供 stop 使用

echo "[启动] PID=$(cat "$PID_FILE")  端口=$PORT"
echo "       jar  = $JAR"
echo "       日志 = $LOG_FILE   （实时看日志：tail -f $LOG_FILE）"
