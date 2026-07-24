#!/bin/bash
# 重启脚本：先 stop 再 startup。发布新版本时用（配合 git pull + ./gradlew bootJar）。

DIR="$(cd "$(dirname "$0")" && pwd)"
"$DIR/stop.sh"
sleep 1
"$DIR/startup.sh"
