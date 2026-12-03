#!/usr/bin/env bash
# SecPanel 启动脚本：系统 libsqlite3/libstdc++ 优先，规避 IDE 自带旧库冲突
cd "$(dirname "$0")"
export LD_LIBRARY_PATH=/lib64:/usr/lib64:${LD_LIBRARY_PATH:-}
exec python3 server.py "$@"
