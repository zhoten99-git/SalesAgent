#!/bin/bash
# ==========================================
# 辛孚营销Agent — 一键启动脚本
# 启动后端 API 服务 + 打开前端页面
# ==========================================

cd "$(dirname "$0")"

echo "🧪 辛孚营销Agent 启动中..."
echo ""

# 检查 Python 依赖
python3 -c "import flask, flask_cors" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "📦 安装依赖..."
    pip3 install flask flask-cors --quiet
fi

# 启动后端（后台运行）
echo "🚀 启动后端 API (端口 3001)..."
cd Quote/backend
python3 server.py &
BACKEND_PID=$!
cd ../..

# 等待后端就绪
echo "⏳ 等待后端就绪..."
for i in $(seq 1 30); do
    curl -s http://localhost:3001/api/health > /dev/null 2>&1 && break
    sleep 0.5
done

if curl -s http://localhost:3001/api/health > /dev/null 2>&1; then
    echo "✅ 后端已就绪: http://localhost:3001"
else
    echo "⚠️  后端启动超时，请检查端口 3001"
fi

# 打开前端
echo "🌐 打开销售端 (http://localhost:3001)..."
open http://localhost:3001
echo "🌐 打开管理端 (http://localhost:3001/admin)..."
open http://localhost:3001/admin

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  销售端 → http://localhost:3001"
echo "         账户: sales · manager"
echo "  管理端 → http://localhost:3001/admin"
echo "         账户: admin"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "按 Ctrl+C 停止后端服务"

# 等待用户终止
trap "kill $BACKEND_PID 2>/dev/null; echo '👋 已停止'; exit 0" INT TERM
wait $BACKEND_PID
