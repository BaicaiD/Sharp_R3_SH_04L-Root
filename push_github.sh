#!/bin/bash
# push_github.sh —— 安全推送 SH-04L 方案仓库到 GitHub
#
# 用法：
#   1) 把你的 GitHub Personal Access Token 写入文件（只含 token 一行）：
#        D:\Google\Sharp\.gh_token
#      Windows:  notepad D:\Google\Sharp\.gh_token
#      （需要 repo 权限：classic token 勾 "repo"，或 fine-grained 勾 Contents: Read and write）
#
#   2) 执行：
#        bash push_github.sh
#
# 脚本行为：
#   - 从文件读 token（不打印）
#   - 用 API 创建仓库 Sharp_R3_SH_04L提权方案（已存在则跳过）
#   - push
#   - 最后从 .git/config 移除带 token 的 remote，避免泄漏
set -u

REPO_NAME="Sharp_R3_SH_04L提权方案"
TOKEN_FILE="/d/Google/Sharp/gh_token.txt"
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ ! -f "$TOKEN_FILE" ]; then
  echo "ERROR: 找不到 $TOKEN_FILE"
  echo "请先把 GitHub token 写入该文件（一行，无空格换行）"
  exit 1
fi

TOKEN=$(tr -d ' \r\n' < "$TOKEN_FILE")
if [ -z "$TOKEN" ]; then
  echo "ERROR: token 文件为空"
  exit 1
fi
echo "[1/4] token 已读取（长度 ${#TOKEN}，内容不显示）"

# ---- 取用户名 ----
USER=$(curl -s -H "Authorization: token $TOKEN" \
            -H "User-Agent: sh04l-push" \
            https://api.github.com/user \
       | sed -n 's/.*"login":"\([^"]*\)".*/\1/p' | head -1)
if [ -z "$USER" ]; then
  echo "ERROR: token 无效或网络不通（API /user 返回异常）"
  exit 1
fi
echo "[2/4] GitHub 用户: $USER"

# ---- 创建仓库（已存在会返回 422，忽略） ----
HTTP=$(curl -s -o /tmp/gh_create.json -w '%{http_code}' \
  -H "Authorization: token $TOKEN" \
  -H "User-Agent: sh04l-push" \
  -H "Accept: application/vnd.github+json" \
  -d "{\"name\":\"$REPO_NAME\",\"private\":false,\"description\":\"AQUOS R3 SH-04L 内核提权研究 · CVE-2022-25664 + CVE-2026-43499\"}" \
  https://api.github.com/user/repos)
case "$HTTP" in
  201) echo "[3/4] 仓库已创建" ;;
  422) echo "[3/4] 仓库已存在，直接推送" ;;
  *)   echo "[3/4] 创建仓库返回 HTTP $HTTP"; cat /tmp/gh_create.json | head -5 ;;
esac

# ---- push ----
cd "$REPO_DIR" || exit 1
git branch -M main 2>/dev/null

# 用 URL 内嵌 token 推送，推完立刻清掉 remote
git remote remove origin 2>/dev/null
git remote add origin "https://$USER:$TOKEN@github.com/$USER/$REPO_NAME.git"

echo "[4/4] 正在推送..."
if git push -u origin main 2>&1 | grep -v -i "token"; then
  echo
  echo "✅ 推送成功"
  echo "   仓库地址: https://github.com/$USER/$REPO_NAME"
else
  echo
  echo "❌ 推送失败，请检查 token 权限（需要 repo / Contents write）"
fi

# ---- 清理：移除带 token 的 remote ----
git remote remove origin 2>/dev/null
git remote add origin "https://github.com/$USER/$REPO_NAME.git" 2>/dev/null
echo
echo "已清理 .git/config 中的 token，remote 重置为无凭证 URL。"
echo "建议推送完成后删除 $TOKEN_FILE"
