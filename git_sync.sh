#!/bin/bash
# git_sync.sh
# 功能：将当前目录下的 ip.txt 及分国结果自动推送到 GitHub 仓库的指定分支
# 使用场景：配合 Cloudflare IP 优选工具，自动同步优选结果到远程仓库

# ==================== 切换到脚本所在目录 ====================
cd "$(dirname "$0")" || exit 1

# ==================== 环境变量净化与代理配置 ====================
# 关键：显式清除 NO_PROXY，防止继承上层主程序的直连标记导致 libcurl/git 强制绕过代理直连 GitHub
unset NO_PROXY no_proxy

GIT_PROXY_OPTS=""
for proxy_port in 7897 7890; do
    if curl -s --connect-timeout 1 "http://127.0.0.1:${proxy_port}" >/dev/null 2>&1; then
        export http_proxy="http://127.0.0.1:${proxy_port}"
        export https_proxy="http://127.0.0.1:${proxy_port}"
        export HTTP_PROXY="http://127.0.0.1:${proxy_port}"
        export HTTPS_PROXY="http://127.0.0.1:${proxy_port}"
        GIT_PROXY_OPTS="-c http.proxy=http://127.0.0.1:${proxy_port} -c http.https://github.com.proxy=http://127.0.0.1:${proxy_port}"
        break
    fi
done

# ==================== GitHub 认证信息加载 ====================
# 优先从环境变量加载；其次从本地 .github_token 文件加载（权限建议 600，已在 .gitignore 中）
github_token="$GITHUB_TOKEN"
if [ -z "$github_token" ] && [ -f ".github_token" ]; then
    github_token=$(tr -d ' \r\n' < .github_token)
fi

# GitHub 用户名
github_username="${GITHUB_USERNAME:-"qiucw23"}"

# 目标仓库名称
repo_name="${GITHUB_REPO:-"cf-ip"}"

# 目标分支
branch="${GITHUB_BRANCH:-"main"}"

# ==================== 检查必填项 ====================
if [ -z "$github_token" ]; then
    echo "❌ 错误: 未找到 GitHub Token，请设置 GITHUB_TOKEN 环境变量或在当前目录创建 .github_token 文件" >&2
    exit 1
fi

if [ -z "$github_username" ]; then
    echo "❌ 错误: 未指定 GitHub 用户名" >&2
    exit 1
fi

if [ -z "$repo_name" ]; then
    echo "❌ 错误: 未指定目标 GitHub 仓库名" >&2
    exit 1
fi

if [ ! -f "ip.txt" ]; then
    echo "❌ 错误: 当前目录下未找到 ip.txt 文件" >&2
    exit 1
fi

# ==================== 配置 Git 用户信息（防止 commit 失败） ====================
if ! git config user.name >/dev/null 2>&1; then
    git config user.name "$github_username"
fi
if ! git config user.email >/dev/null 2>&1; then
    git config user.email "${github_username}@users.noreply.github.com"
fi

# ==================== 确保 origin 指向正确的用户仓库 ====================
target_remote_url="https://${github_token}@github.com/${github_username}/${repo_name}.git"
current_origin=$(git remote get-url origin 2>/dev/null || echo "")

if [ -z "$current_origin" ]; then
    git remote add origin "$target_remote_url"
else
    git remote set-url origin "$target_remote_url"
fi

# ==================== 暂存并提交 ip.txt 与 config.json ====================
# 安全校验：确保 config.json 中不包含真实 Token
if [ -f "config.json" ] && grep -qiE '("CF_API_TOKEN":\s*"cfut_|"CF_ZONE_ID":\s*"[a-f0-9]{32}")' config.json; then
    echo "⚠️ 拦截提示: config.json 包含真实 Cloudflare 凭据，已跳过暂存 config.json 以防泄密（凭据应存放在 secrets.json 中）" >&2
    git add ip.txt ip_*.txt history_pool.txt 2>/dev/null || git add ip.txt
else
    git add ip.txt ip_*.txt history_pool.txt config.json 2>/dev/null || git add ip.txt config.json
fi

if git diff --cached --name-only | grep -q "config.json"; then
    commit_msg="Update ip.txt, regional files & config.json on $(date '+%Y-%m-%d %H:%M:%S')"
else
    commit_msg="Update ip.txt & regional files on $(date '+%Y-%m-%d %H:%M:%S')"
fi

if git diff --cached --quiet; then
    echo "ℹ️ ip.txt 与 config.json 无变动，保持当前提交"
else
    git commit -m "$commit_msg"
fi

# ==================== 推送到 GitHub ====================
echo "🚀 正在推送至 GitHub (${github_username}/${repo_name} @ ${branch})..."
push_ok=0
if git $GIT_PROXY_OPTS push "$target_remote_url" "HEAD:${branch}" --force; then
    push_ok=1
elif [ -n "$GIT_PROXY_OPTS" ]; then
    # 代理通路失败时降级直连：选中的前置节点一死，经 7890 的重试会全部撞在同一故障点上
    echo "⚠️ 经代理推送失败，降级直连重试..." >&2
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
    if git push "$target_remote_url" "HEAD:${branch}" --force; then
        push_ok=1
        echo "✅ 直连推送成功（代理通路不可用）"
    fi
fi

if [ "$push_ok" -eq 1 ]; then
    git update-ref "refs/remotes/origin/${branch}" HEAD 2>/dev/null || true
    echo "✅ 推送成功: https://github.com/${github_username}/${repo_name}"
    exit 0
else
    echo "❌ 推送失败（代理与直连均失败），请检查网络代理与 Token 权限" >&2
    exit 1
fi
