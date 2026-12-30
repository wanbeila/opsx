#!/usr/bin/env bash
# Deploy the committed control plane to one development host via OpenSSH.
set -euo pipefail
usage() {
  cat <<'HELP'
用法: ./scripts/deploy.sh [user@]host [-p 端口] [--listen IP:端口 --advertise 主机:端口]
       ./scripts/deploy.sh HOST [-p 端口] --check
       ./scripts/deploy.sh HOST [-p 端口] --status [任务号]
       ./scripts/deploy.sh HOST [-p 端口] --repair 任务号 | --reconcile 任务号
仅部署本地 HEAD 到 Linux/systemd 开发站点。默认首装 127.0.0.1:8443。
HELP
}
die() { echo "$*" >&2; exit 1; }
[[ $# -gt 0 ]] || { usage; exit 2; }
if [[ $1 == --help || $1 == -h ]]; then usage; exit; fi
host=$1; shift
[[ $host =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]*$ ]] || die '无效 SSH 主机'
mode=deploy task=- listen=- advertise=- port=
while [[ $# -gt 0 ]]; do
  case "$1" in
    -p) port=${2:?缺少端口}; shift ;;
    --listen) listen=${2:?缺少监听地址}; shift ;;
    --advertise) advertise=${2:?缺少通告地址}; shift ;;
    --check|--status|--repair|--reconcile)
      [[ $mode == deploy ]] || die '操作互斥'
      mode=${1#--}
      if [[ $mode == repair || $mode == reconcile || ($mode == status && ${2:--} != -*) ]]; then
        task=${2:?缺少任务号}; shift
        [[ $task =~ ^[a-f0-9]{16}$ ]] || die '无效任务号'
      fi ;;
    *) die "未知选项 $1" ;;
  esac
  shift
done
ssh_cmd=(ssh -o ServerAliveInterval=15)
if [[ -n $port ]]; then
  [[ $port =~ ^[0-9]{1,5}$ ]] && (( 10#$port > 0 && 10#$port <= 65535 )) || die '无效端口'
  ssh_cmd+=(-p "$port")
fi
if [[ $listen != - || $advertise != - ]]; then
  [[ $listen != - && $advertise != - && $listen =~ ^[a-zA-Z0-9.:-]+$ && $advertise =~ ^[a-zA-Z0-9.:-]+$ ]] || die '须同时提供 --listen 与 --advertise'
fi
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# The bootstrap travels as the SSH command, including for read-only probes.
# All positional parameters below use a restricted alphabet. No shell eval.
remote() {
  local source tty=-T
  source=$(base64 < "$bootstrap" | tr -d '\r\n')
  if [[ -t 0 ]]; then tty=-t; fi
  "${ssh_cmd[@]}" "$tty" "$host" "if [ \"\$(id -u)\" = 0 ]; then elevate=''; else elevate=sudo; fi; exec \$elevate /usr/bin/python3 -I -c 'import base64; SOURCE=base64.b64decode(\"$source\"); exec(SOURCE)' $*"
}
bootstrap=scripts/opsx_host.py
if [[ $mode == status || $mode == reconcile ]]; then
  remote "$mode" "$task"
  exit
fi
commit=$(git rev-parse --verify HEAD)
tag=$(git describe --tags --exact-match --match 'v[0-9]*' "$commit" 2>/dev/null || true)
echo "主机 $host · 本地构建 $commit"
if [[ -n $(git status --porcelain) ]]; then echo '注意：本次不包含未提交改动'; fi
work=$(mktemp -d "${TMPDIR:-/tmp}/opsx-deploy.XXXXXXXX")
upload=
cleanup() {
  if [[ -n $upload ]]; then "${ssh_cmd[@]}" -T "$host" "rm -f '$upload'" </dev/null || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
git show "$commit:scripts/opsx_host.py" > "$work/host.py"
bootstrap=$work/host.py
remote check "$task" "$listen" "$advertise" | tr -d '\r' | tee "$work/plan" | sed '/^OPSX_PLAN /d'
read -r marker arch plan current kind < <(grep '^OPSX_PLAN ' "$work/plan")
[[ $arch =~ ^(amd64|arm64|loong64)$ && $plan =~ ^[a-f0-9]{64}$ && $current =~ ^([a-f0-9]{7,40}|unknown)$ ]] || die '无法解析远端预检'
history=known
if [[ $kind != install && $current != "$commit" ]]; then
  if [[ $current != unknown ]] && git cat-file -e "$current^{commit}" 2>/dev/null; then
    if git merge-base --is-ancestor "$commit" "$current"; then die '拒绝回退到旧提交'; fi
    if ! git merge-base --is-ancestor "$current" "$commit"; then history=unknown; fi
  else
    history=unknown
  fi
fi
[[ $mode != repair || ($history == known && $current != "$commit") ]] || die '修复必须使用包含故障提交的后续提交'
if [[ $mode == check ]]; then
  echo "Git 顺序 ${history}。待构建后核对制品、主密钥、迁移和 Agent 兼容性。"
  exit
fi

mkdir "$work/src"
git archive "$commit" | tar -x -C "$work/src"
date_utc=$(git show -s --format=%cI "$commit")
(
  cd "$work/src"
  export GOWORK=off
  ver=$(go run ./scripts/build-version "$tag")
  echo "版本 $ver · linux/$arch"
  (cd web && npm ci --no-audit --no-fund)
  make ui
  pkg=github.com/suaniao-tech/opsx/internal/version
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X $pkg.Version=$ver -X $pkg.Commit=$commit -X $pkg.BuildDate=$date_utc" \
    -o "$work/opsx" ./cmd/opsx
)
sha=$(shasum -a 256 "$work/opsx" | awk '{print $1}')
size=$(wc -c < "$work/opsx" | tr -d ' ')
upload=$("${ssh_cmd[@]}" -T "$host" 'umask 077; mktemp /tmp/opsx.XXXXXXXXXXXX' </dev/null)
[[ $upload =~ ^/tmp/opsx\.[a-zA-Z0-9]{12}$ ]] || { upload=; die '远端临时路径异常'; }
"${ssh_cmd[@]}" -T "$host" "cat > '$upload'" < "$work/opsx"
echo "主机 $host · $kind · 本地构建 $commit · SHA-256 $sha"
echo "断线后查询：$0 $host ${port:+-p $port }--status"
remote apply "$task" "$listen" "$advertise" "$plan" "$history" "$commit" "$sha" "$size" "$upload"
if [[ $kind == install && ($listen == - || $listen == 127.0.0.1:8443) ]]; then
  echo "ssh ${port:+-p $port }-L 127.0.0.1:18443:127.0.0.1:8443 $host"
  echo 'https://127.0.0.1:18443/init'
fi
