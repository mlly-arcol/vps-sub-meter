#!/usr/bin/env bash
set -euo pipefail

site=${1:?用法: check-external-cert-vm.sh <既有网站 HTTPS URL> [订阅监听地址=127.0.0.1]}
address=${2:-127.0.0.1}

plan=$(vsm plan --json)
jq -e '
  (.cert_source | startswith("external-")) and
  all(.listeners[]; .purpose != "acme-http01") and
  any(.services[]; .unit == "vps-sub-meter-cert-renew.timer" and .action == "stop_disable")
' >/dev/null <<<"$plan"

timer=vps-sub-meter-cert-renew.timer
if systemctl is-active --quiet "$timer" || systemctl is-enabled --quiet "$timer"; then
  echo "外部证书模式下续期 timer 仍在运行或已启用。" >&2
  exit 1
fi

host=$(jq -er '.tls_sni' <<<"$plan")
port=$(vsm config show | jq -er '.server.https_port')
url=$(vsm sub --json | jq -er '.direct.clash')
curl --silent --show-error --fail --max-time 10 --noproxy '*' --output /dev/null -- "$site"
# 通过 stdin 传入 URL，避免将订阅凭据写入日志或 curl 进程参数。
status=$(printf 'url = "%s"\n' "$url" | curl --silent --fail --max-time 10 --noproxy '*' \
  --resolve "$host:$port:$address" --output /dev/null --write-out '%{http_code}' --config -) || {
  echo '订阅 TLS 或 HTTP 请求失败。' >&2
  exit 1
}
if [[ $status != 200 ]]; then
  printf '订阅请求返回 HTTP %s。\n' "$status" >&2
  exit 1
fi
printf '网站与订阅均可用，项目 ACME timer 已停用。\n'
