#!/usr/bin/env bash
set -euo pipefail

# Optional Cloudflare Tunnel (`cloudflared`) setup over strict HTTP/2 TCP.

VSM_ROOT="${VSM_ROOT:-/}"
prefix="${VSM_ROOT%/}"
[[ "$VSM_ROOT" == "/" ]] && prefix=""

CMD="${1:-}"
shift || true
ARGO_DIR="${prefix}/etc/cloudflared"
TOKEN_FILE="${ARGO_DIR}/vps-sub-meter-argo.token"
INGRESS_FILE="${ARGO_DIR}/vps-sub-meter-argo.yml"
ARGO_UNIT="vps-sub-meter-argo.service"
UNIT_FILE="${prefix}/etc/systemd/system/${ARGO_UNIT}"
MANAGED_CF="${prefix}/usr/local/lib/vps-sub-meter/bin/cloudflared"
HOST_STATE="${prefix}/var/lib/vps-sub-meter/host-state.json"

record_cloudflared_state() {
  local ownership=${1:?} bin_path=${2:?}
  command -v jq >/dev/null 2>&1 || return 0
  mkdir -p "$(dirname "$HOST_STATE")"
  if [[ ! -f "$HOST_STATE" ]]; then
    cat >"$HOST_STATE" <<'EOF'
{
  "schema": 1,
  "accounts_created": [],
  "groups_created": [],
  "dirs_created": [],
  "units_managed": [],
  "cores": {},
  "ufw_rules": [],
  "sysctl": {
    "managed_file": null,
    "keys": {}
  }
}
EOF
    chmod 0640 "$HOST_STATE"
  fi
  local tmp
  tmp=$(mktemp "$(dirname "$HOST_STATE")/.host-state.XXXXXX")
  jq --arg own "$ownership" --arg bin "$bin_path" \
    '.cores.cloudflared = {ownership: $own, bin: $bin}' "$HOST_STATE" >"$tmp"
  chmod 0640 "$tmp"
  mv -f "$tmp" "$HOST_STATE"
}

resolve_cloudflared() {
  local rec_bin=""
  if [[ -r "$HOST_STATE" ]] && command -v jq >/dev/null 2>&1; then
    rec_bin=$(jq -r '.cores.cloudflared.bin // empty' "$HOST_STATE" 2>/dev/null || true)
    if [[ -n "$rec_bin" ]]; then
      local p="$rec_bin"
      [[ "$VSM_ROOT" != "/" ]] && p="${prefix}/${rec_bin#/}"
      if [[ -x "$p" ]]; then
        printf '%s' "$rec_bin"
        return 0
      fi
    fi
  fi
  if [[ -x "$MANAGED_CF" ]]; then
    printf '%s' "/usr/local/lib/vps-sub-meter/bin/cloudflared"
    return 0
  fi
  if [[ -x "${prefix}/usr/local/bin/cloudflared" ]]; then
    record_cloudflared_state "external" "/usr/local/bin/cloudflared"
    printf '%s' "/usr/local/bin/cloudflared"
    return 0
  fi
  return 1
}

install_cloudflared() (
  if resolve_cloudflared >/dev/null 2>&1; then
    return 0
  fi
  local version=2026.11.2 arch digest candidate
  case "$(dpkg --print-architecture)" in
    amd64) arch=amd64; digest=56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf ;;
    arm64) arch=arm64; digest=04a7b7f08bce85d56b26ffe1fdbfbb21a074495a363d16f0783c40e25b5c5281 ;;
    *) echo "不支持的架构" >&2; return 2 ;;
  esac
  mkdir -p "$(dirname "$MANAGED_CF")" || return
  candidate=$(mktemp "${MANAGED_CF}.XXXXXX") || return
  trap 'rm -f -- "$candidate"' EXIT
  curl --disable -fsSL --proto '=https' --retry 3 \
    -o "$candidate" \
    "https://github.com/cloudflare/cloudflared/releases/download/${version}/cloudflared-linux-${arch}" || return
  if ! printf '%s  %s\n' "$digest" "$candidate" | sha256sum --check --status; then
    echo "cloudflared 安装包 SHA-256 校验失败" >&2
    return 2
  fi
  chmod 0755 "$candidate" || return
  mv -fT -- "$candidate" "$MANAGED_CF" || return
  record_cloudflared_state "managed" "/usr/local/lib/vps-sub-meter/bin/cloudflared"
)

render_ingress() {
  local config=$1 secrets=$2
  jq --slurpfile keys "$secrets" '
    def trimmed: gsub("^\\s+|\\s+$"; "");
    def is_ip_host: length == 0 or contains(":") or test("^([0-9]+\\.){3}[0-9]+$");
    def regex_literal: explode | map(. as $c | if ("\\.^$|?*+()[]{}" | explode | index($c)) == null then [$c] else [92, $c] end) | add | implode;
    def origin_host:
      if . == "0.0.0.0" then "127.0.0.1" elif . == "::" then "[::1]"
      elif contains(":") then "[\(.)]" else . end;
    . as $cfg | .argo as $argo |
    if $argo.enabled | not then error("Argo 尚未启用") else
    {ingress: ([
      {hostname: ($argo.sub_domain | trimmed | ascii_downcase), path: "^/sub(/|$)", service: "http://127.0.0.1:\($argo.loopback_sub_port)"}
    ] + [ $argo.ws_inbounds[] | . as $ws |
      ($keys[0].argo_ws[$ws.id].path // error("缺少 Argo WS 路径，请先运行 vsm apply")) | split("?")[0] as $path |
      if ($path | startswith("/")) | not then error("Argo WS 路径必须以 / 开头") else
        {hostname: ($argo.tunnel_domain | trimmed | ascii_downcase), path: "^\($path | regex_literal)$", service: "\(if $ws.tls then "https" else "http" end)://\($ws.listen | origin_host):\($ws.port)"}
        + if $ws.tls then ($cfg.domain | trimmed | if is_ip_host then "www.bing.com" else . end) as $sni |
          {originRequest: {originServerName: $sni, caPool: "/var/lib/vps-sub-meter/certificates/\($sni)/fullchain.pem"}}
          else {} end
      end
    ] + [{service: "http_status:404"}])} end
  ' <<<"$config"
}

configure_connector() (
  set -e
  umask 077
  local force_restart=$1 candidate_token=${2:-} staging config changed=0 cf_bin cf_exec
  cf_bin=$(resolve_cloudflared)
  cf_exec="$cf_bin"
  [[ "$VSM_ROOT" != "/" ]] && cf_exec="${prefix}/${cf_bin#/}"

  config=$("${prefix}/usr/local/bin/vps-sub-meter" --root "$VSM_ROOT" config show)
  staging=$(mktemp -d "$ARGO_DIR/.vsm-argo.XXXXXX")
  trap 'rm -rf -- "$staging"' EXIT
  render_ingress "$config" "${prefix}/etc/vps-sub-meter/secrets.json" >"$staging/ingress.yml"
  "$cf_exec" tunnel --config "$staging/ingress.yml" ingress validate >/dev/null

  cat >"$staging/unit" <<EOF
[Unit]
Description=vps-sub-meter Cloudflare Tunnel (HTTP/2 TCP)
After=network-online.target vps-sub-meter.service vps-sub-meter-xray.service vps-sub-meter-singbox.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=${cf_bin} tunnel --config /etc/cloudflared/vps-sub-meter-argo.yml --no-autoupdate --no-prechecks --protocol http2 --edge-ip-version 4 --metrics 127.0.0.1:20241 run --token-file /etc/cloudflared/vps-sub-meter-argo.token
Restart=on-failure
RestartSec=5s
TimeoutStopSec=35s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/cloudflared

[Install]
WantedBy=multi-user.target
EOF
  if [[ -n $candidate_token ]]; then
    mv -fT "$candidate_token" "$TOKEN_FILE"
  fi
  if ! cmp -s "$staging/ingress.yml" "$INGRESS_FILE"; then
    mv -fT "$staging/ingress.yml" "$INGRESS_FILE"
    changed=1
  fi
  if ! cmp -s "$staging/unit" "$UNIT_FILE"; then
    install -m 0644 "$staging/unit" "$UNIT_FILE"
    if [[ "$VSM_ROOT" == "/" ]]; then
      systemctl daemon-reload
    fi
    changed=1
  fi
  if [[ "$VSM_ROOT" == "/" ]]; then
    if [[ $force_restart == 1 ]]; then
      systemctl enable "$ARGO_UNIT"
      systemctl restart "$ARGO_UNIT"
    elif [[ $changed == 1 ]]; then
      systemctl try-restart "$ARGO_UNIT"
    fi
  fi
)

probe_subscription() {
  local target=$1 protocol=$2 max_time=$3
  # Keep the bearer URL in curl's standard input rather than its process arguments.
  [[ $target != *[[:cntrl:]]* ]] || return 1
  target=${target//\\/\\\\}
  target=${target//\"/\\\"}
  printf 'url = "%s"\n' "$target" |
    curl --disable --config - --globoff --noproxy '*' --proto "=$protocol" \
      --silent --max-time "$max_time" --output /dev/null --write-out '%{http_code}'
}

check_connector() {
  local config port url route svc ready_json ready_conns local_code public_code ok=0
  local ws_id ws_listen ws_port host_check
  config=$("${prefix}/usr/local/bin/vps-sub-meter" --root "$VSM_ROOT" config show)
  port=$(jq -er '.argo.loopback_sub_port' <<<"$config")
  url=$("${prefix}/usr/local/bin/vps-sub-meter" --root "$VSM_ROOT" sub --json | jq -er '.argo.shadowrocket // empty') || true
  if [[ -z $url ]]; then
    echo 'Argo 订阅地址不可用，请确认已启用 Argo 并运行 vsm apply。' >&2
    return 1
  fi
  route=${url#*://}
  route=/${route#*/}

  svc=$(systemctl is-active "$ARGO_UNIT" 2>/dev/null || true)
  svc=${svc:-unknown}
  printf '连接器：%s\n' "$svc"
  [[ $svc == active ]] || ok=1

  ready_json=$(curl -sS --max-time 5 http://127.0.0.1:20241/ready 2>/dev/null || true)
  if [[ -n $ready_json ]]; then
    ready_conns=$(jq -r '.readyConnections // empty' <<<"$ready_json" 2>/dev/null || true)
    if [[ -n $ready_conns && $ready_conns =~ ^[0-9]+$ ]]; then
      printf '隧道连接：%s 条就绪连接\n' "$ready_conns"
      ((ready_conns > 0)) || ok=1
    else
      printf '隧道连接：未就绪 (%s)\n' "$ready_json"
      ok=1
    fi
  else
    printf '隧道连接：无法访问本机指标端点 (127.0.0.1:20241)\n'
    ok=1
  fi

  local_code=$(probe_subscription "http://127.0.0.1:$port$route" http 10 || true)
  if [[ $local_code == 200 ]]; then
    printf '本机订阅回源：HTTP %s\n' "$local_code"
  else
    printf '本机订阅回源：HTTP %s\n' "${local_code:-000}"
    ok=1
  fi

  public_code=$(probe_subscription "$url" https 12 || true)
  if [[ $public_code == 200 ]]; then
    printf '公网 Argo 订阅：HTTP %s\n' "$public_code"
  else
    printf '公网 Argo 订阅：HTTP %s\n' "${public_code:-000}"
    ok=1
  fi

  while IFS=$'\t' read -r ws_id ws_listen ws_port; do
    [[ -n $ws_id ]] || continue
    host_check=${ws_listen#[}
    host_check=${host_check%]}
    if [[ $host_check == 0.0.0.0 ]]; then host_check=127.0.0.1; fi
    if [[ $host_check == :: ]]; then host_check=::1; fi
    if timeout 2 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host_check" "$ws_port" 2>/dev/null; then
      printf 'WS 入站 [%s]：%s:%s 正常监听\n' "$ws_id" "$ws_listen" "$ws_port"
    else
      printf 'WS 入站 [%s]：%s:%s 未监听\n' "$ws_id" "$ws_listen" "$ws_port"
      ok=1
    fi
  done < <(jq -r '.argo.ws_inbounds[] | [.id, .listen, (.port | tostring)] | @tsv' <<<"$config")

  return "$ok"
}

case "$CMD" in
  setup)
    if [[ ${1:-} == --reuse-token ]]; then
      if [[ ! -s $TOKEN_FILE ]] || [[ -z $(tr -d '[:space:]' <"$TOKEN_FILE") ]]; then
        echo '未找到已保存的 Tunnel Token，请输入新的 Token' >&2
        exit 2
      fi
      install_cloudflared
      configure_connector 1
      echo 'Argo 连接器已使用已保存的 Token 启动。'
      exit 0
    fi
    token=''
    if [[ $# -eq 1 && $1 == --token-stdin ]]; then
      IFS= read -r token || true
    elif [[ $# -eq 0 && -t 0 ]]; then
      IFS= read -rs -p 'Cloudflare Tunnel Token: ' token || true
      printf '\n' >&2
    else
      echo '请用 argo.sh setup 交互输入 Token，或通过 setup --token-stdin 从标准输入读取。' >&2
      exit 2
    fi
    [[ -n $token ]] || { echo 'Cloudflare Tunnel Token 不能为空' >&2; exit 2; }
    install_cloudflared
    mkdir -p "$ARGO_DIR"
    umask 077
    token_tmp=$(mktemp "$ARGO_DIR/.vsm-argo-token.XXXXXX")
    trap 'rm -f -- "$token_tmp"' EXIT
    printf '%s\n' "$token" >"$token_tmp"
    configure_connector 1 "$token_tmp"
    ;;
  refresh)
    if [[ ! -s $TOKEN_FILE ]] || [[ -z $(tr -d '[:space:]' <"$TOKEN_FILE") ]]; then
      if [[ ${1:-} == --require-token ]]; then
        echo '尚未配置 Tunnel Token，请先执行「配置并启用」' >&2
        exit 2
      fi
      exit 0
    fi
    configure_connector 0
    if [[ ${1:-} == --require-token ]]; then
      if systemctl is-active --quiet "$ARGO_UNIT" 2>/dev/null; then
        echo 'Argo 回源规则已同步，连接器运行正常。'
      else
        echo 'Argo 回源规则已同步，但连接器当前未运行（可执行「配置并启用」启动）。'
      fi
    fi
    ;;
  check)
    check_connector
    ;;
  disable)
    if [[ "$VSM_ROOT" == "/" ]]; then
      systemctl disable --now "$ARGO_UNIT" 2>/dev/null || true
    fi
    ;;
  *)
    echo "用法: $0 {setup [--token-stdin|--reuse-token]|refresh [--require-token]|check|disable}" >&2
    exit 2
    ;;
esac
