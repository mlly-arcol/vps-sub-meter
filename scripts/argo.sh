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

resolve_preferred_ips_file() {
  local raw='' vsm_bin="${prefix}/usr/local/bin/vps-sub-meter"
  if [[ -x "$vsm_bin" ]] && command -v jq >/dev/null 2>&1; then
    raw=$("$vsm_bin" --root "$VSM_ROOT" config show 2>/dev/null | jq -r '.argo.preferred_ips_file // empty' 2>/dev/null || true)
  fi
  raw=${raw:-/etc/vps-sub-meter/argo-ips.txt}
  if [[ "$VSM_ROOT" == "/" ]]; then
    printf '%s' "$raw"
  else
    printf '%s/%s' "$prefix" "${raw#/}"
  fi
}

is_public_ipv4_str() {
  local ip=${1-}
  [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS=. a b c d
  read -r a b c d <<<"$ip"
  ((10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255)) || return 1
  a=$((10#$a)); b=$((10#$b))
  ((a != 0 && a != 10 && a != 127 && a < 240)) || return 1
  ((a == 169 && b == 254)) && return 1
  ((a == 172 && b >= 16 && b <= 31)) && return 1
  ((a == 192 && b == 168)) && return 1
  ((a == 100 && b >= 64 && b <= 127)) && return 1
  ((a == 192 && b == 0 && 10#$c == 2)) && return 1
  ((a == 198 && b == 51 && 10#$c == 100)) && return 1
  ((a == 203 && b == 0 && 10#$c == 113)) && return 1
  return 0
}

lookup_ip_country() {
  local ip=${1:?} cc=''
  [[ "$VSM_ROOT" == "/" ]] || return 0
  command -v curl >/dev/null 2>&1 || return 0
  cc=$(curl --disable --noproxy '*' --silent --connect-timeout 2 --max-time 3 \
    "http://ip-api.com/json/${ip}?fields=status,countryCode" 2>/dev/null \
    | jq -r 'if .status == "success" then (.countryCode // empty) else empty end' 2>/dev/null || true)
  if [[ ! $cc =~ ^[A-Za-z]{2}$ ]]; then
    cc=$(curl --disable --noproxy '*' --silent --connect-timeout 2 --max-time 3 \
      "https://api.ip.sb/geoip/${ip}" 2>/dev/null \
      | jq -r '.country_code // empty' 2>/dev/null || true)
  fi
  if [[ $cc =~ ^[A-Za-z]{2}$ ]]; then
    printf '%s' "${cc^^}"
  fi
}

lookup_ip_countries_batch() {
  local -n _out_map=$1
  shift
  local -a ips=("$@")
  [[ "$VSM_ROOT" == "/" ]] || return 0
  ((${#ips[@]} > 0)) || return 0
  command -v curl >/dev/null 2>&1 || return 0
  command -v jq >/dev/null 2>&1 || return 0

  local idx=0 total=${#ips[@]} end payload resp q cc batch_ok=1
  while ((idx < total)); do
    end=$((idx + 100))
    ((end > total)) && end=$total
    payload=$(printf '%s\n' "${ips[@]:idx:end-idx}" | jq -R . | jq -sc 'map({query: .})') || { batch_ok=0; break; }
    resp=$(curl --disable --noproxy '*' --silent --connect-timeout 3 --max-time 6 \
      -H 'Content-Type: application/json' -d "$payload" \
      'http://ip-api.com/batch?fields=query,status,countryCode' 2>/dev/null || true)
    if [[ -n $resp ]] && jq -e 'type == "array"' >/dev/null 2>&1 <<<"$resp"; then
      while IFS=$'\t' read -r q cc; do
        if [[ -n $q && $cc =~ ^[A-Za-z]{2}$ ]]; then
          _out_map[$q]=${cc^^}
        fi
      done < <(jq -r '.[] | select(.status == "success" and .query and .countryCode) | [.query, .countryCode] | @tsv' <<<"$resp" 2>/dev/null || true)
    else
      batch_ok=0
      break
    fi
    idx=$end
  done

  if ((batch_ok == 0 && total <= 10)); then
    local ip
    for ip in "${ips[@]}"; do
      [[ -n ${_out_map[$ip]+x} ]] && continue
      cc=$(lookup_ip_country "$ip" || true)
      [[ $cc =~ ^[A-Za-z]{2}$ ]] && _out_map[$ip]=${cc^^}
    done
  fi
}

parse_argo_ips_file() {
  local file=${1:?}
  [[ -r "$file" ]] || return 0
  local -A seen=()
  local line before_hash after_hash cc tok ip port_part
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line#$'\xef\xbb\xbf'}
    line=${line%$'\r'}
    line=${line#"${line%%[![:space:]]*}"}
    [[ -n $line && $line != \#* ]] || continue
    if [[ $line == *#* ]]; then
      before_hash=${line%%#*}
      after_hash=${line#*#}
    else
      before_hash=$line
      after_hash=''
    fi
    before_hash=${before_hash//,/ }
    before_hash=${before_hash//，/ }
    local -a toks=()
    read -r -a toks <<<"$before_hash"
    local i=0 n=${#toks[@]}
    while ((i < n)); do
      tok=${toks[i]}
      ip=$tok
      if [[ $tok == *:* ]]; then
        ip=${tok%%:*}
        port_part=${tok#*:}
        [[ $port_part =~ ^[0-9]+$ ]] && ((10#$port_part >= 1 && 10#$port_part <= 65535)) || { ((i += 1)); continue; }
      fi
      if is_public_ipv4_str "$ip" && [[ -z ${seen[$ip]+x} ]]; then
        seen[$ip]=1
        cc=''
        if ((i + 1 < n)) && [[ ${toks[i + 1]} =~ ^[A-Za-z]{2}$ ]]; then
          cc=${toks[i + 1]^^}
          ((i += 1))
        elif ((i + 1 == n)) && [[ -n $after_hash ]]; then
          local c_trim=${after_hash#"${after_hash%%[![:space:]]*}"}
          if [[ $c_trim =~ ^([A-Za-z]{2})($|[^A-Za-z0-9]) ]]; then
            cc=${BASH_REMATCH[1]^^}
          fi
        fi
        printf '%s\t%s\n' "${cc:-CF}" "$ip"
      fi
      ((i += 1))
    done
  done <"$file"
}

write_argo_ips_file() {
  local file=${1:?}
  shift
  local dir tmp
  dir=$(dirname "$file")
  mkdir -p "$dir"
  tmp=$(mktemp "${dir}/.vsm-argo-ips.XXXXXX")
  {
    printf '# Argo 优选 IP 列表（每行一个公网 IPv4，可带国家简写，如 104.16.0.1#HK）\n'
    local entry
    for entry in "$@"; do
      printf '%s\n' "$entry"
    done
  } >"$tmp"
  chmod 0644 "$tmp"
  mv -fT "$tmp" "$file"
}

cmd_ips_show() {
  local file
  file=$(resolve_preferred_ips_file)
  if [[ ! -s "$file" ]]; then
    return 0
  fi
  local cc ip
  while IFS=$'\t' read -r cc ip; do
    [[ -n $ip ]] && printf '%s %s\n' "$cc" "$ip"
  done < <(parse_argo_ips_file "$file")
}

cmd_ips_set() {
  local no_geoip=0 append=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --no-geoip) no_geoip=1; shift ;;
      --append) append=1; shift ;;
      *) break ;;
    esac
  done
  local raw_input=''
  if [[ $# -gt 0 ]]; then
    raw_input="$*"
  elif [[ ! -t 0 ]]; then
    raw_input=$(cat)
  fi
  raw_input=${raw_input//$'\r'/}
  raw_input=${raw_input//$'\n'/ }
  raw_input=${raw_input//,/ }
  raw_input=${raw_input//，/ }

  local file
  file=$(resolve_preferred_ips_file)
  local -A seen=()
  local -a ordered_ips=()
  local -A entry_cc=()
  if ((append)) && [[ -s "$file" ]]; then
    local old_cc old_ip
    while IFS=$'\t' read -r old_cc old_ip; do
      [[ -n $old_ip && -z ${seen[$old_ip]+x} ]] || continue
      seen[$old_ip]=1
      ordered_ips+=("$old_ip")
      [[ $old_cc != CF ]] && entry_cc[$old_ip]=$old_cc
    done < <(parse_argo_ips_file "$file")
  fi

  local -a tokens=() need_geoip=()
  read -r -a tokens <<<"$raw_input"
  local i=0 n=${#tokens[@]} tok ip_part cc_part=''
  while ((i < n)); do
    tok=${tokens[i]}
    [[ -n $tok ]] || { ((i += 1)); continue; }
    cc_part=''
    if [[ $tok == *#* ]]; then
      ip_part=${tok%%#*}
      local raw_cc=${tok#*#}
      if [[ $raw_cc =~ ^([A-Za-z]{2})($|[^A-Za-z0-9]) ]]; then
        cc_part=${BASH_REMATCH[1]^^}
      fi
    else
      ip_part=$tok
      if ((i + 1 < n)) && [[ ${tokens[i + 1]} =~ ^[A-Za-z]{2}$ ]]; then
        cc_part=${tokens[i + 1]^^}
        ((i += 1))
      fi
    fi
    local ip_only=$ip_part
    if [[ $ip_part == *:* ]]; then
      ip_only=${ip_part%%:*}
      local p=${ip_part#*:}
      if [[ ! $p =~ ^[0-9]+$ ]] || ((10#$p < 1 || 10#$p > 65535)); then
        echo "Argo 优选 IP 必须是公网 IPv4 地址: $tok" >&2
        return 2
      fi
    fi
    if ! is_public_ipv4_str "$ip_only"; then
      echo "Argo 优选 IP 必须是公网 IPv4 地址: $tok" >&2
      return 2
    fi
    if [[ -z ${seen[$ip_only]+x} ]]; then
      seen[$ip_only]=1
      ordered_ips+=("$ip_only")
      if [[ -n $cc_part ]]; then
        entry_cc[$ip_only]=$cc_part
      elif ((no_geoip == 0)); then
        need_geoip+=("$ip_only")
      fi
    fi
    ((i += 1))
  done

  if [[ ${#ordered_ips[@]} -eq 0 ]]; then
    echo "请输入至少一个 Argo 优选 IP" >&2
    return 2
  fi

  local -A geo_cc=()
  if [[ $VSM_ROOT == / && $no_geoip -eq 0 && ${#need_geoip[@]} -gt 0 ]]; then
    lookup_ip_countries_batch geo_cc "${need_geoip[@]}" || true
  fi

  local -a out_entries=()
  local ip_item cc_val
  for ip_item in "${ordered_ips[@]}"; do
    cc_val=${entry_cc[$ip_item]:-${geo_cc[$ip_item]:-}}
    if [[ -n $cc_val ]]; then
      out_entries+=("${ip_item}#${cc_val}")
    else
      out_entries+=("$ip_item")
    fi
  done

  write_argo_ips_file "$file" "${out_entries[@]}"
}

cmd_ips_clear() {
  local file
  file=$(resolve_preferred_ips_file)
  write_argo_ips_file "$file"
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
  ips-path)
    resolve_preferred_ips_file
    printf '\n'
    ;;
  ips-show)
    cmd_ips_show
    ;;
  ips-set)
    cmd_ips_set "$@"
    ;;
  ips-clear)
    cmd_ips_clear
    ;;
  *)
    echo "用法: $0 {setup [--token-stdin|--reuse-token]|refresh [--require-token]|check|disable|ips-path|ips-show|ips-set [--no-geoip] [--append] ...|ips-clear}" >&2
    exit 2
    ;;
esac
