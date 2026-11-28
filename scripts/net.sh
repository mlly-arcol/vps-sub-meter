#!/usr/bin/env bash
set -euo pipefail

# Host network helper:
#   - Explicit, previewable, reversible sysctl tuning tracked in host-state.json
#   - Isolated nftables table (`inet vps_sub_meter_hy2`) for Hysteria2 port hopping
#   - Differential UFW rule synchronization scoped to project-managed rules

VSM_ROOT="${VSM_ROOT:-/}"
_prefix="${VSM_ROOT%/}"
[[ "$VSM_ROOT" == "/" ]] && _prefix=""

TABLE="vps_sub_meter_hy2"
HOST_STATE="${_prefix}/var/lib/vps-sub-meter/host-state.json"
SYSCTL_CONF="${_prefix}/etc/sysctl.d/99-vps-sub-meter.conf"

SYSCTL_KEYS=(
  "net.core.default_qdisc"
  "net.ipv4.tcp_congestion_control"
  "net.core.rmem_max"
  "net.core.wmem_max"
  "net.core.rmem_default"
  "net.core.wmem_default"
  "net.ipv4.udp_rmem_min"
  "net.ipv4.udp_wmem_min"
  "net.mptcp.enabled"
)

declare -A SYSCTL_RECOMMENDED=(
  ["net.core.default_qdisc"]="fq"
  ["net.ipv4.tcp_congestion_control"]="bbr"
  ["net.core.rmem_max"]="16777216"
  ["net.core.wmem_max"]="16777216"
  ["net.core.rmem_default"]="1048576"
  ["net.core.wmem_default"]="1048576"
  ["net.ipv4.udp_rmem_min"]="16384"
  ["net.ipv4.udp_wmem_min"]="16384"
  ["net.mptcp.enabled"]="0"
)

ensure_host_state() {
  local dir
  dir=$(dirname "$HOST_STATE")
  mkdir -p "$dir"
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
}

update_host_state() {
  local filter=${1:?missing jq filter}
  shift
  ensure_host_state
  local dir tmp
  dir=$(dirname "$HOST_STATE")
  tmp=$(mktemp "${dir}/.host-state.XXXXXX")
  jq "$@" "$filter" "$HOST_STATE" >"$tmp"
  chmod 0640 "$tmp"
  mv -f "$tmp" "$HOST_STATE"
}

read_sysctl_current() {
  local key=${1:?missing key}
  if command -v sysctl >/dev/null 2>&1; then
    sysctl -n "$key" 2>/dev/null | tr -d '\r' | head -n1 || true
  fi
}

is_known_sysctl_key() {
  local target=${1:?} k
  for k in "${SYSCTL_KEYS[@]}"; do
    if [[ "$k" == "$target" ]]; then
      return 0
    fi
  done
  return 1
}

write_sysctl_conf_from_state() {
  local dir tmp
  dir=$(dirname "$SYSCTL_CONF")
  mkdir -p "$dir"
  tmp=$(mktemp "${dir}/.99-vsm-sysctl.XXXXXX")
  : >"$tmp"
  local count=0 k v
  for k in "${SYSCTL_KEYS[@]}"; do
    v=$(jq -r --arg k "$k" '.sysctl.keys[$k].applied // empty' "$HOST_STATE" 2>/dev/null || true)
    if [[ -n "$v" ]]; then
      printf '%s = %s\n' "$k" "$v" >>"$tmp"
      ((count += 1))
    fi
  done
  if ((count == 0)); then
    rm -f "$tmp"
    rm -f "$SYSCTL_CONF"
    return 0
  fi
  chmod 0644 "$tmp"
  mv -f "$tmp" "$SYSCTL_CONF"
}

cmd_tune_preview() {
  local as_json=0
  if [[ "${1:-}" == "--json" ]]; then
    as_json=1
  fi
  ensure_host_state
  local legacy_exists="false"
  [[ -e "$SYSCTL_CONF" ]] && legacy_exists="true"

  if ((as_json)); then
    local items='[]' k cur rec orig app
    for k in "${SYSCTL_KEYS[@]}"; do
      cur=$(read_sysctl_current "$k")
      rec="${SYSCTL_RECOMMENDED[$k]}"
      orig=$(jq -r --arg k "$k" '.sysctl.keys[$k].original // empty' "$HOST_STATE")
      app=$(jq -r --arg k "$k" '.sysctl.keys[$k].applied // empty' "$HOST_STATE")
      items=$(jq -c \
        --arg key "$k" \
        --arg current "$cur" \
        --arg recommended "$rec" \
        --arg recorded_original "$orig" \
        --arg recorded_applied "$app" \
        '. + [{
          key: $key,
          current: (if $current == "" then null else $current end),
          recommended: $recommended,
          recorded_original: (if $recorded_original == "" then null else $recorded_original end),
          recorded_applied: (if $recorded_applied == "" then null else $recorded_applied end)
        }]' <<<"$items")
    done
    jq -n --argjson legacy_file_exists "$legacy_exists" --arg managed_file "$SYSCTL_CONF" --argjson keys "$items" \
      '{legacy_file_exists: $legacy_file_exists, managed_file: $managed_file, keys: $keys}'
    return 0
  fi

  printf '内核网络参数预览（默认不自动写入宿主机 sysctl）：\n'
  if [[ "$legacy_exists" == "true" ]]; then
    printf '  检测到配置文件：%s\n' "$SYSCTL_CONF"
  fi
  local idx=1 k cur rec orig app note
  for k in "${SYSCTL_KEYS[@]}"; do
    cur=$(read_sysctl_current "$k")
    rec="${SYSCTL_RECOMMENDED[$k]}"
    orig=$(jq -r --arg k "$k" '.sysctl.keys[$k].original // empty' "$HOST_STATE")
    app=$(jq -r --arg k "$k" '.sysctl.keys[$k].applied // empty' "$HOST_STATE")
    note=""
    if [[ -n "$app" && -n "$cur" && "$cur" != "$app" ]]; then
      note=" [管理员已改为 ${cur}，跳过自动覆盖]"
    elif [[ -n "$orig" ]]; then
      note=" [原值=${orig}]"
    fi
    printf '  %d. %-35s 当前=%s  建议=%s%s\n' "$idx" "$k" "${cur:-未知}" "$rec" "$note"
    ((idx += 1))
  done
}

cmd_tune_sysctl() {
  local raw_keys=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --keys)
        raw_keys=${2:?缺少 --keys 参数}
        shift 2
        ;;
      *)
        echo "未知参数: $1" >&2
        exit 2
        ;;
    esac
  done

  local selected=()
  if [[ -n "$raw_keys" ]]; then
    IFS=',' read -r -a selected <<<"$raw_keys"
  else
    selected=("${SYSCTL_KEYS[@]}")
  fi
  if [[ ${#selected[@]} -eq 0 ]]; then
    echo "未选中任何 sysctl 键。" >&2
    exit 2
  fi

  ensure_host_state
  local k rec cur prev_orig applied_val failed=0
  for k in "${selected[@]}"; do
    k=${k#"${k%%[![:space:]]*}"}
    k=${k%"${k##*[![:space:]]}"}
    [[ -n "$k" ]] || continue
    if ! is_known_sysctl_key "$k"; then
      echo "不支持的 sysctl 键: $k" >&2
      exit 2
    fi
    rec="${SYSCTL_RECOMMENDED[$k]}"
    cur=$(read_sysctl_current "$k")
    prev_orig=$(jq -r --arg k "$k" '.sysctl.keys[$k].original // empty' "$HOST_STATE")
    if [[ -z "$prev_orig" ]]; then
      prev_orig="$cur"
    fi
    if ! sysctl -w "${k}=${rec}" >/dev/null 2>&1; then
      echo "应用 sysctl ${k}=${rec} 失败，已跳过" >&2
      failed=1
      continue
    fi
    applied_val=$(read_sysctl_current "$k")
    [[ -n "$applied_val" ]] || applied_val="$rec"
    update_host_state \
      '.sysctl.managed_file = $mf | .sysctl.keys[$k] = {original: $orig, applied: $app}' \
      --arg mf "$SYSCTL_CONF" \
      --arg k "$k" \
      --arg orig "$prev_orig" \
      --arg app "$applied_val"
    printf '已应用 %s = %s（原值: %s）\n' "$k" "$applied_val" "${prev_orig:-未知}"
  done

  write_sysctl_conf_from_state
  return "$failed"
}

cmd_restore_sysctl() {
  ensure_host_state
  local keys_json
  keys_json=$(jq -r '.sysctl.keys // {} | keys[]' "$HOST_STATE" 2>/dev/null || true)
  if [[ -z "$keys_json" ]]; then
    if [[ -e "$SYSCTL_CONF" ]]; then
      echo "提示: 未找到项目的 sysctl 原值记录，已保留遗留文件 ${SYSCTL_CONF}（请管理员自行核对）。"
    else
      echo "未记录任何需要恢复的 sysctl 参数。"
    fi
    return 0
  fi

  local k orig app cur skipped=0
  while IFS= read -r k; do
    [[ -n "$k" ]] || continue
    orig=$(jq -r --arg k "$k" '.sysctl.keys[$k].original // empty' "$HOST_STATE")
    app=$(jq -r --arg k "$k" '.sysctl.keys[$k].applied // empty' "$HOST_STATE")
    cur=$(read_sysctl_current "$k")
    if [[ -z "$orig" ]]; then
      echo "跳过 ${k}: 缺少原值记录"
      skipped=1
      continue
    fi
    if [[ -n "$cur" && -n "$app" && "$cur" != "$app" ]]; then
      echo "跳过 ${k}: 当前值 (${cur}) 已被管理员调整为非项目设定值 (${app})"
      skipped=1
      continue
    fi
    if sysctl -w "${k}=${orig}" >/dev/null 2>&1; then
      update_host_state 'del(.sysctl.keys[$k])' --arg k "$k"
      printf '已恢复 %s = %s\n' "$k" "$orig"
    else
      echo "恢复 ${k}=${orig} 失败，保留记录。" >&2
      skipped=1
    fi
  done <<<"$keys_json"

  write_sysctl_conf_from_state
  if ((skipped == 0)); then
    update_host_state '.sysctl.managed_file = null'
  fi
}

cmd_sync_ufw() {
  if ! command -v ufw >/dev/null 2>&1; then
    echo "UFW 未安装，跳过防火墙规则同步。"
    return 0
  fi
  if ! ufw status 2>/dev/null | grep -qi '^Status: active'; then
    echo "UFW 未启用，跳过防火墙规则同步。"
    return 0
  fi

  ensure_host_state
  local desired=() spec
  for spec in "$@"; do
    if [[ "$spec" =~ ^[0-9]+(:[0-9]+)?/(tcp|udp)$ ]]; then
      desired+=("$spec")
    else
      echo "无效 UFW 端口规格: $spec" >&2
      return 2
    fi
  done

  local prev_raw=()
  mapfile -t prev_raw < <(jq -r '.ufw_rules[]? // empty' "$HOST_STATE" 2>/dev/null || true)

  local errs=0
  local kept=()
  local old_spec found d
  for old_spec in "${prev_raw[@]:-}"; do
    [[ -n "$old_spec" ]] || continue
    found=0
    for d in "${desired[@]:-}"; do
      if [[ "$d" == "$old_spec" ]]; then
        found=1
        break
      fi
    done
    if ((found == 0)); then
      if ufw delete allow "$old_spec" >/dev/null 2>&1; then
        printf '已移除旧 UFW 规则: %s\n' "$old_spec"
      else
        echo "移除旧 UFW 规则失败: ${old_spec}" >&2
        kept+=("$old_spec")
        errs=1
      fi
    fi
  done

  local new_rules=("${kept[@]:-}")
  for d in "${desired[@]:-}"; do
    [[ -n "$d" ]] || continue
    if ufw allow "$d" comment "vps-sub-meter" >/dev/null 2>&1; then
      new_rules+=("$d")
    else
      echo "添加 UFW 规则失败: ${d}" >&2
      errs=1
    fi
  done

  local json_rules='[]' r
  for r in "${new_rules[@]:-}"; do
    [[ -n "$r" ]] || continue
    json_rules=$(jq -c --arg r "$r" 'if index($r) then . else . + [$r] end' <<<"$json_rules")
  done
  update_host_state '.ufw_rules = $rules' --argjson rules "$json_rules"
  return "$errs"
}

CMD="${1:-}"
shift || true

case "$CMD" in
  tune-preview)
    cmd_tune_preview "$@"
    ;;
  tune-sysctl)
    cmd_tune_sysctl "$@"
    ;;
  restore-sysctl)
    cmd_restore_sysctl "$@"
    ;;
  apply-hy2)
    iface=${1:?usage: net.sh apply-hy2 <iface> <start-end> <target_port>}
    range=${2:?usage: net.sh apply-hy2 <iface> <start-end> <target_port>}
    target=${3:?usage: net.sh apply-hy2 <iface> <start-end> <target_port>}
    [[ "$iface" =~ ^[a-zA-Z0-9_.-]+$ ]] || { echo "无效网卡名" >&2; exit 2; }
    [[ "$range" =~ ^[0-9]+-[0-9]+$ ]] || { echo "无效端口范围" >&2; exit 2; }
    [[ "$target" =~ ^[0-9]+$ ]] || { echo "无效目标端口" >&2; exit 2; }
    nft delete table inet "$TABLE" 2>/dev/null || true
    nft -f - <<EOF
table inet ${TABLE} {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "${iface}" fib daddr type local udp dport ${range} counter redirect to :${target} comment "vps-sub-meter Hy2 port hopping"
  }
}
EOF
    ;;
  cleanup-hy2)
    nft delete table inet "$TABLE" 2>/dev/null || true
    ;;
  sync-ufw)
    cmd_sync_ufw "$@"
    ;;
  *)
    echo "用法: $0 {tune-preview [--json]|tune-sysctl [--keys k1,k2]|restore-sysctl|apply-hy2|cleanup-hy2|sync-ufw}" >&2
    exit 2
    ;;
esac
