#!/usr/bin/env bash
set -euo pipefail

# Official core installer/updater with protocol-filtered selection,
# project-managed binary paths, external core reuse, and strict SHA-256 verification.

XRAY_VERSION="${XRAY_VERSION:-26.11.9}"
SING_BOX_VERSION="${SING_BOX_VERSION:-1.14.2}"
VSM_ROOT="${VSM_ROOT:-/}"

ACTION=""
CORES_ARG=""
MIGRATE_MANAGED=0
USE_EXISTING=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    ensure|update)
      ACTION="$1"
      shift
      ;;
    --root)
      VSM_ROOT=${2:?missing --root dir}
      shift 2
      ;;
    --cores)
      CORES_ARG=${2:?missing --cores list}
      shift 2
      ;;
    --use-existing)
      USE_EXISTING+=("${2:?missing core=path}")
      shift 2
      ;;
    --migrate-managed)
      MIGRATE_MANAGED=1
      shift
      ;;
    -h|--help)
      echo "用法: $0 [ensure|update] [--cores xray,sing-box] [--use-existing core=/path] [--migrate-managed] [--root dir]"
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      exit 2
      ;;
  esac
done

[[ -n "$ACTION" ]] || ACTION="ensure"

prefix="${VSM_ROOT%/}"
[[ "$VSM_ROOT" == "/" ]] && prefix=""

MANAGED_BIN_DIR="${prefix}/usr/local/lib/vps-sub-meter/bin"
MANAGED_XRAY_ASSET_DIR="${prefix}/usr/local/lib/vps-sub-meter/share/xray"
HOST_STATE="${prefix}/var/lib/vps-sub-meter/host-state.json"

case "$(uname -m)" in
  x86_64)  ARCH_SB="amd64"; ARCH_XRAY="64" ;;
  aarch64) ARCH_SB="arm64"; ARCH_XRAY="arm64-v8a" ;;
  *) echo "不支持的架构: $(uname -m)" >&2; exit 2 ;;
esac

at_least() {
  [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]
}

ensure_host_state() {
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
}

record_core_state() {
  local key=${1:?} ownership=${2:?} bin_path=${3:?} asset_dir=${4:-}
  command -v jq >/dev/null 2>&1 || return 0
  ensure_host_state
  local tmp
  tmp=$(mktemp "$(dirname "$HOST_STATE")/.host-state.XXXXXX")
  jq --arg k "$key" --arg own "$ownership" --arg bin "$bin_path" --arg asset "$asset_dir" \
    '.cores[$k] = (
      {ownership: $own, bin: $bin}
      + (if $asset != "" then {asset_dir: $asset} else {} end)
    )' "$HOST_STATE" >"$tmp"
  chmod 0640 "$tmp"
  mv -f "$tmp" "$HOST_STATE"
}

resolve_core_bin() {
  local name=${1:?} key rec_bin=""
  key=${name//-/_}
  if [[ -r "$HOST_STATE" ]] && command -v jq >/dev/null 2>&1; then
    rec_bin=$(jq -r --arg k "$key" '.cores[$k].bin // empty' "$HOST_STATE" 2>/dev/null || true)
    if [[ -n "$rec_bin" ]]; then
      local p="${prefix}${rec_bin}"
      [[ "$VSM_ROOT" == "/" ]] && p="$rec_bin"
      if [[ -x "$p" ]]; then
        printf '%s' "$p"
        return 0
      fi
    fi
  fi
  if [[ -x "${MANAGED_BIN_DIR}/${name}" ]]; then
    printf '%s' "${MANAGED_BIN_DIR}/${name}"
    return 0
  fi
  if [[ -x "${prefix}/usr/local/bin/${name}" ]]; then
    printf '%s' "${prefix}/usr/local/bin/${name}"
    return 0
  fi
  return 1
}

github_asset_sha256() {
  local repo=$1 tag=$2 asset=$3
  curl -fsSL --proto '=https' --retry 3 \
    -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/${repo}/releases/tags/${tag}" \
    | jq -r --arg name "$asset" '.assets[] | select(.name == $name) | .digest // empty' \
    | sed -n 's/^sha256://p'
}

install_xray() {
  local work asset url expected
  work=$(mktemp -d)
  trap 'rm -rf "$work"' RETURN
  asset="Xray-linux-${ARCH_XRAY}.zip"
  url="https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/${asset}"
  expected=$(github_asset_sha256 "XTLS/Xray-core" "v${XRAY_VERSION}" "$asset")
  if [[ -z "$expected" ]]; then
    curl -fsSL --proto '=https' --retry 3 -o "$work/${asset}.dgst" "${url}.dgst"
    expected=$(awk '/SHA2-256/{print $2; exit}' "$work/${asset}.dgst")
  fi
  [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "无法获取 Xray 官方 SHA-256 摘要，中止" >&2; exit 2; }
  echo "正在下载 Xray v${XRAY_VERSION} ..."
  curl -fsSL --proto '=https' --retry 3 -o "$work/$asset" "$url"
  printf '%s  %s\n' "$expected" "$work/$asset" | sha256sum --check --status
  mkdir -p "$MANAGED_BIN_DIR" "$MANAGED_XRAY_ASSET_DIR"
  unzip -p "$work/$asset" xray > "$work/xray"
  install -m 0755 "$work/xray" "${MANAGED_BIN_DIR}/.xray.new"
  mv -f "${MANAGED_BIN_DIR}/.xray.new" "${MANAGED_BIN_DIR}/xray"
  unzip -oq "$work/$asset" geoip.dat geosite.dat -d "$MANAGED_XRAY_ASSET_DIR" 2>/dev/null || true
  record_core_state "xray" "managed" "/usr/local/lib/vps-sub-meter/bin/xray" "/usr/local/lib/vps-sub-meter/share/xray"
  echo "Xray v${XRAY_VERSION} 安装完成 (${MANAGED_BIN_DIR}/xray)"
}

install_singbox() {
  local work asset url expected
  work=$(mktemp -d)
  trap 'rm -rf "$work"' RETURN
  asset="sing-box-${SING_BOX_VERSION}-linux-${ARCH_SB}.tar.gz"
  url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${asset}"
  expected=$(github_asset_sha256 "SagerNet/sing-box" "v${SING_BOX_VERSION}" "$asset")
  [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "无法获取 sing-box 官方 SHA-256 摘要，中止" >&2; exit 2; }
  echo "正在下载 sing-box v${SING_BOX_VERSION} ..."
  curl -fsSL --proto '=https' --retry 3 -o "$work/$asset" "$url"
  printf '%s  %s\n' "$expected" "$work/$asset" | sha256sum --check --status
  tar -xzf "$work/$asset" -C "$work" "sing-box-${SING_BOX_VERSION}-linux-${ARCH_SB}/sing-box"
  mkdir -p "$MANAGED_BIN_DIR"
  install -m 0755 "$work/sing-box-${SING_BOX_VERSION}-linux-${ARCH_SB}/sing-box" "${MANAGED_BIN_DIR}/.sing-box.new"
  mv -f "${MANAGED_BIN_DIR}/.sing-box.new" "${MANAGED_BIN_DIR}/sing-box"
  record_core_state "sing_box" "managed" "/usr/local/lib/vps-sub-meter/bin/sing-box" ""
  echo "sing-box v${SING_BOX_VERSION} 安装完成 (${MANAGED_BIN_DIR}/sing-box)"
}

for spec in "${USE_EXISTING[@]:-}"; do
  [[ -n "$spec" ]] || continue
  core_name=${spec%%=*}
  core_path=${spec#*=}
  check_path="$core_path"
  [[ "$VSM_ROOT" != "/" ]] && check_path="${prefix}/${core_path#/}"
  [[ -x "$check_path" ]] || { echo "指定的外部内核不可执行: $core_path" >&2; exit 2; }
  case "$core_name" in
    xray)
      asset=""
      if [[ -d "${prefix}/usr/local/share/xray" ]]; then
        asset="/usr/local/share/xray"
      fi
      record_core_state "xray" "external" "$core_path" "$asset"
      echo "已登记复用外部 xray 内核: $core_path"
      ;;
    sing-box|sing_box)
      record_core_state "sing_box" "external" "$core_path" ""
      echo "已登记复用外部 sing-box 内核: $core_path"
      ;;
    cloudflared)
      record_core_state "cloudflared" "external" "$core_path" ""
      echo "已登记复用外部 cloudflared: $core_path"
      ;;
    *)
      echo "不支持的内核名称: $core_name" >&2
      exit 2
      ;;
  esac
done

if ((MIGRATE_MANAGED)); then
  mkdir -p "$MANAGED_BIN_DIR" "$MANAGED_XRAY_ASSET_DIR"
  if [[ -x "${prefix}/usr/local/bin/xray" && ! -e "${MANAGED_BIN_DIR}/xray" ]]; then
    install -m 0755 "${prefix}/usr/local/bin/xray" "${MANAGED_BIN_DIR}/xray"
    if [[ -d "${prefix}/usr/local/share/xray" ]]; then
      cp -rn "${prefix}/usr/local/share/xray/." "${MANAGED_XRAY_ASSET_DIR}/" 2>/dev/null || true
    fi
    record_core_state "xray" "managed" "/usr/local/lib/vps-sub-meter/bin/xray" "/usr/local/lib/vps-sub-meter/share/xray"
    echo "已将 xray 迁入项目受管目录: ${MANAGED_BIN_DIR}/xray"
  fi
  if [[ -x "${prefix}/usr/local/bin/sing-box" && ! -e "${MANAGED_BIN_DIR}/sing-box" ]]; then
    install -m 0755 "${prefix}/usr/local/bin/sing-box" "${MANAGED_BIN_DIR}/sing-box"
    record_core_state "sing_box" "managed" "/usr/local/lib/vps-sub-meter/bin/sing-box" ""
    echo "已将 sing-box 迁入项目受管目录: ${MANAGED_BIN_DIR}/sing-box"
  fi
fi

# Determine which cores to ensure/update
NEED_XRAY=0
NEED_SB=0
if [[ -n "$CORES_ARG" ]]; then
  IFS=',' read -r -a requested <<<"$CORES_ARG"
  for c in "${requested[@]}"; do
    c=${c#"${c%%[![:space:]]*}"}
    c=${c%"${c##*[![:space:]]}"}
    case "$c" in
      xray) NEED_XRAY=1 ;;
      sing-box|sing_box) NEED_SB=1 ;;
      none) ;;
      "") ;;
      *) echo "未知内核选项: $c" >&2; exit 2 ;;
    esac
  done
elif [[ -f "${prefix}/etc/vps-sub-meter/config.toml" && -x "${prefix}/usr/local/bin/vps-sub-meter" ]] && command -v jq >/dev/null 2>&1; then
  plan_json=$("${prefix}/usr/local/bin/vps-sub-meter" --root "$VSM_ROOT" plan --json 2>/dev/null || true)
  if [[ -n "$plan_json" ]]; then
    jq -e '.required_cores[] | select(.name == "xray" and .enabled == true)' >/dev/null 2>&1 <<<"$plan_json" && NEED_XRAY=1
    jq -e '.required_cores[] | select(.name == "sing-box" and .enabled == true)' >/dev/null 2>&1 <<<"$plan_json" && NEED_SB=1
  else
    NEED_XRAY=1
    NEED_SB=1
  fi
else
  NEED_XRAY=1
  NEED_SB=1
fi

cur_xray=""
cur_sb=""
if xray_path=$(resolve_core_bin xray 2>/dev/null); then
  cur_xray=$("$xray_path" version 2>/dev/null | awk 'NR==1{print $2}' || true)
fi
if sb_path=$(resolve_core_bin sing-box 2>/dev/null); then
  cur_sb=$("$sb_path" version 2>/dev/null | awk 'NR==1{print $3}' || true)
fi

case "$ACTION" in
  ensure)
    if ((NEED_XRAY)) && ! at_least "${cur_xray:-0.0.0}" "$XRAY_VERSION"; then install_xray; fi
    if ((NEED_SB)) && ! at_least "${cur_sb:-0.0.0}" "$SING_BOX_VERSION"; then install_singbox; fi
    ;;
  update)
    if ((NEED_XRAY)); then install_xray; fi
    if ((NEED_SB)); then install_singbox; fi
    ;;
esac
