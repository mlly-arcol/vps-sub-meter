#!/usr/bin/env bash
{
set -euo pipefail

# vps-sub-meter bootstrap & local installer.
# Signature placeholder replaced by prepare-installer.py in signed releases.
VSM_PUBLIC_KEY_PEM='@VSM_RELEASE_PUBLIC_KEY_PEM@'
# @VSM_RELEASE_CHECKS@

red()   { echo -e "\033[31m\033[01m$*\033[0m"; }
green() { echo -e "\033[32m\033[01m$*\033[0m"; }
blue()  { echo -e "\033[36m\033[01m$*\033[0m"; }

LOCAL_DIR=""
FORCE_TEMPLATES=0
ROOT="/"
PASS_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --local-dir) LOCAL_DIR=${2:?missing dir}; shift 2 ;;
    --force-templates) FORCE_TEMPLATES=1; shift ;;
    --root) ROOT=${2:?missing root}; shift 2 ;;
    *) PASS_ARGS+=("$1"); shift ;;
  esac
done

prefix=${ROOT%/}
if [[ "$ROOT" == "/" ]]; then
  prefix=""
  if [[ "${EUID}" -ne 0 ]]; then
    echo "请使用 root 运行此安装脚本" >&2
    exit 2
  fi
  if [[ ! -r /etc/os-release ]]; then
    echo "无法识别操作系统" >&2
    exit 2
  fi
  . /etc/os-release
  case "${ID}" in
    debian|ubuntu) ;;
    *) echo "仅支持 Debian 或 Ubuntu" >&2; exit 2 ;;
  esac
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl jq openssl socat tar unzip nftables >/dev/null
fi

HOST_STATE="${prefix}/var/lib/vps-sub-meter/host-state.json"
STATE_DIR="${prefix}/var/lib/vps-sub-meter"

prepare_state_directory() {
  local trusted_uid=$EUID path mode legacy_traffic="$STATE_DIR/traffic-state.json"
  local runtime="$STATE_DIR/runtime" lock="$STATE_DIR/.operation.lock"

  if [[ -L "$STATE_DIR" || ( -e "$STATE_DIR" && ! -d "$STATE_DIR" ) ]]; then
    echo "拒绝使用不安全的状态目录：$STATE_DIR" >&2
    return 2
  fi
  mkdir -p "$STATE_DIR"
  if [[ "$ROOT" == / ]]; then
    if [[ $(stat -c %u -- "$STATE_DIR") != "$trusted_uid" ]]; then
      echo "状态目录必须由 root 所有：$STATE_DIR" >&2
      return 2
    fi
    chmod 0755 "$STATE_DIR"
  fi

  # Verify the existing privileged state after revoking the daemon's write access.
  for path in "$STATE_DIR"/{generations,certificates,.migration-stage,acme-webroot} "$runtime"; do
    if [[ -L "$path" || ( -e "$path" && ! -d "$path" ) ]]; then
      echo "拒绝使用不安全的状态目录：$path" >&2
      return 2
    fi
    if [[ "$ROOT" == / && -d "$path" && "$path" != "$STATE_DIR/acme-webroot" ]]; then
      mode=$(stat -c %a -- "$path")
      if [[ $(stat -c %u -- "$path") != "$trusted_uid" ]] ||
         [[ "$path" != "$runtime" && $((8#$mode & 022)) != 0 ]]; then
        echo "拒绝使用不安全的状态目录：$path" >&2
        return 2
      fi
    fi
  done
  for path in "$HOST_STATE" "$STATE_DIR"/{current,serve-auth,cert-renew-status,migration-state}.json; do
    if [[ -L "$path" || ( -e "$path" && ! -f "$path" ) ]]; then
      echo "拒绝使用不安全的状态文件：$path" >&2
      return 2
    fi
    if [[ "$ROOT" == / && -f "$path" ]]; then
      mode=$(stat -c %a -- "$path")
      if [[ $(stat -c %u -- "$path") != "$trusted_uid" || $((8#$mode & 022)) != 0 ]]; then
        echo "拒绝使用不安全的状态文件：$path" >&2
        return 2
      fi
    fi
  done

  mkdir -p "$runtime"
  if [[ "$ROOT" == / ]]; then
    chown root:vps-sub-meter "$runtime"
    chmod 1770 "$runtime"
  fi
  if [[ -L "$legacy_traffic" || ( -e "$legacy_traffic" && ! -f "$legacy_traffic" ) ]]; then
    echo "拒绝迁移不安全的流量账本：$legacy_traffic" >&2
    return 2
  fi
  if [[ -f "$legacy_traffic" ]]; then
    if [[ ! -e "$runtime/traffic-state.json" && ! -L "$runtime/traffic-state.json" ]]; then
      if [[ "$ROOT" == / ]]; then
        if [[ $(stat -c %h -- "$legacy_traffic") != 1 ]]; then
          echo "拒绝迁移具有多个硬链接的流量账本：$legacy_traffic" >&2
          return 2
        fi
        chown -h vps-sub-meter:vps-sub-meter "$legacy_traffic"
      fi
      mv -nT -- "$legacy_traffic" "$runtime/traffic-state.json"
    fi
  fi
  if [[ "$ROOT" == / ]]; then
    if [[ -L "$lock" || ( -e "$lock" && ! -f "$lock" ) ]] ||
       [[ -e "$lock" && $(stat -c %h -- "$lock") != 1 ]]; then
      echo "拒绝使用不安全的操作锁：$lock" >&2
      return 2
    fi
    if [[ ! -e "$lock" ]]; then
      (umask 077; set -o noclobber; : >"$lock")
    fi
    chown root:vps-sub-meter "$lock"
    chmod 0660 "$lock"
  fi
}

prepare_acme_webroot() {
  local webroot="$STATE_DIR/acme-webroot" dir
  for dir in "$webroot" "$webroot/.well-known" "$webroot/.well-known/acme-challenge"; do
    if [[ -L "$dir" || ( -e "$dir" && ! -d "$dir" ) ]]; then
      echo "拒绝使用不安全的 ACME 目录：$dir" >&2
      return 2
    fi
    mkdir -p "$dir"
    if [[ "$ROOT" == / ]]; then
      # Secure each parent before inspecting its child. Old installations
      # gave the subscription daemon ownership of this entire tree.
      chown -h root:root "$dir"
      chmod 0755 "$dir"
    fi
  done
  if [[ "$ROOT" == / ]]; then
    find -P "$dir" -mindepth 1 -maxdepth 1 ! -type d \( ! -uid 0 -o -type l -o -perm /022 \) -delete
  fi
}

init_host_state() {
  mkdir -p "${prefix}/var/lib/vps-sub-meter"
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

append_host_state_item() {
  local field=${1:?} value=${2:?}
  command -v jq >/dev/null 2>&1 || return 0
  init_host_state
  local tmp
  tmp=$(mktemp "${prefix}/var/lib/vps-sub-meter/.host-state.XXXXXX")
  jq --arg f "$field" --arg v "$value" \
    '.[$f] = ((.[$f] // []) | if index($v) then . else . + [$v] end)' \
    "$HOST_STATE" >"$tmp"
  chmod 0640 "$tmp"
  mv -f "$tmp" "$HOST_STATE"
}

ensure_accounts_and_dirs() {
  local new_groups=() new_accounts=() new_dirs=()

  if [[ "$ROOT" == "/" ]]; then
    if ! getent group vsm-cert >/dev/null 2>&1; then
      groupadd --system vsm-cert
      new_groups+=("vsm-cert")
    fi
    for u in vps-sub-meter xray sing-box; do
      if ! getent group "$u" >/dev/null 2>&1; then
        groupadd --system "$u"
        new_groups+=("$u")
      fi
      if ! id -u "$u" >/dev/null 2>&1; then
        useradd --system --gid "$u" --no-create-home --shell /usr/sbin/nologin "$u"
        new_accounts+=("$u")
      fi
      usermod -aG vsm-cert "$u"
    done
  fi

  local d
  for d in \
    /etc/vps-sub-meter \
    /etc/vps-sub-meter/templates \
    /etc/vps-sub-meter/xray \
    /etc/vps-sub-meter/sing-box \
    /var/lib/vps-sub-meter \
    /var/lib/vps-sub-meter/acme-webroot/.well-known/acme-challenge \
    /var/lib/vps-sub-meter/certificates \
    /var/lib/vps-sub-meter/generations \
    /usr/local/lib/vps-sub-meter; do
    if [[ ! -d "${prefix}${d}" ]]; then
      new_dirs+=("$d")
    fi
  done

  prepare_state_directory
  prepare_acme_webroot
  mkdir -p "${prefix}/etc/vps-sub-meter/templates" \
           "${prefix}/etc/vps-sub-meter/xray" \
           "${prefix}/etc/vps-sub-meter/sing-box" \
           "${prefix}/var/lib/vps-sub-meter/certificates" \
           "${prefix}/var/lib/vps-sub-meter/generations" \
           "${prefix}/usr/local/lib/vps-sub-meter" \
           "${prefix}/usr/local/bin"

  if [[ "$ROOT" == "/" ]]; then
    chown root:root /etc/vps-sub-meter
    chmod 0755 /etc/vps-sub-meter
    chown root:vps-sub-meter /etc/vps-sub-meter/templates
    chmod 0750 /etc/vps-sub-meter/templates
    chown root:xray /etc/vps-sub-meter/xray
    chmod 0750 /etc/vps-sub-meter/xray
    chown root:sing-box /etc/vps-sub-meter/sing-box
    chmod 0750 /etc/vps-sub-meter/sing-box

    chown root:vps-sub-meter /var/lib/vps-sub-meter /var/lib/vps-sub-meter/generations
    chmod 0750 /var/lib/vps-sub-meter/generations
    chown root:vsm-cert /var/lib/vps-sub-meter/certificates
    chmod 0750 /var/lib/vps-sub-meter/certificates
  fi

  init_host_state
  local item
  for item in "${new_groups[@]}"; do
    append_host_state_item "groups_created" "$item"
  done
  for item in "${new_accounts[@]}"; do
    append_host_state_item "accounts_created" "$item"
  done
  for item in "${new_dirs[@]}"; do
    append_host_state_item "dirs_created" "$item"
  done
}

install_from_dir() {
  local src=$1
  if [[ ! -f "$src/scripts/ly.sh" ]]; then
    red "安装包缺少 scripts/ly.sh，已中止安装。" >&2
    exit 2
  fi
  install -m 0755 "$src/scripts/ly.sh" "${prefix}/usr/local/lib/vps-sub-meter/.ly.sh.new"
  mv -fT "${prefix}/usr/local/lib/vps-sub-meter/.ly.sh.new" "${prefix}/usr/local/lib/vps-sub-meter/ly.sh"
  install -m 0755 "$src/vps-sub-meter" "${prefix}/usr/local/bin/.vps-sub-meter.new"
  mv -f "${prefix}/usr/local/bin/.vps-sub-meter.new" "${prefix}/usr/local/bin/vps-sub-meter"
  if [[ "$ROOT" == "/" ]]; then
    cat >"${prefix}/usr/local/bin/.vsm.new" <<'EOF'
#!/usr/bin/env bash
if [[ $# -eq 0 && -t 0 && -t 1 && -t 2 ]]; then
  exec /usr/local/lib/vps-sub-meter/ly.sh
fi
exec /usr/local/bin/vps-sub-meter "$@"
EOF
  else
    cat >"${prefix}/usr/local/bin/.vsm.new" <<EOF
#!/usr/bin/env bash
if [[ \$# -eq 0 && -t 0 && -t 1 && -t 2 ]]; then
  exec "${prefix}/usr/local/lib/vps-sub-meter/ly.sh" --root "${ROOT}"
fi
exec "${prefix}/usr/local/bin/vps-sub-meter" --root "${ROOT}" "\$@"
EOF
  fi
  chmod 0755 "${prefix}/usr/local/bin/.vsm.new"
  mv -fT "${prefix}/usr/local/bin/.vsm.new" "${prefix}/usr/local/bin/vsm"
  if [[ "$ROOT" == "/" ]]; then
    ln -sfn /usr/local/lib/vps-sub-meter/ly.sh /usr/local/bin/ly
  else
    ln -sfn "${prefix}/usr/local/lib/vps-sub-meter/ly.sh" "${prefix}/usr/local/bin/ly"
  fi

  for s in cores.sh cert.sh net.sh argo.sh migrate-sbctl.sh migrate_legacy.py upgrade.sh uninstall.sh; do
    if [[ -f "$src/scripts/$s" ]]; then
      install -m 0755 "$src/scripts/$s" "${prefix}/usr/local/lib/vps-sub-meter/$s"
    fi
  done

  for t in default-config.toml mihomo.yaml sing-box.json; do
    if [[ -f "$src/templates/$t" ]]; then
      if [[ "$FORCE_TEMPLATES" -eq 1 || ! -f "${prefix}/etc/vps-sub-meter/templates/$t" ]]; then
        if [[ "$ROOT" == "/" ]]; then
          install -m 0640 -o root -g vps-sub-meter "$src/templates/$t" "${prefix}/etc/vps-sub-meter/templates/$t"
        else
          install -m 0640 "$src/templates/$t" "${prefix}/etc/vps-sub-meter/templates/$t"
        fi
      fi
    fi
  done
}

if [[ -n "$LOCAL_DIR" ]]; then
  ensure_accounts_and_dirs
  install_from_dir "$LOCAL_DIR"
  green "vps-sub-meter 本地安装完成（快捷命令: vsm / ly）"
  exit 0
fi

if [[ "$VSM_PUBLIC_KEY_PEM" == @* ]]; then
  echo "未提供 --local-dir 且此脚本未嵌入发布公钥；请使用 Release 工件 install.sh。" >&2
  exit 2
fi

case "$(dpkg --print-architecture)" in
  amd64|arm64) arch=$(dpkg --print-architecture) ;;
  *) echo "仅支持 amd64 和 arm64" >&2; exit 2 ;;
esac

manifest_url=${VSM_MANIFEST_URL:-"https://github.com/xiaolingxiaoying/vps-sub-meter/releases/latest/download/manifest-${arch}.json"}
work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT

curl --fail --globoff --location --silent --show-error "$manifest_url" >"$work_dir/manifest.json"
jq -S -c 'del(.signature)' "$work_dir/manifest.json" | tr -d '\r\n' >"$work_dir/canonical.json"
jq -r '.signature' "$work_dir/manifest.json" | base64 -d >"$work_dir/signature.bin"
printf '%s\n' "$VSM_PUBLIC_KEY_PEM" >"$work_dir/public-key.pem"

if ! openssl pkeyutl -verify -pubin -inkey "$work_dir/public-key.pem" -rawin \
  -in "$work_dir/canonical.json" -sigfile "$work_dir/signature.bin" >/dev/null 2>&1; then
  echo "release manifest 签名校验失败，已中止安装。" >&2
  exit 2
fi

schema=$(jq -er '.schema' "$work_dir/manifest.json")
[[ "$schema" == 1 ]] || { echo "不支持的 manifest schema: $schema" >&2; exit 2; }

release_version=$(jq -er '.vps_sub_meter.version | strings' "$work_dir/manifest.json")
check_release_version "$release_version" "${prefix}/usr/local/bin/vps-sub-meter"

bin_url=$(jq -er '.vps_sub_meter.url' "$work_dir/manifest.json")
bin_sha=$(jq -er '.vps_sub_meter.sha256' "$work_dir/manifest.json")
bundle_url=$(jq -r '.bundle.url // empty' "$work_dir/manifest.json")
bundle_sha=$(jq -r '.bundle.sha256 // empty' "$work_dir/manifest.json")

curl --fail --location --silent --show-error "$bin_url" >"$work_dir/vps-sub-meter"
printf '%s  %s\n' "$bin_sha" "$work_dir/vps-sub-meter" | sha256sum --check --status
check_release_binary_arch "$work_dir/vps-sub-meter" "$arch"
chmod 0755 "$work_dir/vps-sub-meter"

if [[ -n "$bundle_url" && -n "$bundle_sha" ]]; then
  curl --fail --location --silent --show-error "$bundle_url" >"$work_dir/bundle.tar.gz"
  printf '%s  %s\n' "$bundle_sha" "$work_dir/bundle.tar.gz" | sha256sum --check --status
  tar -xzf "$work_dir/bundle.tar.gz" -C "$work_dir"
fi

ensure_accounts_and_dirs
install_from_dir "$work_dir"
green "vps-sub-meter 已安装（快捷命令: vsm / ly）"

if [[ ${#PASS_ARGS[@]} -gt 0 ]]; then
  "${prefix}/usr/local/bin/vps-sub-meter" --root "$ROOT" "${PASS_ARGS[@]}"
elif [[ -t 0 ]]; then
  "${prefix}/usr/local/bin/ly"
elif { : </dev/tty; } 2>/dev/null; then
  "${prefix}/usr/local/bin/ly" </dev/tty
fi
}
