#!/usr/bin/env bash
{
set -euo pipefail

# 安全、幂等的 vps-sub-meter 卸载脚本。
# 默认保留 /etc/letsencrypt/live/* 证书与外部/归属不明的公共二进制；
# 仅按 host-state.json 归属清理项目创建的文件、账号、UFW 规则与 sysctl。

YES=0
KEEP_CONFIG=0
KEEP_CORES=0
NO_BACKUP=0
ROOT="/"

usage() {
  cat <<'EOF'
用法:
  sudo bash uninstall.sh [选项]

选项:
  -y, --yes         跳过交互确认
  --keep-config     保留 /etc/vps-sub-meter 与流量账本
                    （同时保留系统用户与用户组，且不创建备份）
  --keep-cores      保留所有已安装的代理内核及资产目录
  --no-backup       彻底卸载时不创建配置与账本备份包
  --root <dir>      指定根目录（默认 /，主要用于沙箱测试）
  -h, --help        显示此帮助
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes) YES=1; shift ;;
    --keep-config) KEEP_CONFIG=1; shift ;;
    --keep-cores) KEEP_CORES=1; shift ;;
    --no-backup) NO_BACKUP=1; shift ;;
    --root)
      ROOT=${2:?缺少 --root 参数值}
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

prefix=${ROOT%/}
if [[ "$ROOT" == "/" ]]; then
  prefix=""
  if [[ "${EUID}" -ne 0 ]]; then
    echo "请使用 sudo / root 运行 uninstall.sh" >&2
    exit 2
  fi
fi

HOST_STATE="${prefix}/var/lib/vps-sub-meter/host-state.json"
HAS_HOST_STATE=0
[[ -r "$HOST_STATE" && ! -L "$HOST_STATE" ]] && command -v jq >/dev/null 2>&1 && HAS_HOST_STATE=1

resolve_root_path() {
  local raw=${1:?}
  if [[ "$ROOT" == "/" ]]; then
    printf '%s' "$raw"
  else
    printf '%s/%s' "$prefix" "${raw#/}"
  fi
}

print_summary() {
  echo "即将卸载 vps-sub-meter（根目录: ${ROOT}）："
  echo "  - 停止并移除 systemd 服务: vps-sub-meter, vps-sub-meter-xray, vps-sub-meter-singbox, vps-sub-meter-argo, vps-sub-meter-cert-renew.{timer,service}"
  echo "  - 清理项目网络规则: nftables (vps_sub_meter_hy2), 本项目记录的 ufw 规则"
  echo "  - 移除程序、软链接与脚本库: vps-sub-meter, vsm, ly, /usr/local/lib/vps-sub-meter"
  echo "  - 移除 certbot deploy hook 与本项目 Argo token"
  if [[ "$KEEP_CORES" -eq 1 ]]; then
    echo "  - [保留] 所有代理内核（按 --keep-cores）"
  elif ((HAS_HOST_STATE)); then
    echo "  - 按归属清理受管代理内核；外部复用及无归属记录的内核予以保留"
  else
    echo "  - [保留] 未找到资源归属清单 host-state.json，保留全局 /usr/local/bin/{xray,sing-box,cloudflared} 与 /usr/local/share/xray"
  fi
  if [[ "$KEEP_CONFIG" -eq 1 ]]; then
    echo "  - [保留] /etc/vps-sub-meter 与流量账本"
  elif [[ "$NO_BACKUP" -eq 1 ]]; then
    echo "  - 移除配置与状态目录（按 --no-backup 跳过备份）"
  else
    echo "  - 卸载前自动备份配置与流量账本至 /root/vsm-uninstall-backup-<UTC>.tar.gz，随后清理目录"
  fi
  echo "  - [保留] /etc/letsencrypt/live/* 域名证书与非本项目服务/调优文件"
}

if [[ "$YES" -eq 0 ]]; then
  print_summary
  answer=""
  if [[ -t 0 ]]; then
    printf '确认卸载 vps-sub-meter？输入 1 确认，0 取消 [0]: ' >&2
    IFS= read -r answer || answer=""
  elif [[ "$ROOT" == "/" ]] && { : </dev/tty; } 2>/dev/null; then
    printf '确认卸载 vps-sub-meter？输入 1 确认，0 取消 [0]: ' >&2
    IFS= read -r answer </dev/tty || answer=""
  elif [[ "$ROOT" != "/" ]]; then
    printf '确认卸载 vps-sub-meter？输入 1 确认，0 取消 [0]: ' >&2
    IFS= read -r answer || answer=""
  else
    echo "非交互环境请追加 --yes 参数确认卸载。" >&2
    exit 2
  fi
  answer=${answer#"${answer%%[![:space:]]*}"}
  answer=${answer%"${answer##*[![:space:]]}"}
  if [[ "$answer" != "1" ]]; then
    echo "已取消卸载。"
    exit 10
  fi
fi

# 1. 卸载前自动备份（保留配置或显式 --no-backup 时跳过）
BACKUP_CREATED=""
if [[ "$KEEP_CONFIG" -eq 0 && "$NO_BACKUP" -eq 0 ]]; then
  backup_rel_paths=()
  [[ -e "${prefix}/etc/vps-sub-meter" || -L "${prefix}/etc/vps-sub-meter" ]] && backup_rel_paths+=("etc/vps-sub-meter")
  for ledger in var/lib/vps-sub-meter/{runtime/,}traffic-state.json; do
    if [[ ! -L "${prefix}/$(dirname "$ledger")" && -f "${prefix}/$ledger" ]]; then
      backup_rel_paths+=("$ledger")
    fi
  done
  if [[ ${#backup_rel_paths[@]} -gt 0 ]]; then
    mkdir -p "${prefix}/root"
    BACKUP_CREATED="${prefix}/root/vsm-uninstall-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
    (
      umask 077
      tar -czf "$BACKUP_CREATED" -C "$ROOT" "${backup_rel_paths[@]}"
    )
    echo "已备份配置与流量账本至: ${BACKUP_CREATED}"
  fi
fi

# 2. 停止并移除 systemd 服务单元
UNITS=(
  "vps-sub-meter-cert-renew.timer"
  "vps-sub-meter-cert-renew.service"
  "vps-sub-meter.service"
  "vps-sub-meter-xray.service"
  "vps-sub-meter-singbox.service"
  "vps-sub-meter-argo.service"
)
for u in "${UNITS[@]}"; do
  if [[ "$ROOT" == "/" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "$u" 2>/dev/null || true
  fi
  rm -f "${prefix}/etc/systemd/system/${u}"
done
if [[ "$ROOT" == "/" ]] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed 2>/dev/null || true
fi

# 3. 清理项目网络规则与已记录的 sysctl 参数（先于删除脚本库执行）
if [[ "$ROOT" == "/" ]] && command -v nft >/dev/null 2>&1; then
  nft delete table inet vps_sub_meter_hy2 2>/dev/null || true
fi

if [[ "$ROOT" == "/" ]] && command -v ufw >/dev/null 2>&1; then
  if ufw status 2>/dev/null | grep -qi '^Status: active'; then
    if ((HAS_HOST_STATE)); then
      mapfile -t recorded_rules < <(jq -r '.ufw_rules[]? // empty' "$HOST_STATE" 2>/dev/null || true)
      for rule_spec in "${recorded_rules[@]:-}"; do
        [[ -n "$rule_spec" ]] || continue
        ufw delete allow "$rule_spec" >/dev/null 2>&1 || true
      done
    else
      mapfile -t ufw_nums < <(
        ufw status numbered 2>/dev/null \
          | awk '/vps-sub-meter/ { if (match($0, /\[[[:space:]]*([0-9]+)\]/, m)) print m[1] }' \
          | sort -rn
      )
      for num in "${ufw_nums[@]:-}"; do
        [[ -n "$num" ]] || continue
        ufw --force delete "$num" >/dev/null 2>&1 || true
      done
    fi
  fi
fi

net_helper="${prefix}/usr/local/lib/vps-sub-meter/net.sh"
if ((HAS_HOST_STATE)) && [[ -x "$net_helper" ]] && jq -e '.sysctl.keys | length > 0' "$HOST_STATE" >/dev/null 2>&1; then
  VSM_ROOT="$ROOT" bash "$net_helper" restore-sysctl || true
elif [[ -e "${prefix}/etc/sysctl.d/99-vps-sub-meter.conf" || -L "${prefix}/etc/sysctl.d/99-vps-sub-meter.conf" ]]; then
  echo "提示: 检测到 ${prefix}/etc/sysctl.d/99-vps-sub-meter.conf 但缺少项目原值记录，已保留该文件，请按需手工检查。"
fi

# 4. 清理代理内核（必须在删除 /usr/local/lib/vps-sub-meter 前，按 host-state 归属移除）
if [[ "$KEEP_CORES" -eq 0 ]]; then
  if ((HAS_HOST_STATE)); then
    for core_key in xray sing_box cloudflared; do
      ownership=$(jq -r --arg k "$core_key" '.cores[$k].ownership // empty' "$HOST_STATE" 2>/dev/null || true)
      bin_path=$(jq -r --arg k "$core_key" '.cores[$k].bin // empty' "$HOST_STATE" 2>/dev/null || true)
      asset_dir=$(jq -r --arg k "$core_key" '.cores[$k].asset_dir // empty' "$HOST_STATE" 2>/dev/null || true)
      if [[ "$ownership" == "managed" ]]; then
        [[ -n "$bin_path" ]] && rm -f "$(resolve_root_path "$bin_path")"
        [[ -n "$asset_dir" ]] && rm -rf "$(resolve_root_path "$asset_dir")"
      elif [[ -n "$ownership" && -n "$bin_path" ]]; then
        echo "提示: 保留非受管内核 (${core_key}, ownership=${ownership}): ${bin_path}"
      fi
    done
  else
    for maybe_global in "${prefix}/usr/local/bin/xray" "${prefix}/usr/local/bin/sing-box" "${prefix}/usr/local/bin/cloudflared"; do
      if [[ -e "$maybe_global" ]]; then
        echo "提示: 缺少归属记录，保留既有全局内核: ${maybe_global}"
      fi
    done
  fi
fi

# 5. 清理 certbot deploy hook（绝不删除 /etc/letsencrypt/live/*）与本项目 Argo token
rm -f "${prefix}/etc/letsencrypt/renewal-hooks/deploy/vps-sub-meter-deploy-hook"
rm -f "${prefix}/etc/cloudflared/vps-sub-meter-argo.token" "${prefix}/etc/cloudflared/vps-sub-meter-argo.yml"
if [[ -d "${prefix}/etc/cloudflared" ]]; then
  rmdir "${prefix}/etc/cloudflared" 2>/dev/null || true
fi

# 6. 删除主程序、快捷命令与运维脚本库
rm -f "${prefix}/usr/local/bin/vps-sub-meter" \
      "${prefix}/usr/local/bin/vsm" \
      "${prefix}/usr/local/bin/ly"
rm -rf "${prefix}/usr/local/lib/vps-sub-meter"

# 7. 读取并清理账号/用户组记录（先于删除 host-state.json）
created_accounts=()
created_groups=()
if ((HAS_HOST_STATE)); then
  mapfile -t created_accounts < <(jq -r '.accounts_created[]? // empty' "$HOST_STATE" 2>/dev/null || true)
  mapfile -t created_groups < <(jq -r '.groups_created[]? // empty' "$HOST_STATE" 2>/dev/null || true)
fi

# 8. 清理配置与状态目录
if [[ "$KEEP_CONFIG" -eq 1 ]]; then
  if [[ ! -L "${prefix}/var/lib/vps-sub-meter/runtime" ]]; then
    rm -f "${prefix}/var/lib/vps-sub-meter/runtime/serve-ready.json"
  fi
  rm -f "${prefix}/var/lib/vps-sub-meter/current.json" \
        "${prefix}/var/lib/vps-sub-meter/serve-auth.json" \
        "${prefix}/var/lib/vps-sub-meter/cert-renew-status.json" \
        "${prefix}/var/lib/vps-sub-meter/serve-ready.json" \
        "${prefix}/var/lib/vps-sub-meter/.operation.lock"
  rm -rf "${prefix}/var/lib/vps-sub-meter/generations" \
         "${prefix}/var/lib/vps-sub-meter/acme-webroot" \
         "${prefix}/var/lib/vps-sub-meter/certificates"
  rmdir "${prefix}/var/lib/vps-sub-meter" 2>/dev/null || true
else
  rm -rf "${prefix}/etc/vps-sub-meter" "${prefix}/var/lib/vps-sub-meter"
fi

# 9. 清理项目创建的系统用户与用户组（仅在真实根目录且未保留配置/内核时，且有明确记录）
if [[ "$ROOT" == "/" && "$KEEP_CONFIG" -eq 0 && "$KEEP_CORES" -eq 0 && ${#created_accounts[@]} -gt 0 ]]; then
  for u in "${created_accounts[@]}"; do
    [[ -n "$u" ]] || continue
    if id -u "$u" >/dev/null 2>&1; then
      if ! command -v pgrep >/dev/null 2>&1 || ! pgrep -u "$u" >/dev/null 2>&1; then
        userdel "$u" 2>/dev/null || true
      fi
    fi
  done
  for g in "${created_groups[@]:-}"; do
    [[ -n "$g" ]] || continue
    if getent group "$g" >/dev/null 2>&1; then
      groupdel "$g" 2>/dev/null || true
    fi
  done
fi

echo "vps-sub-meter 卸载完成。"
if [[ "$KEEP_CONFIG" -eq 1 ]]; then
  echo "已按 --keep-config 保留 /etc/vps-sub-meter 与流量账本。"
fi
if [[ "$KEEP_CORES" -eq 1 ]]; then
  echo "已按 --keep-cores 保留代理内核。"
fi
if [[ -d "${prefix}/etc/letsencrypt/live" || -d "${prefix}/root/.acme.sh" ]]; then
  echo "提示: /etc/letsencrypt/live/* 与 /root/.acme.sh 下的证书已保留。"
fi
if [[ -n "$BACKUP_CREATED" ]]; then
  echo "备份文件: ${BACKUP_CREATED}"
fi
}
