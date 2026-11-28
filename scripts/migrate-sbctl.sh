#!/usr/bin/env bash
set -euo pipefail

# Helper for safely retiring legacy sbctl / standalone PQC units after
# `/etc/vps-sub-meter/` has been populated and validated.

ROOT="${VSM_ROOT:-/}"
prefix="${ROOT%/}"
[[ "$ROOT" == "/" ]] && prefix=""

mkdir -p "${prefix}/root"
BACKUP="${prefix}/root/pre-vsm-v2-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
TARGETS=()
for p in etc/sbctl var/lib/sbctl usr/local/etc/xray usr/local/etc/sing-box-pqc \
         usr/local/etc/xray-sub var/lib/xray-sub etc/*argo-sub etc/letsencrypt/renewal; do
  for match in "${prefix}/${p}"; do
    [[ -e "$match" ]] && TARGETS+=("${match#${prefix}/}")
  done
done

if [[ ${#TARGETS[@]} -gt 0 ]]; then
  meta_tmp=$(mktemp -d)
  trap 'rm -rf -- "$meta_tmp"' EXIT
  {
    echo "# sbctl unit snapshot $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    if [[ "$ROOT" == "/" ]] && command -v systemctl >/dev/null 2>&1; then
      for u in xray.service sing-box-pqc.service hy2-porthop.service xray-sub.service \
               sbctl-http.socket sbctl.service sing-box.service sbctl-xray.service \
               sbctl-recover.service sbctl-accounting-reset.timer sbctl-credential-rotate.timer \
               cloudflared-sbctl.service; do
        printf '%s active=%s enabled=%s\n' \
          "$u" \
          "$(systemctl is-active "$u" 2>/dev/null || echo inactive)" \
          "$(systemctl is-enabled "$u" 2>/dev/null || echo disabled)"
      done
    fi
  } >"${meta_tmp}/sbctl-legacy-units.txt"
  tmp_tar=$(mktemp "${prefix}/root/.pre-vsm-v2-backup.XXXXXX.tar.gz.tmp")
  cleanup_tar() { rm -f -- "$tmp_tar"; rm -rf -- "$meta_tmp"; }
  trap cleanup_tar EXIT
  (
    umask 077
    tar -czf "$tmp_tar" -C "$ROOT" "${TARGETS[@]}" -C "$meta_tmp" sbctl-legacy-units.txt
  )
  tar_list=$(tar -tzf "$tmp_tar")
  grep -qx 'sbctl-legacy-units.txt' <<<"$tar_list"
  for req in "${TARGETS[@]}"; do
    grep -qE "^(\./)?${req}(/|\$)" <<<"$tar_list"
  done
  chmod 0600 "$tmp_tar"
  mv -f "$tmp_tar" "$BACKUP"
  echo "已校验并创建旧配置备份: $BACKUP"
fi

# Migrate Certbot webroot_path references to /var/lib/vps-sub-meter/acme-webroot
if [[ -d "${prefix}/etc/letsencrypt/renewal" ]]; then
  for conf in "${prefix}/etc/letsencrypt/renewal/"*.conf; do
    [[ -f "$conf" ]] || continue
    sed -i 's|/var/lib/sbctl/acme-webroot|/var/lib/vps-sub-meter/acme-webroot|g' "$conf"
  done
fi

rm -f "${prefix}/etc/letsencrypt/renewal-hooks/deploy/sbctl-certificate-deploy-hook" \
      "${prefix}/etc/letsencrypt/renewal-hooks/deploy/xray-sub-reload"

if [[ "$ROOT" == "/" ]]; then
  LEGACY_UNITS=(
    xray.service
    sing-box-pqc.service
    hy2-porthop.service
    xray-sub.service
    sbctl-http.socket
    sbctl.service
    sing-box.service
    sbctl-xray.service
    sbctl-recover.service
    sbctl-accounting-reset.timer
    sbctl-accounting-reset.service
    sbctl-credential-rotate.timer
    sbctl-credential-rotate.service
    cloudflared-sbctl.service
  )
  while IFS= read -r extra_unit; do
    [[ -n "$extra_unit" ]] && LEGACY_UNITS+=("$extra_unit")
  done < <(systemctl list-unit-files 'sbctl*' '*argo-sub*' --no-legend 2>/dev/null | awk '{print $1}' || true)
  for u in "${LEGACY_UNITS[@]}"; do
    systemctl disable --now "$u" 2>/dev/null || true
  done

  nft delete table ip hy2_porthop 2>/dev/null || true
  nft delete table inet sbctl_hy2 2>/dev/null || true
  rm -f /usr/local/bin/sbctl
fi

echo "旧 sbctl 与临时 PQC 服务已清理完成（宿主机其他防火墙表未改动）。"
