#!/usr/bin/env bash
set -euo pipefail

output=${1:?用法: measure-deployment.sh <新输出目录> [采样秒数=900] [间隔秒数=5]}
duration=${2:-900}
interval=${3:-5}
if [[ ! $duration =~ ^[1-9][0-9]*$ || ! $interval =~ ^[1-9][0-9]*$ ]]; then
  echo '采样时长和间隔必须是正整数秒。' >&2
  exit 2
fi

umask 077
mkdir -- "$output"
units=(vps-sub-meter.service vps-sub-meter-xray.service vps-sub-meter-singbox.service vps-sub-meter-argo.service)

snapshot() {
  local phase=$1
  ss -H -lntu >"$output/$phase-listeners.txt" 2>&1 || true
  systemctl list-units --all --no-pager >"$output/$phase-units.txt" 2>&1 || true
  systemctl list-unit-files --no-pager >"$output/$phase-unit-files.txt" 2>&1 || true
  sysctl net.core.default_qdisc net.ipv4.tcp_congestion_control \
    net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem \
    net.mptcp.enabled >"$output/$phase-sysctl.txt" 2>&1 || true
  if command -v nft >/dev/null; then nft list ruleset >"$output/$phase-nft.txt" 2>&1 || true; fi
  if command -v ufw >/dev/null; then ufw status numbered >"$output/$phase-ufw.txt" 2>&1 || true; fi
  local binary path
  for binary in xray sing-box cloudflared; do
    if path=$(command -v "$binary"); then sha256sum -- "$path"; fi
  done >"$output/$phase-binaries.txt"
}

uname -a >"$output/host.txt"
cat /etc/os-release >>"$output/host.txt"
snapshot start
printf 'utc\tunit\tpid\tmemory_bytes\tpss_kib\tcpu_nsec\trbytes\twbytes\n' >"$output/units.tsv"
printf 'utc\tmemavailable_kib\tpswpin_pages\tpswpout_pages\n' >"$output/host.tsv"
if [[ -n ${VSM_BENCH_SITE_URL:-} ]]; then
  printf 'utc\thttp_status\ttotal_seconds\tcurl_exit\n' >"$output/site.tsv"
fi

started=$SECONDS
while :; do
  stamp=$(date -u '+%FT%TZ')
  available=$(awk '$1 == "MemAvailable:" {print $2}' /proc/meminfo)
  swap=$(awk '$1 == "pswpin" {i=$2} $1 == "pswpout" {o=$2} END {printf "%s\t%s", i, o}' /proc/vmstat)
  printf '%s\t%s\t%s\n' "$stamp" "$available" "$swap" >>"$output/host.tsv"

  for unit in "${units[@]}"; do
    pid=0 memory=na cpu=na group='' pss=na reads=na writes=na
    while IFS='=' read -r key value; do
      case $key in
        MainPID) pid=$value ;;
        MemoryCurrent) memory=$value ;;
        CPUUsageNSec) cpu=$value ;;
        ControlGroup) group=$value ;;
      esac
    done < <(systemctl show "$unit" -p MainPID -p MemoryCurrent -p CPUUsageNSec -p ControlGroup 2>/dev/null || true)
    if [[ $pid =~ ^[1-9][0-9]*$ && -r /proc/$pid/smaps_rollup ]]; then
      pss=$(awk '$1 == "Pss:" {print $2}' "/proc/$pid/smaps_rollup" 2>/dev/null || true)
    fi
    if [[ -n $group && -r /sys/fs/cgroup$group/io.stat ]]; then
      read -r reads writes < <(awk '{
        for (i=2; i<=NF; i++) {
          split($i, v, "=")
          if (v[1] == "rbytes") r+=v[2]
          if (v[1] == "wbytes") w+=v[2]
        }
      } END {print r+0, w+0}' "/sys/fs/cgroup$group/io.stat") || true
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$stamp" "$unit" "$pid" "${memory:-na}" "${pss:-na}" "${cpu:-na}" "${reads:-na}" "${writes:-na}" >>"$output/units.tsv"
  done

  if [[ -n ${VSM_BENCH_SITE_URL:-} ]]; then
    probe_rc=0
    probe=$(curl --noproxy '*' --silent --fail --output /dev/null --max-time "$interval" \
      --write-out $'%{http_code}\t%{time_total}' -- "$VSM_BENCH_SITE_URL") || probe_rc=$?
    printf '%s\t%s\t%s\n' "$stamp" "$probe" "$probe_rc" >>"$output/site.tsv"
  fi

  remaining=$((duration - (SECONDS - started)))
  if ((remaining <= 0)); then break; fi
  if ((remaining < interval)); then sleep "$remaining"; else sleep "$interval"; fi
done
if [[ -f "$output/site.tsv" ]]; then
  awk 'NR>1 {total++; if ($4 != 0) failed++}
    END {printf "requests=%d\nfailures=%d\n", total, failed}' "$output/site.tsv" >"$output/site-summary.txt"
  awk 'NR>1 && $4 == 0 {print $3}' "$output/site.tsv" | sort -n | awk '
    { sample[NR] = $1 }
    END { if (NR) print "p95_seconds=" sample[int((95 * NR + 99) / 100)] }
  ' >>"$output/site-summary.txt"
fi
snapshot end
