# Inlined into the standalone release installer and upgrader.
release_version_at_least() {
  local candidate=${1%%+*} installed=${2%%+*}
  local candidate_core=${candidate%%-*} installed_core=${installed%%-*}
  if [[ $candidate_core != "$installed_core" ]]; then
    dpkg --compare-versions "$candidate_core" ge "$installed_core"
    return
  fi
  [[ $candidate == "$installed" || $candidate == "$candidate_core" ]] && return 0
  [[ $installed != "$installed_core" ]] || return 1

  local LC_ALL=C index candidate_part installed_part
  local -a candidate_pre installed_pre
  IFS=. read -r -a candidate_pre <<<"${candidate#*-}"
  IFS=. read -r -a installed_pre <<<"${installed#*-}"
  for index in "${!installed_pre[@]}"; do
    [[ ${candidate_pre[index]+present} ]] || return 1
    candidate_part=${candidate_pre[index]}
    installed_part=${installed_pre[index]}
    [[ $candidate_part != "$installed_part" ]] || continue
    if [[ $candidate_part =~ ^[0-9]+$ ]]; then
      [[ $installed_part =~ ^[0-9]+$ ]] || return 1
      dpkg --compare-versions "$candidate_part" ge "$installed_part"
      return
    fi
    [[ $installed_part =~ ^[0-9]+$ || $candidate_part > "$installed_part" ]]
    return
  done
  return 0
}

check_release_version() {
  local candidate=$1 installed_bin=$2 raw installed
  local version_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
  if [[ ! $candidate =~ $version_pattern ]]; then
    echo "签名清单缺少有效版本号" >&2
    return 2
  fi
  [[ -e "$installed_bin" || -L "$installed_bin" ]] || return 0
  if ! raw=$("$installed_bin" --version); then
    echo "无法确认已安装的 vps-sub-meter 版本" >&2
    return 2
  fi
  installed=${raw#vps-sub-meter }
  if [[ $raw == "$installed" || ! $installed =~ $version_pattern ]]; then
    echo "无法确认已安装的 vps-sub-meter 版本" >&2
    return 2
  fi
  if ! release_version_at_least "$candidate" "$installed"; then
    echo "拒绝在线降级：已安装 ${installed}，发布清单为 ${candidate}" >&2
    return 2
  fi
}

check_release_binary_arch() {
  local binary=$1 arch=$2 machine header
  local -a bytes
  case "$arch" in
    amd64) machine=3e ;; # EM_X86_64
    arm64) machine=b7 ;; # EM_AARCH64
    *) return 2 ;;
  esac
  header=$(od -An -v -tx1 -w20 -N20 -- "$binary") || return 2
  read -r -a bytes <<<"$header"
  # ELF magic, ELFCLASS64, little endian, and the two-byte e_machine field.
  if [[ ${#bytes[@]} != 20 || ${bytes[*]:0:6} != '7f 45 4c 46 02 01' ||
        ${bytes[18]} != "$machine" || ${bytes[19]} != 00 ]]; then
    echo "发布二进制与当前系统架构 ${arch} 不匹配" >&2
    return 2
  fi
}
