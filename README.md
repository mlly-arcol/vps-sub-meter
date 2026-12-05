# VPS 订阅流量服务（旧版脚本）

> 安全提示：以下命令都固定到具体提交，并先把脚本下载到本地供核对，再以 root 运行。
> 不要使用 `bash <(curl ... main/...)`：分支内容随时可变，以 root 执行时没有任何校验。

## 0. 前置：sing-box-yg（第三方脚本）

固定到提交 `beb8aa318b3c1d744ac40f7cfe21f0338adb9bc3`：

```bash
curl -fsSL -o /tmp/sb.sh https://raw.githubusercontent.com/yonggekkk/sing-box-yg/beb8aa318b3c1d744ac40f7cfe21f0338adb9bc3/sb.sh
less /tmp/sb.sh
sudo bash /tmp/sb.sh
```

## 1. 本仓库脚本

以下脚本固定到 tag `legacy-2026.12.05`（包含令牌与临时文件的安全修复）：

```bash
VSM_REF=legacy-2026.12.05
```

### 通用部署（auto_setup）

```bash
curl -fsSL -o /tmp/auto_setup.sh "https://raw.githubusercontent.com/xiaolingxiaoying/vps-sub-meter/${VSM_REF}/auto_setup.sh"
less /tmp/auto_setup.sh
sudo bash /tmp/auto_setup.sh
```

### 切换 IPv4 / IPv6 出站

```bash
curl -fsSL -o /tmp/switch_sb_mode.sh "https://raw.githubusercontent.com/xiaolingxiaoying/vps-sub-meter/${VSM_REF}/switch_sb_mode.sh"
less /tmp/switch_sb_mode.sh
sudo bash /tmp/switch_sb_mode.sh
```

### 按服务商选择部署脚本

```bash
# gcp
curl -fsSL -o /tmp/gcp_sub_meter.sh "https://raw.githubusercontent.com/xiaolingxiaoying/vps-sub-meter/${VSM_REF}/gcp_sub_meter.sh"
# aws
curl -fsSL -o /tmp/aws-sub-meter.sh "https://raw.githubusercontent.com/xiaolingxiaoying/vps-sub-meter/${VSM_REF}/aws-sub-meter.sh"
# vmiss
curl -fsSL -o /tmp/vmiss_sub_meter.sh "https://raw.githubusercontent.com/xiaolingxiaoying/vps-sub-meter/${VSM_REF}/vmiss_sub_meter.sh"
# nexus
curl -fsSL -o /tmp/nexus-sub-meter.sh "https://raw.githubusercontent.com/xiaolingxiaoying/vps-sub-meter/${VSM_REF}/nexus-sub-meter.sh"

# 核对后再运行（以 gcp 为例）
less /tmp/gcp_sub_meter.sh
sudo bash /tmp/gcp_sub_meter.sh
```

## 升级说明

- 重新运行部署脚本时，如果检测到旧版 `sub-server.service` 曾把订阅令牌写入 `Environment=`（普通用户可经 D-Bus 读取），脚本会强制轮换令牌。旧的订阅链接会失效，请使用脚本最后输出的新链接重新导入客户端。
- 旧部署的订阅令牌应视为已泄露；即使不重新部署，也建议轮换后重新导入。
