# 历史版本升级指南 (`scripts/upgrade.sh`)

`scripts/upgrade.sh` 与 `scripts/migrate_legacy.py` 为所有早期分支及历史版本提供**单一幂等升级入口**，无需先卸载或人工清理旧服务。

## 一、支持的历史版本与迁移内容

| 历史代际 | 识别依据 | 自动保留并迁移的状态 | 清理动作 |
| :--- | :--- | :--- | :--- |
| **Gen 1**（`sub-srv` + Caddy / `sing-box-yg`） | `/etc/sub-srv/config.conf` | `DOMAIN` 域名或 IP、`TRAFFIC_LIMIT_GIB`、重设周期与时区、`/var/lib/subsrv/tx_state.json` 已用流量、Caddy 已有域名证书 | 停用 `sub-server`、`caddy`、旧同步/重置 timer 等，自动切换至 5 节点 PQC 与内置 HTTPS |
| **Gen 2**（`sbctl` v0.0.1 ~ v0.0.28 及混合 PQC/Argo） | `/etc/sbctl/config.toml` | 域名/IP、端口与网卡、活跃订阅凭据（**自动剔除带 `revoked_at` 的已吊销凭据**）、原有节点 UUID/X25519/Password 与可选 ML-DSA-65/ML-KEM-768 密钥、Argo 域名/WS 入站/优选 IP、`boot_id` 流量账本与 Certbot 续签 `webroot_path` | 调用 `migrate-sbctl.sh` 停用遗留 `sbctl*` 单元与旧 Hy2 表（不改动宿主机其他防火墙表） |
| **Gen 3**（`vps-sub-meter` v2.0.0+） | `/etc/vps-sub-meter/config.toml` | 保留全部现有 `config.toml`、`secrets.json`、用户自定义 `templates/`、`argo-ips.txt` 与 `traffic-state.json` | 升级二进制与脚本后执行 `vsm apply` |

## 二、安全与回滚保障

1. **升级前全量加密权限备份**：自动打包现有 `/etc/vps-sub-meter`、`/etc/sbctl`、`/var/lib/sbctl`、`/etc/sub-srv`、`/var/lib/subsrv`、`/etc/letsencrypt/renewal` 等目录至 `/root/pre-vsm-upgrade-<UTC>.tar.gz`（权限 `0600`）。
2. **先校验后切换**：迁移生成 `/etc/vps-sub-meter/config.toml` 后先调用 `vsm status` 检验结构合法性，确认无误再停用旧服务。
3. **订阅凭据迁移**。Gen 1 会生成新令牌，更新后从 `vsm sub` 获取订阅。Gen 2 仅导入活跃令牌，带 `revoked_at` 的已吊销设备凭据会被剔除。已经从 Gen 1 升级且仍在使用旧链接的部署，可以通过 `vsm token rotate` 轮换默认令牌。
4. **内核预检与事务回滚**：最终 `vsm apply` 通过 `xray run -test -c` 与 `sing-box check -c` 后才写入并重启数据面服务。

## 三、常用参数示例

```bash
# 1. 仅检测环境（只读，不改动系统）
sudo bash upgrade.sh --check

# 2. 从可信来源取得带发布公钥的官方 Release upgrade.sh 后执行
sudo bash ./upgrade.sh

# 3. 无预编译 Release 时直接从指定分支源码构建升级
curl -fsSL https://raw.githubusercontent.com/xiaolingxiaoying/vps-sub-meter/dev/scripts/upgrade.sh | sudo bash -s -- --from-source --branch dev

# 4. 连带用仓库最新模板覆盖自定义模板（如需要同步更新 mihomo.yaml）
sudo bash /usr/local/lib/vps-sub-meter/upgrade.sh --force-templates
```

> 已安装的部署可直接执行 `sudo /usr/local/lib/vps-sub-meter/upgrade.sh`。升级会把 `ly` 切换到随包提供的 Bash 菜单，`vsm` 专注命令行控制；v2.0+ 就地升级不再默认安装 `certbot` / `python3`（仅在从 `sub-srv` / `sbctl` 迁移时按需安装 `python3`）。

在线安装和升级会拒绝低于已安装版本的签名清单。需要回退时，按下文恢复备份或使用可信的本地构建目录。

## 四、与现有 HTTPS 网站共用主机

在 `ly` 的域名菜单或面板的「域名与 HTTPS」中选外部证书，输入已有证书及私钥的绝对路径。为订阅选一个空闲的 HTTPS 端口，例如 8443。若网站占用 443，也为 REALITY 等启用的节点选择空闲端口。确认前查看部署预览，应用后用 `vsm sub` 获取带新端口的订阅链接和二维码。

外部证书模式关闭项目的 ACME HTTP-01 监听与续期 timer。项目校验证书后发布仅供项目服务读取的副本。证书由原有组件继续续期，续期成功后用以下命令刷新项目副本。命令会使用主配置中保存的证书路径。

```bash
sudo vsm config refresh-external sub.example.com
```

若换证时源文件路径也更换，可在域名后追加新的 fullchain 路径和私钥路径。刷新失败时，项目保留之前的证书副本。卸载删除项目副本，管理员提供的源文件仍由原组件管理。

旧版缺少资源归属记录时，卸载会保留已有全局内核和无法追溯原值的 sysctl 文件。回退到未支持外部证书的版本时，应同时恢复该版本可用的配置和配套脚本，并保留升级后最新的凭据状态和流量账本。
