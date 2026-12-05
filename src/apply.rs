//! Transactional configuration validation, generation publication, systemd unit
//! reconciliation, readiness verification, differential updates, and automatic rollback.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::config::{CONFIG_REL, Config, VAR_DIR};
use crate::host_state;
use crate::render::{self, ClientBundle, CompiledDeployment};
use crate::secrets::{Secrets, random_hex};
use crate::serve::{SERVE_READY_REL, ServeReady};
use crate::store::{
    self, CURRENT_REL, GenerationMeta, SERVE_AUTH_REL, SINGBOX_CONFIG_REL, ServeAuth,
    XRAY_CONFIG_REL,
};

const UNIT_VSM: &str = include_str!("../templates/systemd/vps-sub-meter.service");
const UNIT_XRAY: &str = include_str!("../templates/systemd/vps-sub-meter-xray.service");
const UNIT_SINGBOX: &str = include_str!("../templates/systemd/vps-sub-meter-singbox.service");
const UNIT_CERT_RENEW_SERVICE: &str =
    include_str!("../templates/systemd/vps-sub-meter-cert-renew.service");
const UNIT_CERT_RENEW_TIMER: &str =
    include_str!("../templates/systemd/vps-sub-meter-cert-renew.timer");

const UNIT_VSM_REL: &str = "etc/systemd/system/vps-sub-meter.service";
const UNIT_XRAY_REL: &str = "etc/systemd/system/vps-sub-meter-xray.service";
const UNIT_SINGBOX_REL: &str = "etc/systemd/system/vps-sub-meter-singbox.service";
const UNIT_CERT_RENEW_SVC_REL: &str = "etc/systemd/system/vps-sub-meter-cert-renew.service";
const UNIT_CERT_RENEW_TIMER_REL: &str = "etc/systemd/system/vps-sub-meter-cert-renew.timer";

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("配置错误: {0}")]
    Config(#[from] crate::config::ConfigError),
    #[error("密钥错误: {0}")]
    Secrets(#[from] crate::secrets::SecretsError),
    #[error("编译错误: {0}")]
    Compile(#[from] render::CompileError),
    #[error("文件系统错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0} 内核配置校验失败（现网服务未受影响）: {1}")]
    KernelCheck(&'static str, String),
    #[error("执行系统操作失败: {0}")]
    System(String),
    #[error("主配置在编辑期间已修改，请刷新面板后重试")]
    StaleConfig,
}

#[derive(Clone, Debug)]
pub struct ApplyReport {
    pub generation_id: String,
    pub direct_nodes: usize,
    pub singbox_nodes: usize,
    pub xray_restarted: bool,
    pub singbox_restarted: bool,
    pub serve_restarted: bool,
    pub hy2_rules_updated: bool,
    pub argo_warning: Option<String>,
    pub firewall_warning: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureStage {
    BeforeServiceSwitch,
    AfterServiceSwitch,
    DuringGenerationPublish,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hy2RuleSpec {
    pub interface: String,
    pub range: String,
    pub target_port: u16,
}

pub trait HostOps {
    fn is_live(&self) -> bool;
    fn manage_in_sandbox(&self) -> bool {
        false
    }
    fn systemctl(&self, args: &[&str]) -> Result<(), ApplyError>;
    fn is_active(&self, unit: &str) -> bool;
    fn is_enabled(&self, unit: &str) -> bool;
    fn unit_exists(&self, root: &Path, unit: &str) -> bool;
    fn main_pid(&self, unit: &str) -> Option<u32>;
    fn serve_binary_is_current(&self, _pid: u32) -> bool {
        true
    }
    fn apply_hy2(&self, spec: &Hy2RuleSpec) -> Result<(), ApplyError>;
    fn cleanup_hy2(&self) -> Result<(), ApplyError>;
    fn hy2_rule_matches(&self, expected: Option<&Hy2RuleSpec>) -> bool;
    fn sync_ufw(&self, specs: &[String]) -> Option<String>;
    fn refresh_argo(&self, config: &Config) -> Option<String>;
    fn fix_permissions(&self, gen_dir: &Path);
    fn sync_external_cert(
        &self,
        _sni: &str,
        _cert_path: &str,
        _key_path: &str,
        _cert_base: &Path,
    ) -> Result<(), ApplyError> {
        Ok(())
    }
    fn verify_serve_ready(
        &self,
        root: &Path,
        config: &Config,
        old_pid: Option<u32>,
        restarted: bool,
    ) -> Result<(), ApplyError>;
    fn verify_unit_active(&self, unit: &str) -> Result<(), ApplyError>;
}

pub struct LiveHostOps;

impl HostOps for LiveHostOps {
    fn is_live(&self) -> bool {
        true
    }

    fn systemctl(&self, args: &[&str]) -> Result<(), ApplyError> {
        let status = Command::new("systemctl").args(args).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(ApplyError::System(format!(
                "systemctl {} 失败",
                args.join(" ")
            )))
        }
    }

    fn is_active(&self, unit: &str) -> bool {
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn is_enabled(&self, unit: &str) -> bool {
        Command::new("systemctl")
            .args(["is-enabled", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn unit_exists(&self, root: &Path, unit: &str) -> bool {
        root.join("etc/systemd/system").join(unit).exists()
    }

    fn main_pid(&self, unit: &str) -> Option<u32> {
        let out = Command::new("systemctl")
            .args(["show", "-p", "MainPID", "--value", unit])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&pid| pid > 0)
    }

    #[cfg(target_os = "linux")]
    fn serve_binary_is_current(&self, pid: u32) -> bool {
        use std::os::unix::fs::MetadataExt;

        match (
            fs::metadata(format!("/proc/{pid}/exe")),
            fs::metadata("/usr/local/bin/vps-sub-meter"),
        ) {
            (Ok(running), Ok(installed)) => {
                (running.dev(), running.ino()) == (installed.dev(), installed.ino())
            }
            _ => false,
        }
    }

    fn apply_hy2(&self, spec: &Hy2RuleSpec) -> Result<(), ApplyError> {
        let helper = Path::new("/usr/local/lib/vps-sub-meter/net.sh");
        if !helper.is_file() {
            return Err(ApplyError::System(
                "找不到 /usr/local/lib/vps-sub-meter/net.sh".into(),
            ));
        }
        let out = Command::new(helper)
            .args([
                "apply-hy2",
                &spec.interface,
                &spec.range,
                &spec.target_port.to_string(),
            ])
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(ApplyError::System(format!(
                "Hy2 nftables 规则应用失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    fn cleanup_hy2(&self) -> Result<(), ApplyError> {
        let helper = Path::new("/usr/local/lib/vps-sub-meter/net.sh");
        if !helper.is_file() {
            return Ok(());
        }
        let out = Command::new(helper).arg("cleanup-hy2").output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(ApplyError::System(format!(
                "Hy2 nftables 规则清理失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    fn hy2_rule_matches(&self, expected: Option<&Hy2RuleSpec>) -> bool {
        let Ok(out) = Command::new("nft")
            .args(["list", "table", "inet", "vps_sub_meter_hy2"])
            .output()
        else {
            return expected.is_none();
        };
        match expected {
            None => !out.status.success(),
            Some(spec) => {
                if !out.status.success() {
                    return false;
                }
                let text = String::from_utf8_lossy(&out.stdout);
                text.contains(&spec.interface)
                    && text.contains(&spec.range)
                    && text.contains(&spec.target_port.to_string())
            }
        }
    }

    fn sync_ufw(&self, specs: &[String]) -> Option<String> {
        let helper = Path::new("/usr/local/lib/vps-sub-meter/net.sh");
        if !helper.is_file() || specs.is_empty() {
            return None;
        }
        match Command::new(helper).arg("sync-ufw").args(specs).output() {
            Ok(out) if out.status.success() => None,
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                let msg = if err.is_empty() {
                    format!("UFW 规则同步退出码: {}", out.status)
                } else {
                    format!("UFW 规则同步失败: {err}")
                };
                Some(msg)
            }
            Err(err) => Some(format!("执行 UFW 同步失败: {err}")),
        }
    }

    fn refresh_argo(&self, config: &Config) -> Option<String> {
        let helper = Path::new("/usr/local/lib/vps-sub-meter/argo.sh");
        if config.argo.enabled
            && helper.is_file()
            && !Command::new(helper)
                .arg("refresh")
                .status()
                .is_ok_and(|status| status.success())
        {
            let warning = "Argo 回源规则更新失败，请检查隧道配置与 Cloudflared 服务".to_owned();
            eprintln!("{warning}");
            return Some(warning);
        }
        None
    }

    fn fix_permissions(&self, gen_dir: &Path) {
        fix_live_permissions(gen_dir);
    }

    fn sync_external_cert(
        &self,
        sni: &str,
        cert_path: &str,
        key_path: &str,
        cert_base: &Path,
    ) -> Result<(), ApplyError> {
        let helper = Path::new("/usr/local/lib/vps-sub-meter/cert.sh");
        if !helper.is_file() {
            return Err(ApplyError::System(
                "找不到 /usr/local/lib/vps-sub-meter/cert.sh".into(),
            ));
        }
        let mut command = Command::new(helper);
        command.arg("import-external").arg("--no-reload");
        command.env("VSM_ROOT", "/").env("CERT_BASE", cert_base);
        let out = command.args([sni, cert_path, key_path]).output()?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(ApplyError::System(if err.is_empty() {
                format!("外部证书导入校验失败（退出码 {}）", out.status)
            } else {
                format!("外部证书导入校验失败: {err}")
            }))
        }
    }

    fn verify_serve_ready(
        &self,
        root: &Path,
        config: &Config,
        old_pid: Option<u32>,
        restarted: bool,
    ) -> Result<(), ApplyError> {
        let deadline = Instant::now() + Duration::from_secs(4);
        let ready_path = root.join(SERVE_READY_REL);
        let require_tls = config.is_external_cert()
            || (config.has_tls_domain()
                && Path::new(&render::cert_paths(root, config).fullchain).is_file());

        let probe_port = if config.is_ip_mode() {
            config.server.http_fallback_port
        } else if config.xray_fronts_443() {
            config.server.loopback_https_port
        } else {
            config.server.https_port
        };

        loop {
            let active = self.is_active("vps-sub-meter.service");
            let current_pid = self.main_pid("vps-sub-meter.service");
            let pid_fresh = !restarted || old_pid.is_none() || current_pid != old_pid;
            let ready_ok = store::read_runtime_state(&ready_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<ServeReady>(&bytes).ok())
                .is_some_and(|ready| {
                    let pid_matches = current_pid.is_none_or(|p| p == ready.pid);
                    let tls_ok = !require_tls || ready.tls_ready;
                    pid_matches && tls_ok
                });
            let tcp_ok = TcpStream::connect_timeout(
                &SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), probe_port),
                Duration::from_millis(200),
            )
            .is_ok();

            if active && pid_fresh && ready_ok && tcp_ok {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ApplyError::System(format!(
                    "vps-sub-meter.service 就绪检查超时（active={active}, ready_ok={ready_ok}, tcp_ok={tcp_ok}）"
                )));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn verify_unit_active(&self, unit: &str) -> Result<(), ApplyError> {
        let deadline = Instant::now() + Duration::from_millis(2500);
        loop {
            if self.is_active(unit) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ApplyError::System(format!("{unit} 启动后未能保持活跃")));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

pub fn check_kernel_config(binary: &Path, is_xray: bool, json_doc: &str) -> Result<(), ApplyError> {
    check_kernel_config_with_asset(binary, is_xray, json_doc, None)
}

pub fn check_kernel_config_with_asset(
    binary: &Path,
    is_xray: bool,
    json_doc: &str,
    xray_asset_dir: Option<&Path>,
) -> Result<(), ApplyError> {
    let mut tmp = tempfile::Builder::new().suffix(".json").tempfile()?;
    std::io::Write::write_all(&mut tmp, json_doc.as_bytes())?;
    std::io::Write::flush(&mut tmp)?;
    let args: &[&str] = if is_xray {
        &["run", "-test", "-c"]
    } else {
        &["check", "-c"]
    };
    let mut cmd = Command::new(binary);
    cmd.args(args).arg(tmp.path());
    if is_xray {
        let asset = xray_asset_dir
            .map(PathBuf::from)
            .unwrap_or_else(|| host_state::resolve_xray_asset_dir(Path::new("/")));
        cmd.env("XRAY_LOCATION_ASSET", asset);
    }
    let out = cmd.output()?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = stderr
            .lines()
            .chain(stdout.lines())
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(4)
            .collect::<Vec<_>>()
            .join(" | ");
        Err(ApplyError::KernelCheck(
            if is_xray { "xray" } else { "sing-box" },
            if detail.is_empty() {
                format!("exit={}", out.status)
            } else {
                detail
            },
        ))
    }
}

fn file_sha256_opt(path: &Path) -> Option<String> {
    let bytes = store::read_no_follow(path).ok()?;
    Some(format!("{:x}", Sha256::digest(bytes)))
}

/// Canonical SHA-256 fingerprint of all deployment-affecting configuration
/// (everything except live-reloaded `traffic` schedule/quota settings, plus the
/// resolved Argo preferred IP list when Argo is enabled, external custom client
/// templates, and the IP-mode leaf TLS certificate when present).
pub fn deployment_fingerprint(root: &Path, config: &Config) -> String {
    #[derive(serde::Serialize)]
    struct FingerprintInput<'a> {
        profile_name: &'a str,
        domain: &'a str,
        public_ip: &'a str,
        interface: &'a str,
        ipv4_only: bool,
        latency_probe_url: &'a str,
        server: &'a crate::config::ServerConfig,
        nodes: &'a crate::config::NodesConfig,
        argo: &'a crate::config::ArgoConfig,
        argo_preferred_ips: Option<Vec<render::client::ArgoPreferredEntry>>,
        mihomo_template_sha256: Option<String>,
        singbox_template_sha256: Option<String>,
        ip_mode_cert_sha256: Option<String>,
    }
    let ip_mode_cert_sha256 = config
        .is_ip_mode()
        .then(|| {
            file_sha256_opt(
                &root
                    .join(VAR_DIR)
                    .join("certificates")
                    .join(config.tls_sni())
                    .join("fullchain.pem"),
            )
        })
        .flatten();
    let input = FingerprintInput {
        profile_name: &config.profile_name,
        domain: &config.domain,
        public_ip: &config.public_ip,
        interface: &config.interface,
        ipv4_only: config.ipv4_only,
        latency_probe_url: &config.latency_probe_url,
        server: &config.server,
        nodes: &config.nodes,
        argo: &config.argo,
        argo_preferred_ips: config
            .argo
            .enabled
            .then(|| render::client::load_argo_preferred_entries(root, config)),
        mihomo_template_sha256: file_sha256_opt(
            &root.join("etc/vps-sub-meter/templates/mihomo.yaml"),
        ),
        singbox_template_sha256: file_sha256_opt(
            &root.join("etc/vps-sub-meter/templates/sing-box.json"),
        ),
        ip_mode_cert_sha256,
    };
    let bytes = serde_json::to_vec(&input).expect("deployment fingerprint serializes");
    format!("{:x}", Sha256::digest(bytes))
}

/// Returns true when the current `config` has deployment changes that have not
/// yet been compiled and published into `generation`.
pub fn has_pending_changes(
    root: &Path,
    config: &Config,
    generation: Option<&GenerationMeta>,
) -> bool {
    let Some(meta) = generation else {
        return true;
    };
    if let Some(published) = meta.config_fingerprint.as_deref() {
        return published != deployment_fingerprint(root, config);
    }
    let expected_direct: Vec<&str> = [
        (
            config.nodes.vless_reality_pqc.enabled,
            config.nodes.vless_reality_pqc.name.as_str(),
        ),
        (
            config.nodes.vless_xhttp_pqc.enabled,
            config.nodes.vless_xhttp_pqc.name.as_str(),
        ),
        (
            config.nodes.anytls_tcp.enabled,
            config.nodes.anytls_tcp.name.as_str(),
        ),
        (
            config.nodes.hysteria2_hop.enabled,
            config.nodes.hysteria2_hop.name.as_str(),
        ),
        (
            config.nodes.tuic_bbr.enabled,
            config.nodes.tuic_bbr.name.as_str(),
        ),
    ]
    .into_iter()
    .filter_map(|(enabled, name)| enabled.then_some(name))
    .collect();
    let published_direct: Vec<&str> = meta.direct_nodes.iter().map(String::as_str).collect();
    expected_direct != published_direct || config.argo.enabled != !meta.argo_files.is_empty()
}

pub fn apply_all(root: &Path) -> Result<ApplyReport, ApplyError> {
    apply_with_keys(root, false, None, None, &LiveHostOps, None)
}

pub fn rotate_node_keys(root: &Path) -> Result<ApplyReport, ApplyError> {
    apply_with_keys(root, true, None, None, &LiveHostOps, None)
}

pub fn apply_candidate(root: &Path, config: Config) -> Result<ApplyReport, ApplyError> {
    apply_candidate_at_revision(root, config, None)
}

pub fn apply_candidate_at_revision(
    root: &Path,
    config: Config,
    revision: Option<&str>,
) -> Result<ApplyReport, ApplyError> {
    config.validate()?;
    apply_with_keys(root, false, Some(config), revision, &LiveHostOps, None)
}

pub fn apply_with_ops(
    root: &Path,
    candidate: Option<Config>,
    revision: Option<&str>,
    ops: &dyn HostOps,
    inject_failure: Option<FailureStage>,
) -> Result<ApplyReport, ApplyError> {
    if let Some(ref cfg) = candidate {
        cfg.validate()?;
    }
    apply_with_keys(root, false, candidate, revision, ops, inject_failure)
}

struct UnitSnapshot {
    unit: &'static str,
    was_active: bool,
    was_enabled: bool,
    switched: bool,
}

impl UnitSnapshot {
    fn switch(&mut self, ops: &dyn HostOps, command: &[&str]) -> Result<(), ApplyError> {
        // A command can alter the running process before reporting an error.
        self.switched = true;
        let mut args = command.to_vec();
        args.push(self.unit);
        ops.systemctl(&args)
    }
}

fn hy2_rule_spec(config: &Config) -> Option<Hy2RuleSpec> {
    if !config.nodes.hysteria2_hop.enabled {
        return None;
    }
    let (start, end) = config.parse_hop_range().ok().flatten()?;
    Some(Hy2RuleSpec {
        interface: config.interface.clone(),
        range: format!("{start}-{end}"),
        target_port: config.nodes.hysteria2_hop.port,
    })
}

fn strip_hy2_hooks(unit_text: &str) -> String {
    unit_text
        .lines()
        .filter(|line| !line.contains("net.sh apply-hy2") && !line.contains("net.sh cleanup-hy2"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_xray_unit(root: &Path) -> String {
    let xray_bin = host_state::resolve_core_unit_exec_path(root, "xray");
    let asset_dir = host_state::resolve_xray_asset_unit_path(root);
    UNIT_XRAY
        .replace("{{XRAY_BIN}}", &xray_bin)
        .replace("{{XRAY_ASSET_DIR}}", &asset_dir)
}

fn render_singbox_unit(root: &Path, config: &Config) -> String {
    let sb_bin = host_state::resolve_core_unit_exec_path(root, "sing-box");
    let hop_hooks = if config.nodes.hysteria2_hop.enabled
        && let Ok(Some((start, end))) = config.parse_hop_range()
    {
        format!(
            "ExecStartPre=+/usr/local/lib/vps-sub-meter/net.sh apply-hy2 {} {}-{} {}\n\
             ExecStopPost=+/usr/local/lib/vps-sub-meter/net.sh cleanup-hy2\n",
            config.interface, start, end, config.nodes.hysteria2_hop.port
        )
    } else {
        "ExecStartPre=+/usr/local/lib/vps-sub-meter/net.sh cleanup-hy2\n".to_owned()
    };
    UNIT_SINGBOX
        .replace("{{HY2_HOOKS}}", &hop_hooks)
        .replace("{{SINGBOX_BIN}}", &sb_bin)
}

fn serve_listener_or_tls_changed(old: Option<&Config>, new: &Config) -> bool {
    let Some(old) = old else {
        return true;
    };
    old.server != new.server
        || old.domain != new.domain
        || old.public_ip != new.public_ip
        || old.argo.enabled != new.argo.enabled
        || old.argo.loopback_sub_port != new.argo.loopback_sub_port
        || old.xray_fronts_443() != new.xray_fronts_443()
}

fn core_uses_certificate(config: &Config, unit: &str) -> bool {
    use crate::config::EngineKind;
    let (engine, direct_tls) = match unit {
        "vps-sub-meter-xray.service" => (EngineKind::Xray, config.nodes.vless_xhttp_pqc.enabled),
        "vps-sub-meter-singbox.service" => (
            EngineKind::SingBox,
            config.nodes.anytls_tcp.enabled
                || config.nodes.hysteria2_hop.enabled
                || config.nodes.tuic_bbr.enabled,
        ),
        _ => return false,
    };
    direct_tls
        || (config.argo.enabled
            && config
                .argo
                .ws_inbounds
                .iter()
                .any(|ws| ws.engine == engine && ws.tls))
}

pub fn refresh_external_certificate(
    root: &Path,
    domain: &str,
    sources: Option<(&str, &str)>,
) -> Result<ApplyReport, ApplyError> {
    let revision = store::config_revision(root)?;
    let mut config = Config::load(root)?;
    if !config.is_external_cert() || !config.tls_sni().eq_ignore_ascii_case(domain) {
        return Err(ApplyError::System("目标域名未启用外部证书模式".into()));
    }
    if let Some((cert, key)) = sources {
        config.server.external_cert_path = Some(cert.to_owned());
        config.server.external_key_path = Some(key.to_owned());
    }
    apply_candidate_at_revision(root, config, Some(&revision))
}

fn apply_with_keys(
    root: &Path,
    rotate_keys: bool,
    candidate: Option<Config>,
    revision: Option<&str>,
    ops: &dyn HostOps,
    inject_failure: Option<FailureStage>,
) -> Result<ApplyReport, ApplyError> {
    let _lock = store::lock_exclusive(&root.join(VAR_DIR))?;
    if let Some(revision) = revision
        && store::config_revision(root)? != revision
    {
        return Err(ApplyError::StaleConfig);
    }

    let old_config = Config::load(root).ok();
    let (config, previous_config) = match candidate {
        Some(config) => (config, Some(backup(root, CONFIG_REL, 0o640)?)),
        None => (Config::load(root)?, None),
    };

    let xray_bin = host_state::resolve_core_binary(root, "xray");
    let sb_bin = host_state::resolve_core_binary(root, "sing-box");

    let previous = Secrets::load_or_default(root)?;
    let mut secrets = if rotate_keys {
        Secrets {
            tokens: previous.tokens.clone(),
            ..Secrets::default()
        }
    } else {
        previous.clone()
    };
    secrets.ensure_populated(&config, xray_bin.as_deref())?;

    let compiled = render::compile_all(root, &config, &secrets)?;

    let live = ops.is_live() && root == Path::new("/");
    let manage_services = live || ops.manage_in_sandbox();
    let live_certs = render::cert_paths(root, &config);
    let staged_cert = if manage_services && config.is_external_cert() {
        let dir = tempfile::tempdir()?;
        let paths = render::external_cert_paths(dir.path(), config.tls_sni());
        let (cert, key) = config
            .external_cert_sources()
            .unwrap_or((&live_certs.fullchain, &live_certs.privkey));
        ops.sync_external_cert(config.tls_sni(), cert, key, dir.path())?;
        if live {
            crate::serve::load_rustls_config(
                Path::new(&paths.fullchain),
                Path::new(&paths.privkey),
            )
            .map_err(|error| ApplyError::System(format!("订阅 TLS 无法加载外部证书: {error}")))?;
        }
        let xray = render::server::compile_xray_server(&config, &secrets, &paths)?;
        let singbox = render::server::compile_singbox_server(&config, &secrets, &paths)?;
        preflight_kernels(
            root,
            xray.as_deref(),
            singbox.as_deref(),
            xray_bin.as_deref(),
            sb_bin.as_deref(),
        )?;
        Some((dir, paths))
    } else {
        preflight_kernels(
            root,
            compiled.xray_server.as_deref(),
            compiled.singbox_server.as_deref(),
            xray_bin.as_deref(),
            sb_bin.as_deref(),
        )?;
        None
    };

    // Stage immutable client generation directory (current.json is NOT switched yet).
    let gen_id = random_hex(12)?;
    let gen_dir = root.join(VAR_DIR).join("generations").join(&gen_id);
    let files = write_client_bundle(&gen_dir, &compiled.clients)?;
    let (argo_nodes, argo_files) = match &compiled.argo_clients {
        Some(argo) => {
            let af = write_client_bundle(&gen_dir.join("argo"), argo)?;
            (argo.direct_node_names.clone(), af)
        }
        None => (Vec::new(), Vec::new()),
    };

    let meta = GenerationMeta {
        id: gen_id.clone(),
        files,
        direct_nodes: compiled.clients.direct_node_names.clone(),
        singbox_nodes: compiled.clients.singbox_node_names.clone(),
        argo_nodes,
        argo_files,
        config_fingerprint: Some(deployment_fingerprint(root, &config)),
    };

    let mut backups = vec![
        backup(root, crate::secrets::SECRETS_REL, 0o600)?,
        backup(root, SERVE_AUTH_REL, 0o640)?,
        backup(root, CURRENT_REL, 0o640)?,
        backup(root, XRAY_CONFIG_REL, 0o640)?,
        backup(root, SINGBOX_CONFIG_REL, 0o640)?,
        backup(root, UNIT_VSM_REL, 0o644)?,
        backup(root, UNIT_XRAY_REL, 0o644)?,
        backup(root, UNIT_SINGBOX_REL, 0o644)?,
        backup(root, UNIT_CERT_RENEW_SVC_REL, 0o644)?,
        backup(root, UNIT_CERT_RENEW_TIMER_REL, 0o644)?,
    ];
    if let Some(prev_cfg) = previous_config {
        backups.push(prev_cfg);
    }

    let external_cert_changed = if let Some((_, staged)) = &staged_cert {
        let cert = backup_path(PathBuf::from(&live_certs.fullchain), 0o640)?;
        let key = backup_path(PathBuf::from(&live_certs.privkey), 0o640)?;
        let changed = Some(fs::read(&staged.fullchain)?) != cert.bytes
            || Some(fs::read(&staged.privkey)?) != key.bytes;
        backups.extend([cert, key]);
        changed
    } else {
        false
    };
    let mut unit_snapshots = manage_services.then(|| {
        [
            "vps-sub-meter.service",
            "vps-sub-meter-xray.service",
            "vps-sub-meter-singbox.service",
            "vps-sub-meter-cert-renew.timer",
        ]
        .map(|unit| UnitSnapshot {
            unit,
            was_active: ops.is_active(unit),
            was_enabled: ops.is_enabled(unit),
            switched: false,
        })
    });
    let old_hy2 = old_config.as_ref().and_then(hy2_rule_spec);
    let new_hy2 = hy2_rule_spec(&config);

    let result = (|| {
        if let Some((_, staged)) = &staged_cert
            && external_cert_changed
        {
            let cert_base = root.join(VAR_DIR).join("certificates");
            ops.sync_external_cert(
                config.tls_sni(),
                &staged.fullchain,
                &staged.privkey,
                &cert_base,
            )?;
        }
        execute_differential_commit(
            root,
            &config,
            old_config.as_ref(),
            &secrets,
            &previous,
            &compiled,
            &meta,
            &backups,
            old_hy2.as_ref(),
            new_hy2.as_ref(),
            ops,
            unit_snapshots.as_mut(),
            external_cert_changed,
            inject_failure,
        )
    })();

    match result {
        Ok((xray_restarted, singbox_restarted, serve_restarted, hy2_rules_updated)) => {
            prune_old_generations(root, &gen_id);
            let (firewall_warning, argo_warning) = if manage_services {
                if live {
                    ops.fix_permissions(&gen_dir);
                }
                let specs = collect_firewall_ports(&config);
                (ops.sync_ufw(&specs), ops.refresh_argo(&config))
            } else {
                (None, None)
            };
            Ok(ApplyReport {
                generation_id: gen_id,
                direct_nodes: compiled.clients.direct_node_names.len(),
                singbox_nodes: compiled.clients.singbox_node_names.len(),
                xray_restarted,
                singbox_restarted,
                serve_restarted,
                hy2_rules_updated,
                argo_warning,
                firewall_warning,
            })
        }
        Err(error) => {
            let error = match &unit_snapshots {
                Some(units) => rollback_apply(ops, units, &backups, old_hy2.as_ref(), error),
                None => restore_files(&backups, error),
            };
            if store::current_generation(root)
                .is_ok_and(|generation| generation.is_none_or(|m| m.id != gen_id))
            {
                let _ = fs::remove_dir_all(&gen_dir);
            }
            Err(error)
        }
    }
}

fn rollback_apply(
    ops: &dyn HostOps,
    units: &[UnitSnapshot],
    backups: &[FileBackup],
    old_hy2: Option<&Hy2RuleSpec>,
    error: ApplyError,
) -> ApplyError {
    let mut failures = Vec::new();
    let mut record = |result: Result<(), ApplyError>| {
        if let Err(error) = result {
            failures.push(error.to_string());
        }
    };

    // Release candidate listeners before starting any service with its old ports.
    for snap in units.iter().rev() {
        if snap.switched || (!snap.was_active && ops.is_active(snap.unit)) {
            record(ops.systemctl(&["stop", snap.unit]));
        }
        // Remove new enablement links while their unit files are still present.
        if !snap.was_enabled && ops.is_enabled(snap.unit) {
            record(ops.systemctl(&["disable", snap.unit]));
        }
    }

    let error = restore_files(backups, error);
    record(ops.systemctl(&["daemon-reload"]));
    if !ops.hy2_rule_matches(old_hy2) {
        record(match old_hy2 {
            Some(spec) => ops.apply_hy2(spec),
            None => ops.cleanup_hy2(),
        });
    }

    for snap in units {
        if snap.was_enabled && !ops.is_enabled(snap.unit) {
            record(ops.systemctl(&["enable", snap.unit]));
        }
        if snap.was_active && (snap.switched || !ops.is_active(snap.unit)) {
            record(
                ops.systemctl(&["start", snap.unit])
                    .and_then(|()| ops.verify_unit_active(snap.unit)),
            );
        }
    }
    if failures.is_empty() {
        error
    } else {
        ApplyError::System(format!(
            "{error}；恢复运行状态失败: {}",
            failures.join("；")
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_differential_commit(
    root: &Path,
    config: &Config,
    old_config: Option<&Config>,
    secrets: &Secrets,
    previous_secrets: &Secrets,
    compiled: &CompiledDeployment,
    meta: &GenerationMeta,
    backups: &[FileBackup],
    old_hy2: Option<&Hy2RuleSpec>,
    new_hy2: Option<&Hy2RuleSpec>,
    ops: &dyn HostOps,
    unit_snapshots: Option<&mut [UnitSnapshot; 4]>,
    external_cert_changed: bool,
    inject_failure: Option<FailureStage>,
) -> Result<(bool, bool, bool, bool), ApplyError> {
    let xray_json_changed =
        backups[3].bytes.as_deref() != compiled.xray_server.as_deref().map(str::as_bytes);
    let sb_json_changed =
        backups[4].bytes.as_deref() != compiled.singbox_server.as_deref().map(str::as_bytes);
    let vsm_unit_changed = backups[5].bytes.as_deref() != Some(UNIT_VSM.as_bytes());
    let xray_unit_next = render_xray_unit(root);
    let xray_unit_changed = backups[6].bytes.as_deref() != Some(xray_unit_next.as_bytes());
    let sb_unit_next = render_singbox_unit(root, config);
    let sb_unit_non_hy2_changed = backups[7]
        .bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .is_none_or(|prev| strip_hy2_hooks(prev) != strip_hy2_hooks(&sb_unit_next));
    let sb_unit_changed = backups[7].bytes.as_deref() != Some(sb_unit_next.as_bytes());

    let xray_releases_https_port = !config.is_ip_mode()
        && !config.xray_fronts_443()
        && backups[3]
            .bytes
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok())
            .is_some_and(|doc| {
                doc["inbounds"].as_array().is_some_and(|inbounds| {
                    inbounds.iter().any(|inbound| {
                        inbound["tag"] == "sni-demux-443"
                            && inbound["port"] == config.server.https_port
                    })
                })
            });

    if old_config.is_none_or(|old| old != config) {
        config.save(root)?;
    }
    if secrets != previous_secrets {
        secrets.save(root)?;
    }
    let auth = ServeAuth {
        token_sha256: secrets
            .tokens
            .iter()
            .map(|t| store::hash_token(&t.token))
            .collect(),
    };
    store::write_serve_auth(root, &auth)?;

    if let Some(doc) = &compiled.xray_server {
        store::ensure_dir_mode(&root.join("etc/vps-sub-meter/xray"), 0o750)?;
        store::write_atomic_preserving_owner(&root.join(XRAY_CONFIG_REL), doc.as_bytes(), 0o640)?;
    }
    if let Some(doc) = &compiled.singbox_server {
        store::ensure_dir_mode(&root.join("etc/vps-sub-meter/sing-box"), 0o750)?;
        store::write_atomic_preserving_owner(
            &root.join(SINGBOX_CONFIG_REL),
            doc.as_bytes(),
            0o640,
        )?;
    }
    write_systemd_units(root, config)?;

    let Some([serve, xray, singbox, renew_timer]) = unit_snapshots else {
        store::write_atomic_preserving_owner(
            &root.join(CURRENT_REL),
            &serde_json::to_vec_pretty(meta).unwrap(),
            0o640,
        )?;
        return Ok((
            xray_json_changed,
            sb_json_changed,
            false,
            old_hy2 != new_hy2,
        ));
    };

    if inject_failure == Some(FailureStage::BeforeServiceSwitch) {
        return Err(ApplyError::System("注入失败: 服务切换前中止".into()));
    }

    if root == Path::new("/") {
        ops.fix_permissions(&root.join(VAR_DIR).join("generations").join(&meta.id));
    }

    let any_unit_changed = vsm_unit_changed
        || xray_unit_changed
        || sb_unit_changed
        || backups[8].bytes.as_deref() != Some(UNIT_CERT_RENEW_SERVICE.as_bytes())
        || backups[9].bytes.as_deref() != Some(UNIT_CERT_RENEW_TIMER.as_bytes());
    if any_unit_changed {
        ops.systemctl(&["daemon-reload"])?;
    }

    if xray_releases_https_port && ops.is_active(xray.unit) {
        xray.switch(ops, &["stop"])?;
    }

    let serve_was_active = ops.is_active(serve.unit);
    let old_serve_pid = ops.main_pid(serve.unit);
    let serve_binary_changed = old_serve_pid.is_some_and(|pid| !ops.serve_binary_is_current(pid));
    let serve_needs_restart = !serve_was_active
        || serve_binary_changed
        || vsm_unit_changed
        || serve_listener_or_tls_changed(old_config, config);
    if !ops.is_enabled(serve.unit) {
        ops.systemctl(&["enable", serve.unit])?;
    }
    let serve_restarted = if serve_needs_restart {
        serve.switch(ops, &[if serve_was_active { "restart" } else { "start" }])?;
        ops.verify_serve_ready(root, config, old_serve_pid, true)?;
        true
    } else {
        if external_cert_changed {
            serve.switch(ops, &["reload"])?;
        }
        ops.verify_serve_ready(root, config, old_serve_pid, false)?;
        false
    };

    // Reconcile Hy2 nftables rules independently of sing-box restart.
    let hy2_spec_changed = old_hy2 != new_hy2;
    let hy2_drifted = !ops.hy2_rule_matches(new_hy2);
    let hy2_rules_updated = if hy2_spec_changed || hy2_drifted {
        match new_hy2 {
            Some(spec) => ops.apply_hy2(spec)?,
            None => ops.cleanup_hy2()?,
        }
        true
    } else {
        false
    };

    // Reconcile Xray & sing-box units strictly on actual server/unit/active drift.
    let xray_restarted = reconcile_core_unit(
        ops,
        root,
        xray,
        compiled.xray_server.is_some(),
        xray_json_changed
            || xray_unit_changed
            || (external_cert_changed
                && core_uses_certificate(config, "vps-sub-meter-xray.service")),
    )?;
    let sb_restarted = reconcile_core_unit(
        ops,
        root,
        singbox,
        compiled.singbox_server.is_some(),
        sb_json_changed
            || sb_unit_non_hy2_changed
            || (external_cert_changed
                && core_uses_certificate(config, "vps-sub-meter-singbox.service")),
    )?;

    if config.manages_acme() {
        if !ops.is_active(renew_timer.unit) || !ops.is_enabled(renew_timer.unit) {
            renew_timer.switch(ops, &["enable", "--now"])?;
        }
    } else if ops.unit_exists(root, renew_timer.unit)
        && (ops.is_active(renew_timer.unit) || ops.is_enabled(renew_timer.unit))
    {
        renew_timer.switch(ops, &["disable", "--now"])?;
    }

    if inject_failure == Some(FailureStage::AfterServiceSwitch) {
        return Err(ApplyError::System("注入失败: 服务切换后验证中止".into()));
    }

    if inject_failure == Some(FailureStage::DuringGenerationPublish) {
        return Err(ApplyError::System("注入失败: 批次发布失败".into()));
    }

    // Publish generation pointer only after all required services and listeners are verified ready.
    store::write_atomic_preserving_owner(
        &root.join(CURRENT_REL),
        &serde_json::to_vec_pretty(meta).unwrap(),
        0o640,
    )?;

    Ok((
        xray_restarted,
        sb_restarted,
        serve_restarted,
        hy2_rules_updated,
    ))
}

fn reconcile_core_unit(
    ops: &dyn HostOps,
    root: &Path,
    snapshot: &mut UnitSnapshot,
    enabled: bool,
    config_or_unit_changed: bool,
) -> Result<bool, ApplyError> {
    let unit = snapshot.unit;
    if enabled {
        if !ops.is_enabled(unit) {
            ops.systemctl(&["enable", unit])?;
        }
        let active = ops.is_active(unit);
        if config_or_unit_changed || !active {
            snapshot.switch(ops, &[if active { "restart" } else { "start" }])?;
            ops.verify_unit_active(unit)?;
            return Ok(true);
        }
    } else if ops.unit_exists(root, unit) && (ops.is_active(unit) || ops.is_enabled(unit)) {
        snapshot.switch(ops, &["disable", "--now"])?;
    }
    Ok(false)
}

fn preflight_kernels(
    root: &Path,
    xray: Option<&str>,
    singbox: Option<&str>,
    xray_bin: Option<&Path>,
    sb_bin: Option<&Path>,
) -> Result<(), ApplyError> {
    let require = root == Path::new("/");
    let asset_dir = host_state::resolve_xray_asset_dir(root);
    for (doc_opt, bin_opt, is_xray, err_msg) in [
        (
            xray,
            xray_bin,
            true,
            "未找到 xray 二进制，请先运行 cores.sh",
        ),
        (
            singbox,
            sb_bin,
            false,
            "未找到 sing-box 二进制，请先运行 cores.sh",
        ),
    ] {
        let Some(doc) = doc_opt else { continue };
        match bin_opt {
            Some(bin) => check_kernel_config_with_asset(
                bin,
                is_xray,
                doc,
                is_xray.then_some(asset_dir.as_path()),
            )?,
            None if require => return Err(ApplyError::System(err_msg.into())),
            None => {}
        }
    }
    Ok(())
}

fn write_client_bundle(dir: &Path, bundle: &ClientBundle) -> Result<Vec<String>, ApplyError> {
    store::ensure_dir_mode(dir, 0o750)?;
    let mut files = Vec::new();
    for (format, body) in bundle.artifacts() {
        store::write_atomic(&dir.join(format.filename), body.as_bytes(), 0o640)?;
        files.push(format.filename.to_owned());
    }
    Ok(files)
}

pub fn update_tokens(
    root: &Path,
    update: impl FnOnce(&mut Vec<crate::secrets::SubscriptionToken>) -> Result<(), String>,
) -> Result<(), ApplyError> {
    let _lock = store::lock_exclusive(&root.join(VAR_DIR))?;
    let mut secrets = Secrets::load_or_default(root)?;
    let mut auth = store::read_serve_auth(root)
        .map_err(|e| ApplyError::System(format!("serve-auth.json 不可用: {e}")))?;
    update(&mut secrets.tokens).map_err(ApplyError::System)?;
    auth.token_sha256 = secrets
        .tokens
        .iter()
        .map(|t| store::hash_token(&t.token))
        .collect();

    let previous = backup(root, crate::secrets::SECRETS_REL, 0o600)?;
    secrets.save(root)?;
    store::write_serve_auth(root, &auth)
        .map_err(|error| restore_files(&[previous], ApplyError::Io(error)))
}

struct FileBackup {
    path: PathBuf,
    bytes: Option<Vec<u8>>,
    mode: u32,
}

fn backup(root: &Path, relative: &str, mode: u32) -> std::io::Result<FileBackup> {
    backup_path(root.join(relative), mode)
}

fn backup_path(path: PathBuf, mode: u32) -> std::io::Result<FileBackup> {
    let bytes = match store::read_no_follow(&path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    Ok(FileBackup { path, bytes, mode })
}

fn restore_files(backups: &[FileBackup], error: ApplyError) -> ApplyError {
    let failures: Vec<_> = backups
        .iter()
        .filter_map(|backup| {
            let result = match &backup.bytes {
                Some(bytes) if store::read_no_follow(&backup.path).as_ref().ok() == Some(bytes) => {
                    Ok(())
                }
                Some(bytes) => {
                    store::write_atomic_preserving_owner(&backup.path, bytes, backup.mode)
                }
                None => match fs::remove_file(&backup.path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    result => result,
                },
            };
            result
                .err()
                .map(|error| format!("{}: {error}", backup.path.display()))
        })
        .collect();
    if failures.is_empty() {
        error
    } else {
        ApplyError::System(format!("{error}，回滚失败: {}", failures.join("；")))
    }
}

pub fn write_systemd_units(root: &Path, config: &Config) -> Result<(), ApplyError> {
    let unit_dir = root.join("etc/systemd/system");
    fs::create_dir_all(&unit_dir)?;

    store::write_atomic(
        &unit_dir.join("vps-sub-meter.service"),
        UNIT_VSM.as_bytes(),
        0o644,
    )?;
    let xray_unit = render_xray_unit(root);
    store::write_atomic(
        &unit_dir.join("vps-sub-meter-xray.service"),
        xray_unit.as_bytes(),
        0o644,
    )?;

    let sb_unit = render_singbox_unit(root, config);
    store::write_atomic(
        &unit_dir.join("vps-sub-meter-singbox.service"),
        sb_unit.as_bytes(),
        0o644,
    )?;
    store::write_atomic(
        &unit_dir.join("vps-sub-meter-cert-renew.service"),
        UNIT_CERT_RENEW_SERVICE.as_bytes(),
        0o644,
    )?;
    store::write_atomic(
        &unit_dir.join("vps-sub-meter-cert-renew.timer"),
        UNIT_CERT_RENEW_TIMER.as_bytes(),
        0o644,
    )?;
    Ok(())
}

fn fix_live_permissions(gen_dir: &Path) {
    store::chown_name(Path::new("/etc/vps-sub-meter"), Some("root"), Some("root"));
    store::chown_name(
        Path::new("/etc/vps-sub-meter/config.toml"),
        Some("root"),
        Some("vps-sub-meter"),
    );
    store::chown_name(
        Path::new("/etc/vps-sub-meter/argo-ips.txt"),
        Some("root"),
        Some("vps-sub-meter"),
    );
    store::chown_tree(
        Path::new("/etc/vps-sub-meter/templates"),
        Some("root"),
        Some("vps-sub-meter"),
    );
    store::chown_name(
        Path::new("/var/lib/vps-sub-meter"),
        Some("root"),
        Some("vps-sub-meter"),
    );
    store::chown_name(
        Path::new("/var/lib/vps-sub-meter/generations"),
        Some("root"),
        Some("vps-sub-meter"),
    );
    store::chown_tree(gen_dir, Some("root"), Some("vps-sub-meter"));
    store::chown_name(
        Path::new("/var/lib/vps-sub-meter/current.json"),
        Some("root"),
        Some("vps-sub-meter"),
    );
    store::chown_name(
        Path::new("/var/lib/vps-sub-meter/serve-auth.json"),
        Some("root"),
        Some("vps-sub-meter"),
    );
    store::chown_name(
        Path::new("/var/lib/vps-sub-meter/cert-renew-status.json"),
        Some("root"),
        Some("vps-sub-meter"),
    );
    store::chown_tree(
        Path::new("/etc/vps-sub-meter/xray"),
        Some("root"),
        Some("xray"),
    );
    store::chown_tree(
        Path::new("/etc/vps-sub-meter/sing-box"),
        Some("root"),
        Some("sing-box"),
    );
    store::chown_tree(
        Path::new("/var/lib/vps-sub-meter/certificates"),
        Some("root"),
        Some("vsm-cert"),
    );
}

/// Collects TCP/UDP port and range specs required by enabled services for firewall sync.
pub(crate) fn collect_firewall_ports(config: &Config) -> Vec<String> {
    let mut specs = Vec::new();
    let mut push = |spec: String| {
        if !specs.contains(&spec) {
            specs.push(spec);
        }
    };
    for listener in config.enabled_listeners().unwrap_or_default() {
        if listener.bind != "0.0.0.0" || listener.port == 0 || listener.purpose.starts_with("argo-")
        {
            continue;
        }
        let transport = match listener.transport {
            crate::config::Transport::Tcp => "tcp",
            crate::config::Transport::Udp => "udp",
        };
        let port = listener.port;
        let spec = match listener.end_port {
            Some(end) => format!("{port}:{end}/{transport}"),
            None => format!("{port}/{transport}"),
        };
        push(spec);
    }
    specs
}

fn prune_old_generations(root: &Path, keep_id: &str) {
    let dir = root.join(VAR_DIR).join("generations");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str() else { continue };
        if id == keep_id {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && let Ok(elapsed) = meta.modified().and_then(|m| {
                m.elapsed()
                    .map_err(|e| std::io::Error::other(e.to_string()))
            })
            && elapsed.as_secs() > 300
        {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    struct FakeHostOps {
        active: RefCell<BTreeMap<String, bool>>,
        enabled: RefCell<BTreeMap<String, bool>>,
        pids: RefCell<BTreeMap<String, u32>>,
        hy2: RefCell<Option<Hy2RuleSpec>>,
        calls: RefCell<Vec<String>>,
        fail_command: Option<&'static str>,
        ufw_warning: Option<String>,
        serve_binary_current: bool,
    }

    impl FakeHostOps {
        fn new() -> Self {
            Self {
                active: RefCell::new(BTreeMap::new()),
                enabled: RefCell::new(BTreeMap::new()),
                pids: RefCell::new(BTreeMap::new()),
                hy2: RefCell::new(None),
                calls: RefCell::new(Vec::new()),
                fail_command: None,
                ufw_warning: None,
                serve_binary_current: true,
            }
        }
    }

    impl HostOps for FakeHostOps {
        fn is_live(&self) -> bool {
            false
        }
        fn manage_in_sandbox(&self) -> bool {
            true
        }
        fn systemctl(&self, args: &[&str]) -> Result<(), ApplyError> {
            let command = args.join(" ");
            self.calls.borrow_mut().push(format!("systemctl {command}"));
            if self.fail_command == Some(command.as_str()) {
                return Err(ApplyError::System(format!("模拟 systemctl {command} 失败")));
            }
            let cmd = args.first().copied().unwrap_or("");
            if cmd == "enable" {
                let mut idx = 1;
                let mut start_now = false;
                if args.get(1) == Some(&"--now") {
                    start_now = true;
                    idx = 2;
                }
                if let Some(u) = args.get(idx) {
                    self.enabled.borrow_mut().insert((*u).to_owned(), true);
                    if start_now {
                        self.active.borrow_mut().insert((*u).to_owned(), true);
                    }
                }
            } else if cmd == "disable" {
                let mut idx = 1;
                let mut stop_now = false;
                if args.get(1) == Some(&"--now") {
                    stop_now = true;
                    idx = 2;
                }
                if let Some(u) = args.get(idx) {
                    self.enabled.borrow_mut().insert((*u).to_owned(), false);
                    if stop_now {
                        self.active.borrow_mut().insert((*u).to_owned(), false);
                    }
                }
            } else if cmd == "start" || cmd == "restart" {
                if let Some(u) = args.get(1) {
                    self.active.borrow_mut().insert((*u).to_owned(), true);
                    let next_pid = self.pids.borrow().get(*u).copied().unwrap_or(100) + 1;
                    self.pids.borrow_mut().insert((*u).to_owned(), next_pid);
                }
            } else if cmd == "stop"
                && let Some(u) = args.get(1)
            {
                self.active.borrow_mut().insert((*u).to_owned(), false);
            }
            Ok(())
        }
        fn is_active(&self, unit: &str) -> bool {
            *self.active.borrow().get(unit).unwrap_or(&false)
        }
        fn is_enabled(&self, unit: &str) -> bool {
            *self.enabled.borrow().get(unit).unwrap_or(&false)
        }
        fn unit_exists(&self, root: &Path, unit: &str) -> bool {
            root.join("etc/systemd/system").join(unit).exists()
        }
        fn main_pid(&self, unit: &str) -> Option<u32> {
            self.pids.borrow().get(unit).copied()
        }
        fn apply_hy2(&self, spec: &Hy2RuleSpec) -> Result<(), ApplyError> {
            self.calls
                .borrow_mut()
                .push(format!("apply-hy2 {} {}", spec.range, spec.target_port));
            *self.hy2.borrow_mut() = Some(spec.clone());
            Ok(())
        }
        fn cleanup_hy2(&self) -> Result<(), ApplyError> {
            self.calls.borrow_mut().push("cleanup-hy2".into());
            *self.hy2.borrow_mut() = None;
            Ok(())
        }
        fn hy2_rule_matches(&self, expected: Option<&Hy2RuleSpec>) -> bool {
            self.hy2.borrow().as_ref() == expected
        }
        fn serve_binary_is_current(&self, _pid: u32) -> bool {
            self.serve_binary_current
        }

        fn sync_ufw(&self, _specs: &[String]) -> Option<String> {
            self.ufw_warning.clone()
        }
        fn refresh_argo(&self, _config: &Config) -> Option<String> {
            None
        }
        fn fix_permissions(&self, _gen_dir: &Path) {}
        fn sync_external_cert(
            &self,
            sni: &str,
            cert: &str,
            key: &str,
            cert_base: &Path,
        ) -> Result<(), ApplyError> {
            let paths = render::external_cert_paths(cert_base, sni);
            fs::create_dir_all(Path::new(&paths.fullchain).parent().unwrap())?;
            fs::copy(cert, paths.fullchain)?;
            fs::copy(key, paths.privkey)?;
            Ok(())
        }
        fn verify_serve_ready(
            &self,
            _root: &Path,
            _config: &Config,
            _old_pid: Option<u32>,
            _restarted: bool,
        ) -> Result<(), ApplyError> {
            Ok(())
        }
        fn verify_unit_active(&self, unit: &str) -> Result<(), ApplyError> {
            if self.is_active(unit) {
                Ok(())
            } else {
                Err(ApplyError::System(format!("{unit} inactive")))
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_external_certificate_publication_restores_previous_certificate_and_generation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.server.cert_mode = crate::config::CertMode::External;
        let cert_source = root.join("source.pem");
        let key_source = root.join("source.key");
        fs::write(&cert_source, "old certificate").unwrap();
        fs::write(&key_source, "old key").unwrap();
        cfg.server.external_cert_path = Some(cert_source.to_str().unwrap().into());
        cfg.server.external_key_path = Some(key_source.to_str().unwrap().into());
        crate::test_secrets::fixture(&cfg).save(root).unwrap();
        let ops = FakeHostOps::new();
        let previous = apply_with_ops(root, Some(cfg.clone()), None, &ops, None).unwrap();
        assert!(!ops.is_active("vps-sub-meter-cert-renew.timer"));
        fs::write(&cert_source, "new certificate").unwrap();
        fs::write(&key_source, "new key").unwrap();
        let failed = apply_with_ops(
            root,
            Some(cfg.clone()),
            None,
            &ops,
            Some(FailureStage::DuringGenerationPublish),
        );
        assert!(failed.is_err());
        let managed = render::cert_paths(root, &cfg);
        assert_eq!(
            fs::read_to_string(managed.fullchain).unwrap(),
            "old certificate"
        );
        assert_eq!(fs::read_to_string(managed.privkey).unwrap(), "old key");
        assert_eq!(Config::load(root).unwrap(), cfg);
        assert_eq!(
            store::current_generation(root).unwrap().unwrap().id,
            previous.generation_id
        );
        assert!(ops.is_active("vps-sub-meter.service"));
    }

    #[test]
    fn differential_apply_avoids_restarts_on_template_edit_and_updates_hy2_rules_without_restarting_singbox()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.save(root).unwrap();
        crate::test_secrets::fixture(&cfg).save(root).unwrap();

        let mut ops = FakeHostOps::new();
        ops.ufw_warning = Some("UFW 规则同步失败: mock error".into());
        let rep1 = apply_with_ops(root, None, None, &ops, None).unwrap();
        assert!(rep1.serve_restarted);
        assert!(rep1.xray_restarted);
        assert!(rep1.singbox_restarted);
        assert!(rep1.hy2_rules_updated);
        assert_eq!(
            rep1.firewall_warning.as_deref(),
            Some("UFW 规则同步失败: mock error")
        );

        // 1. Editing only client template: new generation publishes with ZERO service restarts!
        ops.calls.borrow_mut().clear();
        let tpl_dir = root.join("etc/vps-sub-meter/templates");
        fs::create_dir_all(&tpl_dir).unwrap();
        fs::write(
            tpl_dir.join("mihomo.yaml"),
            include_str!("../templates/mihomo.yaml")
                .replace("mixed-port: 7890", "mixed-port: 7891"),
        )
        .unwrap();
        let rep2 = apply_with_ops(root, None, None, &ops, None).unwrap();
        assert_ne!(rep2.generation_id, rep1.generation_id);
        assert!(!rep2.serve_restarted);
        assert!(!rep2.xray_restarted);
        assert!(!rep2.singbox_restarted);
        assert!(!rep2.hy2_rules_updated);

        // 2. Editing only Hy2 hop_range: updates nft rules and unit without restarting sing-box!
        ops.calls.borrow_mut().clear();
        let mut hy2_cfg = cfg.clone();
        hy2_cfg.nodes.hysteria2_hop.hop_range = Some("31000-35000".into());
        let rep3 = apply_with_ops(root, Some(hy2_cfg.clone()), None, &ops, None).unwrap();
        assert!(rep3.hy2_rules_updated);
        assert!(!rep3.singbox_restarted);
        assert!(!rep3.xray_restarted);
        assert!(!rep3.serve_restarted);
        assert_eq!(ops.hy2.borrow().as_ref().unwrap().range, "31000-35000");

        ops.serve_binary_current = false;
        let updated = apply_with_ops(root, None, None, &ops, None).unwrap();
        assert!(updated.serve_restarted);
        assert!(!updated.xray_restarted);
        assert!(!updated.singbox_restarted);
        ops.serve_binary_current = true;

        // 3. Runtime drift (e.g. sing-box stopped + hy2 nft table wiped): repeat apply heals both!
        ops.active
            .borrow_mut()
            .insert("vps-sub-meter-singbox.service".into(), false);
        *ops.hy2.borrow_mut() = None;
        let rep4 = apply_with_ops(root, None, None, &ops, None).unwrap();
        assert!(rep4.singbox_restarted);
        assert!(rep4.hy2_rules_updated);
        assert!(ops.is_active("vps-sub-meter-singbox.service"));
        assert_eq!(ops.hy2.borrow().as_ref().unwrap().range, "31000-35000");

        // 4. Failures during service switch or generation publish roll back files, Hy2 rules, and active/disabled states!
        let mut broken_cfg = hy2_cfg.clone();
        broken_cfg.nodes.hysteria2_hop.hop_range = Some("32000-35000".into());
        broken_cfg.nodes.anytls_tcp.port = 24443;
        for stage in [
            FailureStage::BeforeServiceSwitch,
            FailureStage::AfterServiceSwitch,
            FailureStage::DuringGenerationPublish,
        ] {
            ops.calls.borrow_mut().clear();
            let old_config = fs::read(root.join(SINGBOX_CONFIG_REL)).unwrap();
            let err = apply_with_ops(root, Some(broken_cfg.clone()), None, &ops, Some(stage))
                .unwrap_err();
            assert!(!err.to_string().is_empty());
            assert_eq!(Config::load(root).unwrap(), hy2_cfg);
            assert_eq!(fs::read(root.join(SINGBOX_CONFIG_REL)).unwrap(), old_config);
            assert_eq!(ops.hy2.borrow().as_ref().unwrap().range, "31000-35000");
            assert_eq!(
                store::current_generation(root).unwrap().unwrap().id,
                rep4.generation_id
            );
            assert!(ops.is_active("vps-sub-meter.service"));
            assert!(ops.is_active("vps-sub-meter-singbox.service"));
            let calls = ops.calls.borrow();
            assert!(
                !calls
                    .iter()
                    .any(|call| call == "systemctl restart vps-sub-meter.service")
            );
            let singbox_switches: Vec<_> = calls
                .iter()
                .filter(|call| call.ends_with(" vps-sub-meter-singbox.service"))
                .map(String::as_str)
                .collect();
            if stage == FailureStage::BeforeServiceSwitch {
                assert!(singbox_switches.is_empty());
            } else {
                assert_eq!(
                    singbox_switches,
                    [
                        "systemctl restart vps-sub-meter-singbox.service",
                        "systemctl stop vps-sub-meter-singbox.service",
                        "systemctl start vps-sub-meter-singbox.service",
                    ]
                );
            }
        }
    }

    #[test]
    fn failed_core_disable_keeps_the_previous_generation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        crate::test_secrets::fixture(&cfg).save(root).unwrap();
        let mut ops = FakeHostOps::new();
        let previous = apply_with_ops(root, Some(cfg.clone()), None, &ops, None).unwrap();

        let mut candidate = cfg.clone();
        candidate.nodes.anytls_tcp.enabled = false;
        candidate.nodes.hysteria2_hop.enabled = false;
        candidate.nodes.tuic_bbr.enabled = false;
        ops.fail_command = Some("disable --now vps-sub-meter-singbox.service");
        let error = apply_with_ops(root, Some(candidate), None, &ops, None).unwrap_err();

        assert!(error.to_string().contains("disable --now"));
        assert_eq!(Config::load(root).unwrap(), cfg);
        assert_eq!(
            store::current_generation(root).unwrap().unwrap().id,
            previous.generation_id
        );
        assert!(ops.is_active("vps-sub-meter-singbox.service"));
        assert!(ops.is_enabled("vps-sub-meter-singbox.service"));
    }

    #[test]
    fn rollback_releases_xray_https_port_before_restoring_direct_https() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.nodes.vless_reality_pqc.enabled = false;
        let mut candidate = cfg.clone();
        candidate.nodes.vless_reality_pqc.enabled = true;
        assert!(!cfg.xray_fronts_443());
        assert!(candidate.xray_fronts_443());
        crate::test_secrets::fixture(&candidate).save(root).unwrap();
        let ops = FakeHostOps::new();
        apply_with_ops(root, Some(cfg.clone()), None, &ops, None).unwrap();
        ops.calls.borrow_mut().clear();

        apply_with_ops(
            root,
            Some(candidate),
            None,
            &ops,
            Some(FailureStage::DuringGenerationPublish),
        )
        .unwrap_err();

        let calls = ops.calls.borrow();
        let stop_xray = calls
            .iter()
            .position(|call| call == "systemctl stop vps-sub-meter-xray.service")
            .unwrap();
        let restore_https = calls
            .iter()
            .position(|call| call == "systemctl start vps-sub-meter.service")
            .unwrap();
        assert!(stop_xray < restore_https);
        assert_eq!(Config::load(root).unwrap(), cfg);
        assert!(ops.is_active("vps-sub-meter-xray.service"));
        assert!(ops.is_active("vps-sub-meter.service"));
    }

    #[test]
    fn apply_all_generates_sanitized_runtime_files_and_systemd_units_in_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.argo.enabled = true;
        cfg.argo.tunnel_domain = "argo.example.com".into();
        cfg.argo.sub_domain = "sub.example.com".into();
        cfg.save(dir.path()).unwrap();

        let sec = crate::test_secrets::fixture(&cfg);
        sec.save(dir.path()).unwrap();

        let report = apply_all(dir.path()).unwrap();
        assert_eq!(report.direct_nodes, 5);
        assert_eq!(report.singbox_nodes, 3);

        // Client generations must not leak server private keys.
        let clash =
            store::read_generation_file(dir.path(), &report.generation_id, false, "clash.yaml")
                .unwrap()
                .unwrap();
        assert!(!clash.contains(&sec.vless_reality_pqc.x25519_private_key));
        assert!(!clash.contains(&sec.vless_reality_pqc.mldsa65_seed));

        // Precompiled Argo generation is also written under generations/<id>/argo/.
        let argo_clash =
            store::read_generation_file(dir.path(), &report.generation_id, true, "clash.yaml")
                .unwrap();
        assert!(argo_clash.is_some());

        // serve-auth.json must store only token SHA-256 hashes, not raw tokens or argo_ws secrets.
        let auth_text = fs::read_to_string(dir.path().join(SERVE_AUTH_REL)).unwrap();
        assert!(!auth_text.contains(sec.primary_token().unwrap()));
        assert!(!auth_text.contains("argo_ws"));

        // Systemd units use unified vps-sub-meter naming and underscore nftables hook.
        let sb_unit = fs::read_to_string(
            dir.path()
                .join("etc/systemd/system/vps-sub-meter-singbox.service"),
        )
        .unwrap();
        assert!(sb_unit.contains("net.sh apply-hy2 eth0 30000-35000 34443"));
        assert!(sb_unit.contains("ExecStart=/usr/local/lib/vps-sub-meter/bin/sing-box"));
        let xray_unit = fs::read_to_string(
            dir.path()
                .join("etc/systemd/system/vps-sub-meter-xray.service"),
        )
        .unwrap();
        assert!(xray_unit.contains("ExecStart=/usr/local/lib/vps-sub-meter/bin/xray"));
        assert!(xray_unit.contains("XRAY_LOCATION_ASSET=/usr/local/lib/vps-sub-meter/share/xray"));

        let renew_service = fs::read_to_string(
            dir.path()
                .join("etc/systemd/system/vps-sub-meter-cert-renew.service"),
        )
        .unwrap();
        assert!(renew_service.contains("cert.sh auto-renew"));
        let renew_timer = fs::read_to_string(
            dir.path()
                .join("etc/systemd/system/vps-sub-meter-cert-renew.timer"),
        )
        .unwrap();
        assert!(renew_timer.contains("OnCalendar="));
    }

    #[test]
    fn collects_firewall_ports_for_enabled_nodes_and_acme() {
        let cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        let ports = collect_firewall_ports(&cfg);
        assert_eq!(
            ports,
            vec![
                "80/tcp",
                "443/tcp",
                "2053/tcp",
                "2083/tcp",
                "34443/udp",
                "30000:35000/udp",
                "2096/udp",
            ]
        );
    }

    #[test]
    fn excludes_loopback_http_from_public_firewall_ports() {
        let cfg = Config {
            domain: String::new(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        let ports = collect_firewall_ports(&cfg);
        assert_eq!(
            ports,
            vec![
                "443/tcp",
                "2053/tcp",
                "2083/tcp",
                "34443/udp",
                "30000:35000/udp",
                "2096/udp",
            ]
        );
    }

    #[test]
    fn pending_changes_detects_deployment_edits_but_ignores_live_traffic_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.argo.enabled = true;
        cfg.argo.tunnel_domain = "argo.example.com".into();
        cfg.argo.sub_domain = "argo.example.com".into();
        cfg.save(dir.path()).unwrap();
        crate::test_secrets::fixture(&cfg).save(dir.path()).unwrap();

        assert!(has_pending_changes(dir.path(), &cfg, None));
        apply_all(dir.path()).unwrap();
        let meta = store::current_generation(dir.path()).unwrap().unwrap();
        assert!(meta.config_fingerprint.is_some());
        assert!(!has_pending_changes(dir.path(), &cfg, Some(&meta)));

        // Traffic schedule/quota updates take effect live without `vsm apply`.
        let mut traffic_only = cfg.clone();
        traffic_only.traffic.monthly_gb = 123.0;
        traffic_only.traffic.reset_day = 15;
        assert!(!has_pending_changes(dir.path(), &traffic_only, Some(&meta)));

        // Port, domain, protocol param, preferred IP, or preferred_ips_file edits require apply.
        let mut port_changed = cfg.clone();
        port_changed.nodes.anytls_tcp.port = 24443;
        assert!(has_pending_changes(dir.path(), &port_changed, Some(&meta)));

        let mut domain_changed = cfg.clone();
        domain_changed.domain = "new.example.com".into();
        assert!(has_pending_changes(
            dir.path(),
            &domain_changed,
            Some(&meta)
        ));

        let mut proto_changed = cfg.clone();
        proto_changed.nodes.hysteria2_hop.obfs_salamander =
            !proto_changed.nodes.hysteria2_hop.obfs_salamander;
        assert!(has_pending_changes(dir.path(), &proto_changed, Some(&meta)));

        let mut ip_changed = cfg.clone();
        ip_changed.argo.preferred_ips = Some(vec!["104.16.0.1".parse().unwrap()]);
        assert!(has_pending_changes(dir.path(), &ip_changed, Some(&meta)));

        // Editing the referenced argo-ips.txt file (including country code tags) also flags pending changes.
        let ips_file = dir.path().join("etc/vps-sub-meter/argo-ips.txt");
        fs::create_dir_all(ips_file.parent().unwrap()).unwrap();
        fs::write(&ips_file, "104.16.0.1\n").unwrap();
        assert!(has_pending_changes(dir.path(), &cfg, Some(&meta)));
        let fp_bare = deployment_fingerprint(dir.path(), &cfg);
        fs::write(&ips_file, "104.16.0.1#HK\n").unwrap();
        assert_ne!(deployment_fingerprint(dir.path(), &cfg), fp_bare);
        fs::remove_file(&ips_file).unwrap();
        assert!(!has_pending_changes(dir.path(), &cfg, Some(&meta)));

        // Editing external custom client templates also flags pending changes.
        let custom_mihomo = dir.path().join("etc/vps-sub-meter/templates/mihomo.yaml");
        fs::create_dir_all(custom_mihomo.parent().unwrap()).unwrap();
        fs::write(&custom_mihomo, "mixed-port: 7890\n").unwrap();
        assert!(has_pending_changes(dir.path(), &cfg, Some(&meta)));
        fs::remove_file(&custom_mihomo).unwrap();
        assert!(!has_pending_changes(dir.path(), &cfg, Some(&meta)));

        let custom_sb = dir.path().join("etc/vps-sub-meter/templates/sing-box.json");
        fs::write(&custom_sb, "{}\n").unwrap();
        assert!(has_pending_changes(dir.path(), &cfg, Some(&meta)));
        fs::remove_file(&custom_sb).unwrap();
        assert!(!has_pending_changes(dir.path(), &cfg, Some(&meta)));

        // IP-mode certificate updates change the pinned fingerprint and flag pending changes.
        let mut ip_cfg = Config {
            domain: String::new(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        ip_cfg.nodes.vless_xhttp_pqc.enabled = false;
        ip_cfg.nodes.anytls_tcp.enabled = false;
        ip_cfg.nodes.hysteria2_hop.enabled = false;
        ip_cfg.nodes.tuic_bbr.enabled = false;
        let ip_dir = tempfile::tempdir().unwrap();
        let ip_cert = ip_dir
            .path()
            .join("var/lib/vps-sub-meter/certificates/www.bing.com/fullchain.pem");
        fs::create_dir_all(ip_cert.parent().unwrap()).unwrap();
        fs::write(&ip_cert, "cert-v1").unwrap();
        ip_cfg.save(ip_dir.path()).unwrap();
        crate::test_secrets::fixture(&ip_cfg)
            .save(ip_dir.path())
            .unwrap();
        apply_all(ip_dir.path()).unwrap();
        let ip_meta = store::current_generation(ip_dir.path()).unwrap().unwrap();
        assert!(!has_pending_changes(ip_dir.path(), &ip_cfg, Some(&ip_meta)));
        fs::write(&ip_cert, "cert-v2").unwrap();
        assert!(has_pending_changes(ip_dir.path(), &ip_cfg, Some(&ip_meta)));

        // Legacy current.json without config_fingerprint falls back to node/argo comparison.
        let mut legacy = meta;
        legacy.config_fingerprint = None;
        assert!(!has_pending_changes(dir.path(), &cfg, Some(&legacy)));
        let mut argo_off = cfg.clone();
        argo_off.argo.enabled = false;
        assert!(has_pending_changes(dir.path(), &argo_off, Some(&legacy)));
    }

    #[test]
    fn resolves_legacy_external_and_managed_core_paths_and_supports_singbox_only_without_xray() {
        // 1. Legacy global binary without host-state is reused in systemd units.
        let legacy_dir = tempfile::tempdir().unwrap();
        let legacy_xray = legacy_dir.path().join("usr/local/bin/xray");
        fs::create_dir_all(legacy_xray.parent().unwrap()).unwrap();
        fs::write(&legacy_xray, b"legacy-xray").unwrap();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        assert_eq!(
            host_state::resolve_core_unit_exec_path(legacy_dir.path(), "xray"),
            "/usr/local/bin/xray"
        );
        // External override via host-state takes precedence.
        let mut state = host_state::HostState::default();
        state.cores.xray = Some(host_state::CoreRecord {
            ownership: host_state::CoreOwnership::External,
            bin: Some("/opt/xray/xray".into()),
            asset_dir: Some("/opt/xray/assets".into()),
        });
        state.save(legacy_dir.path()).unwrap();
        write_systemd_units(legacy_dir.path(), &cfg).unwrap();
        let xray_unit = fs::read_to_string(
            legacy_dir
                .path()
                .join("etc/systemd/system/vps-sub-meter-xray.service"),
        )
        .unwrap();
        assert!(xray_unit.contains("ExecStart=/opt/xray/xray"));
        assert!(xray_unit.contains("XRAY_LOCATION_ASSET=/opt/xray/assets"));

        // 2. Sing-box only config applies cleanly with zero xray binary or xray secrets.
        let sb_dir = tempfile::tempdir().unwrap();
        cfg.nodes.vless_reality_pqc.enabled = false;
        cfg.nodes.vless_xhttp_pqc.enabled = false;
        cfg.save(sb_dir.path()).unwrap();
        let rep = apply_all(sb_dir.path()).unwrap();
        assert_eq!(rep.direct_nodes, 3);
        assert_eq!(rep.singbox_nodes, 3);
        assert!(!sb_dir.path().join(XRAY_CONFIG_REL).exists());
        assert!(sb_dir.path().join(SINGBOX_CONFIG_REL).exists());
    }
}
