use std::collections::BTreeSet;
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::Path;

use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;
use vps_sub_meter::{
    apply,
    config::{Config, ConfigError, VAR_DIR, check_node_port, pct},
    plan, qr,
    secrets::{Secrets, SubscriptionToken, random_urlsafe},
    store,
    traffic::TrafficSnapshot,
};

pub fn status_json(
    root: &Path,
    cfg: &Config,
    snap: &TrafficSnapshot,
) -> Result<serde_json::Value, String> {
    let generation = store::current_generation(root).map_err(|e| e.to_string())?;
    let pending_changes = apply::has_pending_changes(root, cfg, generation.as_ref());
    let cert_renewal = (!cfg.is_ip_mode())
        .then(|| store::read_cert_renew_status_for_domain(root, cfg.tls_sni()))
        .flatten();
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "address": cfg.primary_host(),
        "https_enabled": !cfg.is_ip_mode(),
        "interface": snap.interface,
        "traffic": {
            "upload_bytes": snap.upload_bytes,
            "download_bytes": snap.download_bytes,
            "total_used_bytes": snap.total_used(),
            "monthly_limit_bytes": snap.monthly_limit_bytes,
            "next_reset_ts": snap.next_reset_ts,
            "display_tz": cfg.traffic.display_tz,
        },
        "generation": generation,
        "argo_enabled": cfg.argo.enabled,
        "pending_changes": pending_changes,
        "cert_renewal": cert_renewal,
    }))
}

#[derive(Subcommand)]
pub enum ConfigCmd {
    /// 输出当前配置或默认模板的 JSON
    Show {
        #[arg(long)]
        defaults: bool,
    },
    /// 生成并校验配置预览（JSON）
    Prepare(PrepareArgs),
    /// 从标准输入读取候选配置 JSON，并保存为 TOML
    Write {
        #[arg(long)]
        replace: bool,
    },
    /// 从标准输入读取候选配置，校验并应用，失败时恢复原配置
    Apply {
        #[arg(long)]
        if_revision: Option<String>,
    },
}

#[derive(Args)]
pub struct PrepareArgs {
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    public_ip: Option<String>,
    #[arg(long)]
    interface: Option<String>,
    #[arg(long)]
    monthly_gib: Option<f64>,
    #[arg(long)]
    reset_day: Option<u8>,
    #[arg(long)]
    ports: Option<Ports>,
    /// 覆盖单个节点端口，可重复指定，例如 anytls_tcp=24443
    #[arg(long = "port", value_parser = parse_node_port, value_name = "节点=端口")]
    node_ports: Vec<(NodeName, u16)>,
    /// 协议预设组合（full 双核五节点 / xray-only / singbox-only）
    #[arg(long, value_enum)]
    preset: Option<Preset>,
    /// 启用指定节点（可重复）
    #[arg(long = "enable-node", value_enum)]
    enable_nodes: Vec<NodeName>,
    /// 停用指定节点（可重复）
    #[arg(long = "disable-node", value_enum)]
    disable_nodes: Vec<NodeName>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Preset {
    Full,
    XrayOnly,
    SingboxOnly,
}

#[derive(Clone, ValueEnum)]
enum Ports {
    Keep,
    Defaults,
    Random,
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum NodeName {
    VlessRealityPqc,
    VlessXhttpPqc,
    AnytlsTcp,
    Hysteria2Hop,
    TuicBbr,
}

impl NodeName {
    fn enabled(self, config: &mut Config) -> &mut bool {
        match self {
            Self::VlessRealityPqc => &mut config.nodes.vless_reality_pqc.enabled,
            Self::VlessXhttpPqc => &mut config.nodes.vless_xhttp_pqc.enabled,
            Self::AnytlsTcp => &mut config.nodes.anytls_tcp.enabled,
            Self::Hysteria2Hop => &mut config.nodes.hysteria2_hop.enabled,
            Self::TuicBbr => &mut config.nodes.tuic_bbr.enabled,
        }
    }

    fn port(self, config: &mut Config) -> &mut u16 {
        match self {
            Self::VlessRealityPqc => &mut config.nodes.vless_reality_pqc.port,
            Self::VlessXhttpPqc => &mut config.nodes.vless_xhttp_pqc.port,
            Self::AnytlsTcp => &mut config.nodes.anytls_tcp.port,
            Self::Hysteria2Hop => &mut config.nodes.hysteria2_hop.port,
            Self::TuicBbr => &mut config.nodes.tuic_bbr.port,
        }
    }
}

fn parse_node_port(value: &str) -> Result<(NodeName, u16), String> {
    let (name, port) = value.split_once('=').ok_or("端口格式应为 节点=端口")?;
    let name = NodeName::from_str(name, false)?;
    let port = port.parse().map_err(|_| "端口必须是 1–65535 之间的整数")?;
    check_node_port(port).map_err(|e| e.to_string())?;
    Ok((name, port))
}

#[derive(Subcommand)]
pub enum TokenCmd {
    /// 列出脱敏后的订阅凭据
    List {
        #[arg(long)]
        json: bool,
    },
    /// 新增一个设备凭据
    Add { name: String },
    /// 轮换默认订阅凭据
    Rotate,
    /// 吊销指定名称的订阅凭据
    Revoke { name: String },
}

#[derive(Args)]
pub struct SubArgs {
    #[arg(long, conflicts_with_all = ["qr", "qr_format", "argo"])]
    json: bool,
    #[arg(long)]
    qr: bool,
    #[arg(long, value_enum)]
    qr_format: Option<QrFormat>,
    #[arg(long)]
    token_name: Option<String>,
    /// 输出 Argo 隧道订阅及其二维码
    #[arg(long)]
    argo: bool,
}

#[derive(Clone, ValueEnum)]
enum QrFormat {
    Clash,
    SingBox,
    Shadowrocket,
}

pub fn config(root: &Path, command: ConfigCmd) -> Result<(), String> {
    match command {
        ConfigCmd::Show { defaults } => {
            let config = if defaults {
                Config::load_defaults(root)
            } else {
                Config::load(root)
            }
            .map_err(|e| e.to_string())?;
            print_json(&config)
        }
        ConfigCmd::Prepare(args) => {
            let base_revision = store::config_revision(root).map_err(|e| e.to_string())?;
            let (mut config, fresh) = match Config::load(root) {
                Ok(config) => (config, false),
                Err(ConfigError::Missing(_)) => (
                    Config::load_defaults(root).map_err(|e| e.to_string())?,
                    true,
                ),
                Err(error) => return Err(error.to_string()),
            };
            config.domain = args.domain.unwrap_or(config.domain);
            config.public_ip = args.public_ip.unwrap_or(config.public_ip);
            config.interface = args.interface.unwrap_or(config.interface);
            config.traffic.monthly_gb = args.monthly_gib.unwrap_or(config.traffic.monthly_gb);
            config.traffic.reset_day = args.reset_day.unwrap_or(config.traffic.reset_day);
            if let Some(preset) = args.preset {
                match preset {
                    Preset::Full => {
                        for &node in NodeName::value_variants() {
                            *node.enabled(&mut config) = true;
                        }
                    }
                    Preset::XrayOnly => {
                        config.nodes.vless_reality_pqc.enabled = true;
                        config.nodes.vless_xhttp_pqc.enabled = true;
                        config.nodes.anytls_tcp.enabled = false;
                        config.nodes.hysteria2_hop.enabled = false;
                        config.nodes.tuic_bbr.enabled = false;
                    }
                    Preset::SingboxOnly => {
                        config.nodes.vless_reality_pqc.enabled = false;
                        config.nodes.vless_xhttp_pqc.enabled = false;
                        config.nodes.anytls_tcp.enabled = true;
                        config.nodes.hysteria2_hop.enabled = true;
                        config.nodes.tuic_bbr.enabled = true;
                    }
                }
            }
            for node in args.enable_nodes {
                *node.enabled(&mut config) = true;
            }
            for node in args.disable_nodes {
                *node.enabled(&mut config) = false;
            }
            match args
                .ports
                .unwrap_or(if fresh && args.node_ports.is_empty() {
                    Ports::Random
                } else {
                    Ports::Keep
                }) {
                Ports::Keep => {}
                Ports::Defaults => set_default_node_ports(root, &mut config)?,
                Ports::Random => randomize_node_ports(&mut config, root == Path::new("/"))?,
            }
            for (node, port) in args.node_ports {
                *node.port(&mut config) = port;
            }
            config.validate().map_err(|e| e.to_string())?;
            let deployment_plan =
                plan::build_plan(root, Path::new("/"), &config, root == Path::new("/"))
                    .map_err(|e| e.to_string())?;
            let mode = if config.is_ip_mode() {
                "ip"
            } else if config.xray_fronts_443() {
                "https-shared"
            } else {
                "https"
            };
            print_json(&json!({
                "config": config,
                "mode": mode,
                "tls_sni": config.tls_sni(),
                "base_revision": base_revision,
                "plan": deployment_plan,
            }))
        }
        ConfigCmd::Write { replace } => {
            let config = read_candidate_config()?;
            config.validate().map_err(|e| e.to_string())?;
            let _lock = store::lock_exclusive(&root.join(VAR_DIR)).map_err(|e| e.to_string())?;
            if !replace {
                match Config::path(root).symlink_metadata() {
                    Ok(_) => return Err("主配置已存在，覆盖时需要 --replace".into()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
            config.save(root).map_err(|e| e.to_string())
        }
        ConfigCmd::Apply { if_revision } => {
            let config = read_candidate_config()?;
            let report = apply::apply_candidate_at_revision(root, config, if_revision.as_deref())
                .map_err(|e| e.to_string())?;
            println!("已应用并发布批次 {}", report.generation_id);
            Ok(())
        }
    }
}

pub fn read_candidate_config() -> Result<Config, String> {
    serde_json::from_reader(io::stdin().lock()).map_err(|e| format!("配置 JSON 无效: {e}"))
}

pub fn set_default_node_ports(root: &Path, config: &mut Config) -> Result<(), String> {
    let mut defaults = Config::load_defaults(root).map_err(|e| e.to_string())?;
    for &node in NodeName::value_variants() {
        *node.port(config) = *node.port(&mut defaults);
    }
    Ok(())
}

pub fn randomize_node_ports(cfg: &mut Config, probe_local_ports: bool) -> Result<(), String> {
    const FIRST: u16 = 20_000;
    const COUNT: u16 = 10_000;

    let mut reserved = BTreeSet::from([
        cfg.server.acme_port,
        cfg.server.loopback_https_port,
        cfg.server.http_fallback_port,
        cfg.nodes.vless_reality_pqc.loopback_port,
    ]);
    reserved.extend(cfg.server.extra_https_port);
    if cfg.argo.enabled {
        reserved.insert(cfg.argo.loopback_sub_port);
        reserved.extend(cfg.argo.ws_inbounds.iter().map(|ws| ws.port));
    }
    let hop_range = cfg
        .parse_hop_range()
        .map_err(|e| e.to_string())?
        .map(|(start, end)| start..=end);

    let pick_random = |reserved: &mut BTreeSet<u16>, udp: bool| -> Result<u16, String> {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).map_err(|_| "系统随机数不可用".to_owned())?;
        let start = (u32::from_ne_bytes(bytes) % u32::from(COUNT)) as u16;
        let selected = (0..COUNT)
            .map(|offset| FIRST + (start + offset) % COUNT)
            .find(|candidate| {
                if reserved.contains(candidate)
                    || hop_range
                        .as_ref()
                        .is_some_and(|range| range.contains(candidate))
                {
                    return false;
                }
                let addr = (Ipv4Addr::UNSPECIFIED, *candidate);
                !probe_local_ports
                    || if udp {
                        UdpSocket::bind(addr).is_ok()
                    } else {
                        TcpListener::bind(addr).is_ok()
                    }
            })
            .ok_or_else(|| "20000-29999 内没有足够的可用端口".to_owned())?;
        reserved.insert(selected);
        Ok(selected)
    };

    // VLESS + REALITY 优先使用 443（域名模式下与订阅 HTTPS 通过 SNI 复用）；若 443 不可用则回退随机端口
    let can_use_443 = !reserved.contains(&443)
        && !hop_range.as_ref().is_some_and(|range| range.contains(&443))
        && (!probe_local_ports || TcpListener::bind((Ipv4Addr::UNSPECIFIED, 443)).is_ok());
    if can_use_443 {
        cfg.nodes.vless_reality_pqc.port = 443;
        reserved.insert(443);
    } else {
        reserved.insert(cfg.server.https_port);
        cfg.nodes.vless_reality_pqc.port = pick_random(&mut reserved, false)?;
    }
    reserved.insert(cfg.server.https_port);

    for (port, udp) in [
        (&mut cfg.nodes.vless_xhttp_pqc.port, false),
        (&mut cfg.nodes.anytls_tcp.port, false),
        (&mut cfg.nodes.hysteria2_hop.port, true),
        (&mut cfg.nodes.tuic_bbr.port, true),
    ] {
        *port = pick_random(&mut reserved, udp)?;
    }
    Ok(())
}

pub fn subscription_links_data(
    root: &Path,
    token_name: Option<&str>,
) -> Result<serde_json::Value, String> {
    let config = Config::load(root).map_err(|e| e.to_string())?;
    let secrets = Secrets::load_or_default(root).map_err(|e| e.to_string())?;
    let generation = store::current_generation(root).ok().flatten();
    let direct_has_singbox = generation.as_ref().map_or_else(
        || {
            config.nodes.anytls_tcp.enabled
                || config.nodes.hysteria2_hop.enabled
                || config.nodes.tuic_bbr.enabled
        },
        |meta| !meta.singbox_nodes.is_empty(),
    );
    let argo_has_singbox = generation.as_ref().map_or_else(
        || config.argo.enabled && !config.argo.ws_inbounds.is_empty(),
        |meta| meta.argo_files.iter().any(|f| f == "sing-box.json"),
    );
    let token = match token_name {
        Some(name) => &secrets.tokens[token_index(&secrets.tokens, name)?].token,
        None => secrets.primary_token().ok_or("尚未生成订阅凭据")?,
    };
    let direct_base = config.subscription_base_url(token);
    let argo = config
        .argo
        .enabled
        .then(|| subscription_links(&config.argo_subscription_base_url(token), argo_has_singbox));
    Ok(json!({
        "direct": subscription_links(&direct_base, direct_has_singbox),
        "argo": argo,
    }))
}

pub fn token_list_entries(root: &Path) -> Result<serde_json::Value, String> {
    let secrets = Secrets::load_or_default(root).map_err(|e| e.to_string())?;
    let entries: Vec<_> = secrets
        .tokens
        .iter()
        .enumerate()
        .map(|(index, token)| TokenSummary {
            name: &token.name,
            created_at: token.created_at,
            masked: mask_token(&token.token),
            default: index == 0,
        })
        .collect();
    serde_json::to_value(entries).map_err(|e| e.to_string())
}

pub fn token_mutate(root: &Path, command: TokenCmd) -> Result<(), String> {
    apply::update_tokens(root, |tokens| {
        match command {
            TokenCmd::Add { name } => {
                let name = name.trim();
                if name.is_empty() || name.chars().any(char::is_control) {
                    return Err("凭据名称无效".into());
                }
                if tokens.iter().any(|token| token.name == name) {
                    return Err("凭据名称已存在".into());
                }
                tokens.push(SubscriptionToken {
                    name: name.to_owned(),
                    token: random_urlsafe(32).map_err(|e| e.to_string())?,
                    created_at: chrono::Utc::now().timestamp(),
                });
            }
            TokenCmd::Rotate => {
                let first = tokens.first_mut().ok_or("尚未生成默认凭据")?;
                first.token = random_urlsafe(32).map_err(|e| e.to_string())?;
                first.created_at = chrono::Utc::now().timestamp();
            }
            TokenCmd::Revoke { name } => {
                let index = token_index(tokens, &name)?;
                if tokens.len() == 1 {
                    return Err("不能吊销最后一个凭据，请使用轮换功能".into());
                }
                tokens.remove(index);
            }
            TokenCmd::List { .. } => unreachable!(),
        }
        Ok(())
    })
    .map_err(|e| e.to_string())
}

pub fn sub(root: &Path, args: SubArgs) -> Result<(), String> {
    let config = Config::load(root).map_err(|e| e.to_string())?;
    let secrets = Secrets::load_or_default(root).map_err(|e| e.to_string())?;
    let generation = store::current_generation(root).ok().flatten();
    let direct_has_singbox = generation.as_ref().map_or_else(
        || {
            config.nodes.anytls_tcp.enabled
                || config.nodes.hysteria2_hop.enabled
                || config.nodes.tuic_bbr.enabled
        },
        |meta| !meta.singbox_nodes.is_empty(),
    );
    let argo_has_singbox = generation.as_ref().map_or_else(
        || config.argo.enabled && !config.argo.ws_inbounds.is_empty(),
        |meta| meta.argo_files.iter().any(|f| f == "sing-box.json"),
    );
    let token = match args.token_name {
        Some(name) => &secrets.tokens[token_index(&secrets.tokens, &name)?].token,
        None => secrets.primary_token().ok_or("尚未生成订阅凭据")?,
    };
    let direct_base = config.subscription_base_url(token);
    if args.json {
        let argo = config.argo.enabled.then(|| {
            subscription_links(&config.argo_subscription_base_url(token), argo_has_singbox)
        });
        return print_json(&json!({
            "direct": subscription_links(&direct_base, direct_has_singbox),
            "argo": argo,
        }));
    }

    let (base, profile_name, has_singbox) = if args.argo {
        if !config.argo.enabled {
            return Err("Argo 隧道订阅尚未启用".into());
        }
        (
            config.argo_subscription_base_url(token),
            &config.argo.profile_name,
            argo_has_singbox,
        )
    } else {
        (direct_base, &config.profile_name, direct_has_singbox)
    };
    if !args.argo && config.is_ip_mode() {
        eprintln!(
            "提示: 直连订阅使用明文 HTTP。请通过可信渠道导入客户端配置，或在 ly 选择「6. 配置 / 切换域名 (HTTPS)」绑定域名。"
        );
    }
    println!("看板:         {base}/index");
    println!("Clash/Mihomo: {base}/clash.yaml");
    if has_singbox {
        println!("sing-box:     {base}/sing-box.json");
    }
    println!("Shadowrocket: {base}/shadowrocket.txt");
    println!("URI:          {base}/uri.txt");
    if let Some(format) = args.qr_format.or(args.qr.then_some(QrFormat::Clash)) {
        let payload = match format {
            QrFormat::Clash => format!("{base}/clash.yaml"),
            QrFormat::SingBox => {
                if !has_singbox {
                    return Err("当前未启用 sing-box 兼容节点，无 sing-box 订阅链接".into());
                }
                format!(
                    "sing-box://import-remote-profile?url={}#{}",
                    pct(&format!("{base}/sing-box.json")),
                    pct(profile_name)
                )
            }
            QrFormat::Shadowrocket => format!("{base}/shadowrocket.txt"),
        };
        print!("{}", qr::render_ansi(&payload)?);
    }
    Ok(())
}

fn subscription_links(base: &str, has_singbox: bool) -> serde_json::Value {
    let mut links = serde_json::Map::new();
    links.insert("index".into(), json!(format!("{base}/index")));
    links.insert("clash".into(), json!(format!("{base}/clash.yaml")));
    if has_singbox {
        links.insert("sing_box".into(), json!(format!("{base}/sing-box.json")));
    }
    links.insert(
        "shadowrocket".into(),
        json!(format!("{base}/shadowrocket.txt")),
    );
    links.insert("uri".into(), json!(format!("{base}/uri.txt")));
    serde_json::Value::Object(links)
}

pub fn token(root: &Path, command: TokenCmd) -> Result<(), String> {
    if let TokenCmd::List { json } = command {
        let entries = token_list_entries(root)?;
        if json {
            return print_json(&entries);
        }
        let secrets = Secrets::load_or_default(root).map_err(|e| e.to_string())?;
        for (index, token) in secrets.tokens.iter().enumerate() {
            let suffix = if index == 0 { "（默认）" } else { "" };
            println!("{} {}{suffix}", token.name, mask_token(&token.token));
        }
        return Ok(());
    }

    token_mutate(root, command)?;
    println!("订阅凭据已更新");
    Ok(())
}

fn token_index(tokens: &[SubscriptionToken], name: &str) -> Result<usize, String> {
    let mut matches = tokens
        .iter()
        .enumerate()
        .filter(|(_, token)| token.name == name);
    let (index, _) = matches.next().ok_or("未找到该名称的凭据")?;
    if matches.next().is_some() {
        return Err("该名称对应多个凭据，操作已取消".into());
    }
    Ok(index)
}

#[derive(Serialize)]
struct TokenSummary<'a> {
    name: &'a str,
    created_at: i64,
    masked: String,
    default: bool,
}

fn mask_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 8 {
        return "***".into();
    }
    let first: String = chars[..4].iter().collect();
    let last: String = chars[chars.len() - 4..].iter().collect();
    format!("{first}...{last}")
}

pub fn print_json(value: &impl Serialize) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, value).map_err(|e| e.to_string())?;
    writeln!(stdout).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_node_ports_are_distinct_and_avoid_configured_listeners() {
        let mut cfg: Config =
            toml::from_str(include_str!("../templates/default-config.toml")).unwrap();
        cfg.domain = "sub.example.com".into();
        cfg.server.extra_https_port = Some(20_001);
        cfg.nodes.hysteria2_hop.hop_range = Some("20002-29990".into());
        randomize_node_ports(&mut cfg, false).unwrap();

        assert_eq!(cfg.nodes.vless_reality_pqc.port, 443);
        let others = BTreeSet::from([
            cfg.nodes.vless_xhttp_pqc.port,
            cfg.nodes.anytls_tcp.port,
            cfg.nodes.hysteria2_hop.port,
            cfg.nodes.tuic_bbr.port,
        ]);
        assert_eq!(others.len(), 4);
        assert!(others.iter().all(|p| (20_000..=29_999).contains(p)));
        assert!(!others.contains(&20_001));
        assert!(others.iter().all(|p| !(20_002..=29_990).contains(p)));

        // 当 443 已被其他配置占用时，REALITY 自动回退到 20000-29999 随机端口
        cfg.server.extra_https_port = Some(443);
        randomize_node_ports(&mut cfg, false).unwrap();
        assert!((20_000..=29_999).contains(&cfg.nodes.vless_reality_pqc.port));
    }
}
