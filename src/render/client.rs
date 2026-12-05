//! 4-format client subscription compilation (direct & Cloudflare Argo preferred-IP).

use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::server::ParsedCertificate;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

pub use crate::config::is_public_ipv4;
use crate::config::{Config, WsProtocol, format_url_host, pct};
use crate::secrets::Secrets;
use crate::store;

use super::{ClientBundle, CompileError, cert_paths};

const BUNDLED_MIHOMO_TEMPLATE: &str = include_str!("../../templates/mihomo.yaml");
const BUNDLED_SINGBOX_TEMPLATE: &str = include_str!("../../templates/sing-box.json");

pub fn load_mihomo_template(root: &Path) -> Result<serde_yaml::Value, CompileError> {
    let custom = root.join("etc/vps-sub-meter/templates/mihomo.yaml");
    let text = match store::read_to_string_no_follow(&custom) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BUNDLED_MIHOMO_TEMPLATE.to_owned(),
        Err(e) => return Err(e.into()),
    };
    serde_yaml::from_str(&text).map_err(|e| CompileError::Format(format!("mihomo.yaml: {e}")))
}

pub fn load_singbox_template(root: &Path) -> Result<Value, CompileError> {
    let custom = root.join("etc/vps-sub-meter/templates/sing-box.json");
    let text = match store::read_to_string_no_follow(&custom) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BUNDLED_SINGBOX_TEMPLATE.to_owned(),
        Err(e) => return Err(e.into()),
    };
    serde_json::from_str(&text).map_err(|e| CompileError::Format(format!("sing-box.json: {e}")))
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ArgoPreferredEntry {
    pub ip: String,
    pub country: Option<String>,
}

fn parse_public_ipv4_token(token: &str) -> Option<Ipv4Addr> {
    let host = match token.split_once(':') {
        Some((addr, port)) => {
            if port.parse::<u16>().is_err() {
                return None;
            }
            addr
        }
        None => token,
    };
    host.parse::<Ipv4Addr>()
        .ok()
        .filter(|&ip| is_public_ipv4(ip))
}

fn parse_country_code_token(token: &str) -> Option<String> {
    let trimmed = token.trim();
    if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(trimmed.to_ascii_uppercase())
    } else {
        None
    }
}

fn parse_country_from_comment(comment: &str) -> Option<String> {
    let trimmed = comment.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let head = trimmed
        .split(|c: char| c.is_whitespace() || matches!(c, '-' | '_' | ',' | '，' | '(' | '['))
        .next()?;
    parse_country_code_token(head)
}

pub fn load_argo_preferred_entries(root: &Path, config: &Config) -> Vec<ArgoPreferredEntry> {
    if let Some(ips) = &config.argo.preferred_ips {
        return ips
            .iter()
            .map(|ip| ArgoPreferredEntry {
                ip: ip.to_string(),
                country: None,
            })
            .collect();
    }
    let raw = config.argo.preferred_ips_file.trim();
    let path = if root == Path::new("/") {
        PathBuf::from(raw)
    } else if let Some(rel) = raw.strip_prefix('/') {
        root.join(rel)
    } else {
        root.join(raw)
    };
    let Ok(text) = store::read_to_string_no_follow(&path) else {
        return Vec::new();
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut seen = HashSet::new();
    let mut entries = Vec::new();

    for line in text.lines() {
        let trimmed_line = line.trim_start();
        if trimmed_line.is_empty() || trimmed_line.starts_with('#') {
            continue;
        }
        let (before_hash, after_hash) = match trimmed_line.split_once('#') {
            Some((addr, comment)) => (addr, Some(comment)),
            None => (trimmed_line, None),
        };
        let tokens: Vec<&str> = before_hash
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | '，'))
            .filter(|s| !s.is_empty())
            .collect();

        let mut i = 0;
        while i < tokens.len() {
            if let Some(ip) = parse_public_ipv4_token(tokens[i])
                && seen.insert(ip)
            {
                let mut country = None;
                if let Some(next_tok) = tokens.get(i + 1)
                    && let Some(cc) = parse_country_code_token(next_tok)
                {
                    country = Some(cc);
                    i += 1;
                } else if i + 1 == tokens.len()
                    && let Some(comment) = after_hash
                {
                    country = parse_country_from_comment(comment);
                }
                entries.push(ArgoPreferredEntry {
                    ip: ip.to_string(),
                    country,
                });
            }
            i += 1;
        }
    }
    entries
}

pub fn load_argo_preferred_ips(root: &Path, config: &Config) -> Vec<String> {
    load_argo_preferred_entries(root, config)
        .into_iter()
        .map(|entry| entry.ip)
        .collect()
}

struct TlsFingerprints {
    certificate: String,
    public_key: String,
}

fn ip_mode_tls_fingerprints(root: &Path, config: &Config) -> Result<TlsFingerprints, CompileError> {
    let path = cert_paths(root, config).fullchain;
    let cert_error = |reason| CompileError::TlsCertificate {
        path: path.clone(),
        reason,
    };
    let pem = store::read_no_follow(Path::new(&path)).map_err(|err| cert_error(err.to_string()))?;
    let leaf = rustls_pemfile::certs(&mut pem.as_slice())
        .next()
        .transpose()
        .map_err(|err| cert_error(err.to_string()))?
        .ok_or_else(|| cert_error("证书文件缺少 PEM 叶证书".into()))?;
    let cert = ParsedCertificate::try_from(&leaf).map_err(|err| cert_error(err.to_string()))?;
    Ok(TlsFingerprints {
        certificate: format!("{:x}", Sha256::digest(leaf.as_ref())),
        public_key: STANDARD.encode(Sha256::digest(cert.subject_public_key_info().as_ref())),
    })
}

pub fn compile_direct_clients(
    root: &Path,
    config: &Config,
    secrets: &Secrets,
) -> Result<ClientBundle, CompileError> {
    let ip_mode = config.is_ip_mode();
    let nodes = &config.nodes;
    let tls_enabled = nodes.vless_xhttp_pqc.enabled
        || nodes.anytls_tcp.enabled
        || nodes.hysteria2_hop.enabled
        || nodes.tuic_bbr.enabled;
    let fingerprints = (ip_mode && tls_enabled)
        .then(|| ip_mode_tls_fingerprints(root, config))
        .transpose()?;
    let host = config.primary_host();
    let sni = config.tls_sni();

    let mut clash_proxies = Vec::new();
    let mut tcp_names = Vec::new();
    let mut all_names = Vec::new();
    let mut uris = Vec::new();
    let mut singbox_outbounds = Vec::new();
    let mut singbox_names = Vec::new();

    if config.nodes.vless_reality_pqc.enabled {
        let n = &config.nodes.vless_reality_pqc;
        let s = &secrets.vless_reality_pqc;
        let connect_host = n
            .connect_host
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| {
                if !config.public_ip.trim().is_empty() {
                    config.public_ip.trim()
                } else {
                    host
                }
            });
        all_names.push(n.name.clone());
        tcp_names.push(n.name.clone());
        clash_proxies.push(json!({
            "name": n.name,
            "type": "vless",
            "server": connect_host,
            "port": n.port,
            "uuid": s.uuid,
            "network": "tcp",
            "udp": true,
            "tls": true,
            "servername": n.decoy_sni,
            "client-fingerprint": "chrome",
            "flow": "xtls-rprx-vision",
            "encryption": s.vless_encryption,
            "reality-opts": {
                "public-key": s.x25519_public_key,
                "short-id": s.short_id,
                "support-x25519mlkem768": true
            }
        }));
        uris.push(format!(
            "vless://{}@{}:{}?encryption={}&flow=xtls-rprx-vision&security=reality&sni={}&fp=chrome&pbk={}&sid={}&pqv={}&type=tcp#{}",
            s.uuid,
            format_url_host(connect_host),
            n.port,
            pct(&s.vless_encryption),
            pct(&n.decoy_sni),
            pct(&s.x25519_public_key),
            pct(&s.short_id),
            pct(&s.mldsa65_verify),
            pct(&n.name)
        ));
    }

    if config.nodes.vless_xhttp_pqc.enabled {
        let n = &config.nodes.vless_xhttp_pqc;
        let s = &secrets.vless_xhttp_pqc;
        all_names.push(n.name.clone());
        tcp_names.push(n.name.clone());
        clash_proxies.push(json!({
            "name": n.name,
            "type": "vless",
            "server": host,
            "port": n.port,
            "uuid": s.uuid,
            "network": "xhttp",
            "udp": true,
            "tls": true,
            "servername": sni,
            "alpn": ["h2"],
            "client-fingerprint": "chrome",
            "skip-cert-verify": false,
            "encryption": s.vless_encryption,
            "xhttp-opts": {
                "path": s.path,
                "host": sni,
                "mode": "auto"
            }
        }));
        let certificate_pin = fingerprints
            .as_ref()
            .map_or_else(String::new, |pins| format!("&pcs={}", pins.certificate));
        uris.push(format!(
            "vless://{}@{}:{}?encryption={}&security=tls&sni={}&alpn=h2&fp=chrome&type=xhttp&host={}&path={}&mode=auto{}#{}",
            s.uuid,
            format_url_host(host),
            n.port,
            pct(&s.vless_encryption),
            pct(sni),
            pct(sni),
            pct(&s.path),
            certificate_pin,
            pct(&n.name)
        ));
    }

    if config.nodes.anytls_tcp.enabled {
        let n = &config.nodes.anytls_tcp;
        let s = &secrets.anytls_tcp;
        all_names.push(n.name.clone());
        tcp_names.push(n.name.clone());
        singbox_names.push(n.name.clone());
        clash_proxies.push(json!({
            "name": n.name,
            "type": "anytls",
            "server": host,
            "port": n.port,
            "password": s.password,
            "sni": sni,
            "client-fingerprint": "chrome",
            "skip-cert-verify": false,
            "udp": true,
            "idle-session-check-interval": 30,
            "idle-session-timeout": 30,
            "min-idle-session": 0
        }));
        singbox_outbounds.push(json!({
            "type": "anytls",
            "tag": n.name,
            "server": host,
            "server_port": n.port,
            "password": s.password,
            "idle_session_check_interval": "30s",
            "idle_session_timeout": "30s",
            "min_idle_session": 5,
            "tls": {
                "enabled": true,
                "server_name": sni
            }
        }));
        if !ip_mode {
            uris.push(format!(
                "anytls://{}@{}:{}/?insecure=0&sni={}&fp=chrome#{}",
                pct(&s.password),
                format_url_host(host),
                n.port,
                pct(sni),
                pct(&n.name)
            ));
        }
    }

    if config.nodes.hysteria2_hop.enabled {
        let n = &config.nodes.hysteria2_hop;
        let s = &secrets.hysteria2_hop;
        let hop = config.parse_hop_range()?;
        all_names.push(n.name.clone());
        singbox_names.push(n.name.clone());

        let mut clash_hy = json!({
            "name": n.name,
            "type": "hysteria2",
            "server": host,
            "port": n.port,
            "password": s.password,
            "up": format!("{} Mbps", n.up_mbps),
            "down": format!("{} Mbps", n.down_mbps),
            "sni": sni,
            "alpn": ["h3"],
            "skip-cert-verify": false
        });
        if let Some((start, end)) = hop {
            clash_hy["ports"] = json!(format!("{start}-{end}"));
            clash_hy["hop-interval"] = json!(n.hop_interval_sec);
        }
        if n.obfs_salamander {
            clash_hy["obfs"] = json!("salamander");
            clash_hy["obfs-password"] = json!(s.obfs_password);
        }
        clash_proxies.push(clash_hy);

        let mut sb_hy = json!({
            "type": "hysteria2",
            "tag": n.name,
            "server": host,
            "password": s.password,
            "up_mbps": n.up_mbps,
            "down_mbps": n.down_mbps,
            "tls": {
                "enabled": true,
                "server_name": sni,
                "alpn": ["h3"]
            }
        });
        if let Some((start, end)) = hop {
            sb_hy["server_ports"] = json!([format!("{start}:{end}")]);
            sb_hy["hop_interval"] = json!(format!("{}s", n.hop_interval_sec));
        } else {
            sb_hy["server_port"] = json!(n.port);
        }
        if n.obfs_salamander {
            sb_hy["obfs"] = json!({
                "type": "salamander",
                "password": s.obfs_password
            });
        }
        singbox_outbounds.push(sb_hy);

        let mut query = Vec::new();
        if let Some((start, end)) = hop {
            query.push(format!("mport={start}-{end}"));
        }
        if n.obfs_salamander {
            query.push("obfs=salamander".into());
            query.push(format!("obfs-password={}", pct(&s.obfs_password)));
        }
        query.push(format!("sni={}", pct(sni)));
        query.push(format!("insecure={}", u8::from(ip_mode)));
        if let Some(pins) = &fingerprints {
            query.push(format!("pinSHA256={}", pins.certificate));
        }
        uris.push(format!(
            "hysteria2://{}@{}:{}/?{}#{}",
            pct(&s.password),
            format_url_host(host),
            n.port,
            query.join("&"),
            pct(&n.name)
        ));
    }

    if config.nodes.tuic_bbr.enabled {
        let n = &config.nodes.tuic_bbr;
        let s = &secrets.tuic_bbr;
        all_names.push(n.name.clone());
        singbox_names.push(n.name.clone());
        clash_proxies.push(json!({
            "name": n.name,
            "type": "tuic",
            "server": host,
            "port": n.port,
            "uuid": s.uuid,
            "password": s.password,
            "sni": sni,
            "alpn": ["h3"],
            "congestion-controller": "bbr",
            "udp-relay-mode": "native",
            "reduce-rtt": true,
            "heartbeat-interval": 10000,
            "skip-cert-verify": false,
            "disable-sni": false
        }));
        singbox_outbounds.push(json!({
            "type": "tuic",
            "tag": n.name,
            "server": host,
            "server_port": n.port,
            "uuid": s.uuid,
            "password": s.password,
            "congestion_control": "bbr",
            "udp_relay_mode": "native",
            "zero_rtt_handshake": true,
            "heartbeat": "10s",
            "tls": {
                "enabled": true,
                "server_name": sni,
                "alpn": ["h3"]
            }
        }));
        if !ip_mode {
            uris.push(format!(
                "tuic://{}:{}@{}:{}?congestion_control=bbr&udp_relay_mode=native&alpn=h3&insecure=0&sni={}#{}",
                pct(&s.uuid),
                pct(&s.password),
                format_url_host(host),
                n.port,
                pct(sni),
                pct(&n.name)
            ));
        }
    }

    if let Some(pins) = &fingerprints {
        for proxy in &mut clash_proxies {
            if proxy.get("skip-cert-verify").is_some() {
                proxy["fingerprint"] = json!(pins.certificate);
            }
        }
        for outbound in &mut singbox_outbounds {
            outbound["tls"]["certificate_public_key_sha256"] = json!([pins.public_key]);
        }
    }

    let clash_yaml =
        render_clash_from_template(root, config, &clash_proxies, &all_names, &tcp_names, None)?;
    let sing_box_json = (!singbox_outbounds.is_empty())
        .then(|| {
            render_singbox_from_template(root, config, &singbox_outbounds, &singbox_names, None)
        })
        .transpose()?;
    finalize_bundle(uris, clash_yaml, sing_box_json, all_names, singbox_names)
}

pub fn compile_argo_clients(
    root: &Path,
    config: &Config,
    secrets: &Secrets,
) -> Result<ClientBundle, CompileError> {
    let preferred = load_argo_preferred_entries(root, config);
    let tunnel = config.argo.tunnel_domain.trim();
    let sub_domain = config.argo.sub_domain.trim();

    let mut clash_proxies = Vec::new();
    let mut singbox_outbounds = Vec::new();
    let mut uris = Vec::new();
    let mut all_names = Vec::new();

    // Preferred-IP expanded nodes first (CC IP), then actual tunnel domain fallback.
    let mut targets: Vec<(String, String)> = preferred
        .into_iter()
        .map(|entry| {
            let prefix = match entry.country {
                Some(cc) => format!("{cc} {}", entry.ip),
                None => format!("CF {}", entry.ip),
            };
            (entry.ip, prefix)
        })
        .collect();
    targets.push((tunnel.to_owned(), tunnel.to_owned()));

    let vless_count = config
        .argo
        .ws_inbounds
        .iter()
        .filter(|ws| ws.protocol == WsProtocol::Vless)
        .count();
    let vmess_count = config
        .argo
        .ws_inbounds
        .iter()
        .filter(|ws| ws.protocol == WsProtocol::Vmess)
        .count();

    for (server_addr, prefix) in &targets {
        for ws in &config.argo.ws_inbounds {
            let Some(sec) = secrets.argo_ws.get(&ws.id) else {
                continue;
            };
            let (base_proto, count) = match ws.protocol {
                WsProtocol::Vless => ("vless-ws-tls", vless_count),
                WsProtocol::Vmess => ("vmess-ws-tls", vmess_count),
            };
            let proto_tag = if count > 1 {
                format!("{base_proto}-{}", ws.id)
            } else {
                base_proto.to_owned()
            };
            let label = format!("{prefix} [{proto_tag}]");
            all_names.push(label.clone());
            let (clash, sb, uri) = render_argo_ws_node(
                ws.protocol,
                &label,
                server_addr,
                tunnel,
                &sec.uuid,
                &sec.path,
            );
            clash_proxies.push(clash);
            singbox_outbounds.push(sb);
            uris.push(uri);
        }
    }

    let argo_domains = Some((tunnel, sub_domain));
    let clash_yaml =
        render_clash_from_template(root, config, &clash_proxies, &all_names, &[], argo_domains)?;
    let sing_box_json = (!singbox_outbounds.is_empty())
        .then(|| {
            render_singbox_from_template(root, config, &singbox_outbounds, &all_names, argo_domains)
        })
        .transpose()?;
    finalize_bundle(
        uris,
        clash_yaml,
        sing_box_json,
        all_names.clone(),
        all_names,
    )
}

fn render_argo_ws_node(
    protocol: WsProtocol,
    label: &str,
    server: &str,
    tunnel: &str,
    uuid: &str,
    path: &str,
) -> (Value, Value, String) {
    let proto = match protocol {
        WsProtocol::Vless => "vless",
        WsProtocol::Vmess => "vmess",
    };
    let mut clash = json!({
        "name": label,
        "type": proto,
        "server": server,
        "port": 443,
        "uuid": uuid,
        "network": "ws",
        "udp": false,
        "tls": true,
        "servername": tunnel,
        "client-fingerprint": "chrome",
        "skip-cert-verify": false,
        "ws-opts": {
            "path": path,
            "headers": { "Host": tunnel }
        }
    });
    let mut sb = json!({
        "type": proto,
        "tag": label,
        "server": server,
        "server_port": 443,
        "uuid": uuid,
        "tls": {
            "enabled": true,
            "server_name": tunnel,
            "utls": { "enabled": true, "fingerprint": "chrome" }
        },
        "transport": {
            "type": "ws",
            "path": path,
            "headers": { "Host": tunnel }
        }
    });
    let uri = match protocol {
        WsProtocol::Vless => format!(
            "vless://{uuid}@{server}:443?encryption=none&security=tls&sni={}&fp=chrome&type=ws&host={}&path={}#{}",
            pct(tunnel),
            pct(tunnel),
            pct(path),
            pct(label)
        ),
        WsProtocol::Vmess => {
            clash["alterId"] = json!(0);
            clash["cipher"] = json!("auto");
            sb["security"] = json!("auto");
            sb["alter_id"] = json!(0);
            let payload = json!({
                "v": "2",
                "ps": label,
                "add": server,
                "port": "443",
                "id": uuid,
                "aid": "0",
                "scy": "auto",
                "net": "ws",
                "type": "none",
                "host": tunnel,
                "path": path,
                "tls": "tls",
                "sni": tunnel
            });
            format!(
                "vmess://{}",
                STANDARD.encode(serde_json::to_vec(&payload).unwrap())
            )
        }
    };
    (clash, sb, uri)
}

fn finalize_bundle(
    uris: Vec<String>,
    clash_yaml: String,
    sing_box_json: Option<String>,
    direct_node_names: Vec<String>,
    singbox_node_names: Vec<String>,
) -> Result<ClientBundle, CompileError> {
    let uri_txt = if uris.is_empty() {
        String::new()
    } else {
        format!("{}\n", uris.join("\n"))
    };
    let shadowrocket_txt = STANDARD.encode(uri_txt.as_bytes());
    Ok(ClientBundle {
        clash_yaml,
        sing_box_json,
        shadowrocket_txt,
        uri_txt,
        direct_node_names,
        singbox_node_names,
    })
}

fn dedup_argo_domains<'a>(tunnel: &'a str, sub: &'a str) -> Vec<&'a str> {
    let mut domains = Vec::with_capacity(2);
    for domain in [sub.trim(), tunnel.trim()] {
        if !domain.is_empty()
            && !domains
                .iter()
                .any(|existing: &&str| existing.eq_ignore_ascii_case(domain))
        {
            domains.push(domain);
        }
    }
    domains
}

fn render_clash_from_template(
    root: &Path,
    config: &Config,
    proxies: &[Value],
    all_names: &[String],
    tcp_names: &[String],
    argo_domains: Option<(&str, &str)>,
) -> Result<String, CompileError> {
    let mut doc = load_mihomo_template(root)?;
    let map = doc
        .as_mapping_mut()
        .ok_or_else(|| CompileError::Format("mihomo.yaml 必须是 mapping".into()))?;

    let probe = &config.latency_probe_url;
    let urltest = |name: &str, tolerance: u32, members: &[String]| {
        json!({
            "name": name,
            "type": "url-test",
            "url": probe,
            "interval": 300,
            "tolerance": tolerance,
            "proxies": members
        })
    };

    let mut groups = Vec::new();
    let mut selector_members = Vec::new();
    if argo_domains.is_some() {
        selector_members.push("Argo优选".to_owned());
        selector_members.extend(all_names.iter().cloned());
    } else {
        selector_members.extend(all_names.iter().cloned());
        if !tcp_names.is_empty() {
            selector_members.push("TCP优选".into());
        }
        selector_members.push("自动选择".into());
    }
    selector_members.push("DIRECT".into());
    groups.push(json!({
        "name": "代理",
        "type": "select",
        "url": probe,
        "interval": 300,
        "proxies": selector_members
    }));
    if argo_domains.is_some() {
        groups.push(urltest("Argo优选", 100, all_names));
    } else {
        if !tcp_names.is_empty() {
            groups.push(urltest("TCP优选", 50, tcp_names));
        }
        groups.push(urltest("自动选择", 50, all_names));
    }

    map.insert(
        serde_yaml::Value::String("proxies".into()),
        serde_yaml::to_value(proxies).unwrap(),
    );
    map.insert(
        serde_yaml::Value::String("proxy-groups".into()),
        serde_yaml::to_value(&groups).unwrap(),
    );

    // Ensure Fake-IP reject guard is always at the top of rules, and deduplicate.
    let existing_rules = map
        .get("rules")
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    let mut final_rules = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push_rule = |r: &str| {
        let norm = r.replace(' ', "").to_ascii_lowercase();
        if seen.insert(norm) {
            final_rules.push(serde_yaml::Value::String(r.to_owned()));
        }
    };

    if let Some((tunnel, sub)) = argo_domains {
        push_rule("NETWORK,udp,REJECT");
        for domain in dedup_argo_domains(tunnel, sub) {
            push_rule(&format!("DOMAIN,{domain},DIRECT"));
        }
    }
    push_rule("IP-CIDR,198.18.0.0/15,REJECT,no-resolve");
    for item in existing_rules {
        if let Some(s) = item.as_str() {
            push_rule(s);
        }
    }
    map.insert(
        serde_yaml::Value::String("rules".into()),
        serde_yaml::Value::Sequence(final_rules),
    );

    if let Some((tunnel, sub)) = argo_domains
        && let Some(dns) = map.get_mut("dns").and_then(|v| v.as_mapping_mut())
        && let Some(policy) = dns
            .get_mut("nameserver-policy")
            .and_then(|v| v.as_mapping_mut())
    {
        let domains = dedup_argo_domains(tunnel, sub);
        if !domains.is_empty() {
            policy.insert(
                serde_yaml::Value::String(domains.join(",")),
                serde_yaml::to_value(vec!["https://1.12.12.12/dns-query"]).unwrap(),
            );
        }
    }

    serde_yaml::to_string(&doc).map_err(|e| CompileError::Format(e.to_string()))
}

fn render_singbox_from_template(
    root: &Path,
    config: &Config,
    node_outbounds: &[Value],
    node_tags: &[String],
    argo_domains: Option<(&str, &str)>,
) -> Result<String, CompileError> {
    let mut doc = load_singbox_template(root)?;
    let (auto_tag, tolerance) = if argo_domains.is_some() {
        ("Argo优选", 100)
    } else {
        ("自动选择", 50)
    };
    let mut sel = if argo_domains.is_some() {
        let mut s = vec![auto_tag.to_owned()];
        s.extend(node_tags.iter().cloned());
        s
    } else {
        let mut s = node_tags.to_vec();
        s.push(auto_tag.to_owned());
        s
    };
    sel.push("DIRECT".into());

    let mut outbounds = vec![
        json!({
            "type": "selector",
            "tag": "代理",
            "outbounds": sel,
            "default": auto_tag
        }),
        json!({
            "type": "urltest",
            "tag": auto_tag,
            "outbounds": node_tags,
            "url": &config.latency_probe_url,
            "interval": "5m",
            "tolerance": tolerance
        }),
    ];
    outbounds.extend(node_outbounds.iter().cloned());
    outbounds.push(json!({ "type": "direct", "tag": "DIRECT" }));
    doc["outbounds"] = Value::Array(outbounds);

    if let Some((tunnel, sub)) = argo_domains {
        let domains = dedup_argo_domains(tunnel, sub);
        let mut prefix_rules = vec![json!({ "protocol": "dns", "action": "hijack-dns" })];
        if !domains.is_empty() {
            prefix_rules.push(json!({ "domain": domains, "outbound": "DIRECT" }));
        }
        prefix_rules.push(json!({ "network": "udp", "action": "reject" }));
        if let Some(rules) = doc["route"]["rules"].as_array() {
            for r in rules {
                if r.get("protocol").and_then(Value::as_str) == Some("dns") {
                    continue;
                }
                prefix_rules.push(r.clone());
            }
        }
        doc["route"]["rules"] = Value::Array(prefix_rules);
    }

    serde_json::to_string_pretty(&doc).map_err(|e| CompileError::Format(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::super::compile_all;
    use super::*;
    use crate::config::{ArgoWsInbound, EngineKind, WsProtocol};

    fn sample_config() -> Config {
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.argo.enabled = true;
        cfg.argo.tunnel_domain = "argo.example.com".into();
        cfg.argo.sub_domain = "sub.example.com".into();
        cfg.argo.ws_inbounds = vec![ArgoWsInbound {
            id: "ws-vless".into(),
            name: "Argo VLESS".into(),
            protocol: WsProtocol::Vless,
            engine: EngineKind::Xray,
            listen: "127.0.0.1".into(),
            port: 23382,
            tls: false,
        }];
        cfg
    }

    #[test]
    fn compiles_four_clean_subscriptions_with_fakeip_guard_and_singbox_filtering() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = sample_config();
        let sec = crate::test_secrets::fixture(&cfg);
        let compiled = compile_all(dir.path(), &cfg, &sec).unwrap();

        let clash: serde_yaml::Value = serde_yaml::from_str(&compiled.clients.clash_yaml).unwrap();
        assert_eq!(clash["proxies"].as_sequence().unwrap().len(), 5);
        for proxy in &clash["proxies"].as_sequence().unwrap()[1..] {
            assert_eq!(proxy["skip-cert-verify"].as_bool(), Some(false));
            assert!(proxy.get("fingerprint").is_none());
        }
        assert_eq!(
            clash["rules"].as_sequence().unwrap()[0].as_str(),
            Some("IP-CIDR,198.18.0.0/15,REJECT,no-resolve")
        );
        assert_eq!(clash["tun"]["auto-detect-interface"].as_bool(), Some(false));

        let sb: Value =
            serde_json::from_str(compiled.clients.sing_box_json.as_deref().unwrap()).unwrap();
        let outbounds = sb["outbounds"].as_array().unwrap();
        // selector + urltest + 3 compatible nodes (AnyTLS, Hy2, TUIC) + DIRECT
        assert_eq!(outbounds.len(), 6);
        assert_eq!(compiled.clients.singbox_node_names.len(), 3);
        assert_eq!(compiled.clients.uri_txt.lines().count(), 5);
        assert!(compiled.argo_clients.is_some());
    }

    #[test]
    fn ip_mode_pins_tls_certificates_in_supported_formats() {
        const CERT_PIN: &str = "b7c112a61fb4bdd8a62f57570e18a947404370395e4649a71f404c14063f626d";
        const PUBLIC_KEY_PIN: &str = "VDceoxJtdji1+mV50mQWwyLhpqWo7Rs+yNajUzp1I/Y=";
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        let sec = crate::test_secrets::fixture(&cfg);
        let path = PathBuf::from(cert_paths(dir.path(), &cfg).fullchain);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            include_bytes!("../../tests/support/ip-mode-cert.txt"),
        )
        .unwrap();

        let bundle = compile_direct_clients(dir.path(), &cfg, &sec).unwrap();
        let clash: serde_yaml::Value = serde_yaml::from_str(&bundle.clash_yaml).unwrap();
        let proxies = clash["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 5);
        assert!(proxies[0].get("fingerprint").is_none());
        for proxy in &proxies[1..] {
            assert_eq!(proxy["skip-cert-verify"].as_bool(), Some(false));
            assert_eq!(proxy["fingerprint"].as_str(), Some(CERT_PIN));
        }

        let sb: Value = serde_json::from_str(bundle.sing_box_json.as_deref().unwrap()).unwrap();
        let tls = sb["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|outbound| outbound.get("tls"))
            .collect::<Vec<_>>();
        assert_eq!(tls.len(), 3);
        for config in tls {
            assert_ne!(config["insecure"], true);
            assert_eq!(
                config["certificate_public_key_sha256"],
                json!([PUBLIC_KEY_PIN])
            );
        }

        assert!(bundle.uri_txt.contains(&format!("&pcs={CERT_PIN}#")));
        assert!(bundle.uri_txt.contains(&format!("&pinSHA256={CERT_PIN}#")));
        assert!(!bundle.uri_txt.contains("allowInsecure"));
        assert!(!bundle.uri_txt.contains("anytls://"));
        assert!(!bundle.uri_txt.contains("tuic://"));
    }

    #[test]
    fn ip_mode_requires_a_certificate_only_when_a_tls_node_is_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        let sec = crate::test_secrets::fixture(&cfg);
        let compile = |cfg: &Config| compile_direct_clients(dir.path(), cfg, &sec);
        assert!(matches!(
            compile(&cfg),
            Err(CompileError::TlsCertificate { .. })
        ));

        let path = PathBuf::from(cert_paths(dir.path(), &cfg).fullchain);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "invalid PEM").unwrap();
        assert!(matches!(
            compile(&cfg),
            Err(CompileError::TlsCertificate { .. })
        ));

        cfg.nodes.vless_xhttp_pqc.enabled = false;
        cfg.nodes.anytls_tcp.enabled = false;
        cfg.nodes.hysteria2_hop.enabled = false;
        cfg.nodes.tuic_bbr.enabled = false;
        assert_eq!(compile(&cfg).unwrap().uri_txt.lines().count(), 1);
    }

    #[test]
    fn argo_preferred_ips_expand_dynamically_with_udp_reject() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = sample_config();
        let sec = crate::test_secrets::fixture(&cfg);
        let addresses: Vec<_> = (1..=40).rev().map(|i| format!("104.16.0.{i}")).collect();
        std::fs::create_dir_all(dir.path().join("etc/vps-sub-meter")).unwrap();
        std::fs::write(
            dir.path().join("etc/vps-sub-meter/argo-ips.txt"),
            format!(
                "\u{feff}{}\r\n{}\t{}，{},{} # 1.1.1.1\r\n# 1.0.0.1\n{} 127.0.0.1 invalid\n",
                addresses[0],
                addresses[1],
                addresses[2],
                addresses[3],
                addresses[4],
                addresses.join(" ")
            ),
        )
        .unwrap();

        let argo = compile_argo_clients(dir.path(), &cfg, &sec).unwrap();
        let clash: serde_yaml::Value = serde_yaml::from_str(&argo.clash_yaml).unwrap();
        let proxies = clash["proxies"].as_sequence().unwrap();
        let servers: Vec<_> = proxies
            .iter()
            .map(|p| p["server"].as_str().unwrap())
            .collect();
        let mut expected: Vec<_> = addresses.iter().map(String::as_str).collect();
        expected.push(cfg.argo.tunnel_domain.as_str());
        assert_eq!(servers, expected);
        assert_eq!(argo.uri_txt.lines().count(), expected.len());
        let sing_box: Value = serde_json::from_str(argo.sing_box_json.as_deref().unwrap()).unwrap();
        let outbound_servers: Vec<_> = sing_box["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|outbound| outbound["server"].as_str())
            .collect();
        assert_eq!(outbound_servers, expected);
        assert_eq!(
            clash["rules"].as_sequence().unwrap()[0].as_str(),
            Some("NETWORK,udp,REJECT")
        );

        cfg.argo.preferred_ips = Some(addresses.iter().map(|ip| ip.parse().unwrap()).collect());
        cfg.validate().unwrap();
        assert_eq!(load_argo_preferred_ips(dir.path(), &cfg), addresses);
    }

    #[test]
    fn argo_preferred_ips_parse_country_codes_and_name_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = sample_config();
        let sec = crate::test_secrets::fixture(&cfg);
        std::fs::create_dir_all(dir.path().join("etc/vps-sub-meter")).unwrap();
        std::fs::write(
            dir.path().join("etc/vps-sub-meter/argo-ips.txt"),
            "# comment\n104.16.0.1#HK\n104.16.0.2 US\n104.16.0.3:443#jp-cf\n104.16.0.4\n104.16.0.1#SG\n",
        )
        .unwrap();

        let entries = load_argo_preferred_entries(dir.path(), &cfg);
        assert_eq!(
            entries,
            vec![
                ArgoPreferredEntry {
                    ip: "104.16.0.1".into(),
                    country: Some("HK".into())
                },
                ArgoPreferredEntry {
                    ip: "104.16.0.2".into(),
                    country: Some("US".into())
                },
                ArgoPreferredEntry {
                    ip: "104.16.0.3".into(),
                    country: Some("JP".into())
                },
                ArgoPreferredEntry {
                    ip: "104.16.0.4".into(),
                    country: None
                },
            ]
        );

        let argo = compile_argo_clients(dir.path(), &cfg, &sec).unwrap();
        assert_eq!(
            argo.direct_node_names,
            vec![
                "HK 104.16.0.1 [vless-ws-tls]",
                "US 104.16.0.2 [vless-ws-tls]",
                "JP 104.16.0.3 [vless-ws-tls]",
                "CF 104.16.0.4 [vless-ws-tls]",
                "argo.example.com [vless-ws-tls]",
            ]
        );
    }

    #[test]
    fn argo_same_sub_and_tunnel_domain_deduplicates_dns_policy_and_singbox_rules() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = sample_config();
        cfg.argo.tunnel_domain = "argo.example.com".into();
        cfg.argo.sub_domain = "argo.example.com".into();
        let sec = crate::test_secrets::fixture(&cfg);

        let argo = compile_argo_clients(dir.path(), &cfg, &sec).unwrap();
        let clash: serde_yaml::Value = serde_yaml::from_str(&argo.clash_yaml).unwrap();
        let policy = clash["dns"]["nameserver-policy"].as_mapping().unwrap();
        assert!(policy.contains_key(serde_yaml::Value::String("argo.example.com".into())));
        assert!(!policy.contains_key(serde_yaml::Value::String(
            "argo.example.com,argo.example.com".into()
        )));

        let sb: Value = serde_json::from_str(argo.sing_box_json.as_deref().unwrap()).unwrap();
        let direct_rule = sb["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r.get("outbound").and_then(Value::as_str) == Some("DIRECT"))
            .unwrap();
        assert_eq!(direct_rule["domain"], json!(["argo.example.com"]));
    }
}
