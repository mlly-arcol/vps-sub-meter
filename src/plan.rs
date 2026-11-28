//! Sanitized deployment plan derivation from `Config` and local host state.
//! Separates template/config reading (`source_root`) from target runtime paths
//! (`target_root`) and exposes one structured contract for CLI, Bash menu, and web panel.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::path::Path;

use crate::apply::{self, collect_firewall_ports};
use crate::config::{Config, ConfigError, Transport};
use crate::render;
use crate::secrets::Secrets;
use crate::store::{self, SINGBOX_CONFIG_REL, XRAY_CONFIG_REL};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortProbeStatus {
    Free,
    OwnedByProject,
    OccupiedExternal,
    NotProbed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredCorePlan {
    pub name: String,
    pub enabled: bool,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedListener {
    pub transport: Transport,
    pub bind: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_port: Option<u16>,
    pub purpose: String,
    pub owner: String,
    pub sni_shared: bool,
    pub probe_status: PortProbeStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedArtifact {
    pub kind: String,
    pub path: String,
    pub action: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedService {
    pub unit: String,
    pub action: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentPlan {
    pub mode: String,
    pub tls_sni: String,
    pub cert_source: String,
    pub source_root: String,
    pub target_root: String,
    pub base_revision: String,
    pub required_cores: Vec<RequiredCorePlan>,
    pub listeners: Vec<PlannedListener>,
    pub artifacts: Vec<PlannedArtifact>,
    pub services: Vec<PlannedService>,
    pub firewall_ports: Vec<String>,
    pub expected_resident_processes: Vec<String>,
}

pub fn build_plan(
    source_root: &Path,
    target_root: &Path,
    config: &Config,
    probe_ports: bool,
) -> Result<DeploymentPlan, ConfigError> {
    config.validate()?;
    let base_revision = store::config_revision(source_root).unwrap_or_default();
    let existing_cfg = Config::load(source_root).ok();
    let existing_listeners = existing_cfg
        .as_ref()
        .and_then(|c| c.enabled_listeners().ok())
        .unwrap_or_default();

    let mode = if config.is_ip_mode() {
        "ip"
    } else if config.xray_fronts_443() {
        "https-shared"
    } else {
        "https"
    };
    let cert_source = if config.is_ip_mode() {
        "self-signed-ip"
    } else {
        "managed-acme"
    };

    let xray_enabled = config.any_xray_enabled();
    let sb_enabled = config.any_singbox_enabled();
    let argo_enabled = config.argo.enabled;

    let mut xray_reasons = Vec::new();
    if config.nodes.vless_reality_pqc.enabled {
        xray_reasons.push("vless_reality_pqc".to_owned());
    }
    if config.nodes.vless_xhttp_pqc.enabled {
        xray_reasons.push("vless_xhttp_pqc".to_owned());
    }
    if argo_enabled
        && config
            .argo
            .ws_inbounds
            .iter()
            .any(|w| w.engine == crate::config::EngineKind::Xray)
    {
        xray_reasons.push("argo.ws_inbounds".to_owned());
    }

    let mut sb_reasons = Vec::new();
    if config.nodes.anytls_tcp.enabled {
        sb_reasons.push("anytls_tcp".to_owned());
    }
    if config.nodes.hysteria2_hop.enabled {
        sb_reasons.push("hysteria2_hop".to_owned());
    }
    if config.nodes.tuic_bbr.enabled {
        sb_reasons.push("tuic_bbr".to_owned());
    }
    if argo_enabled
        && config
            .argo
            .ws_inbounds
            .iter()
            .any(|w| w.engine == crate::config::EngineKind::SingBox)
    {
        sb_reasons.push("argo.ws_inbounds".to_owned());
    }

    let required_cores = vec![
        RequiredCorePlan {
            name: "xray".into(),
            enabled: xray_enabled,
            reasons: xray_reasons,
        },
        RequiredCorePlan {
            name: "sing-box".into(),
            enabled: sb_enabled,
            reasons: sb_reasons,
        },
        RequiredCorePlan {
            name: "cloudflared".into(),
            enabled: argo_enabled,
            reasons: if argo_enabled {
                vec!["argo.enabled".into()]
            } else {
                Vec::new()
            },
        },
    ];

    let specs = config.enabled_listeners()?;
    let listeners = specs
        .into_iter()
        .map(|l| {
            let probe_status = if !probe_ports || l.end_port.is_some() {
                PortProbeStatus::NotProbed
            } else {
                let is_owned_existing = existing_listeners.iter().any(|old| {
                    old.end_port.is_none() && old.transport == l.transport && old.port == l.port
                });
                let bind_ok = probe_bind(&l.bind, l.port, l.transport);
                if bind_ok {
                    PortProbeStatus::Free
                } else if is_owned_existing {
                    PortProbeStatus::OwnedByProject
                } else {
                    PortProbeStatus::OccupiedExternal
                }
            };
            PlannedListener {
                transport: l.transport,
                bind: l.bind,
                port: l.port,
                end_port: l.end_port,
                purpose: l.purpose,
                owner: l.owner,
                sni_shared: l.sni_shared,
                probe_status,
            }
        })
        .collect();

    let artifacts =
        compute_planned_artifacts(source_root, target_root, config, existing_cfg.as_ref());

    let mut services = Vec::new();
    let vsm_action = if existing_cfg.is_none() {
        ("start", "首次部署启用订阅服务")
    } else if existing_cfg.as_ref().is_some_and(|old| {
        old.server != config.server
            || old.domain != config.domain
            || old.argo.enabled != config.argo.enabled
            || old.argo.loopback_sub_port != config.argo.loopback_sub_port
            || old.xray_fronts_443() != config.xray_fronts_443()
    }) {
        ("restart", "订阅监听或 TLS 模式发生变化")
    } else {
        ("keep", "订阅服务监听配置未变")
    };
    services.push(PlannedService {
        unit: "vps-sub-meter.service".into(),
        action: vsm_action.0.into(),
        reason: vsm_action.1.into(),
    });

    services.push(PlannedService {
        unit: "vps-sub-meter-xray.service".into(),
        action: if xray_enabled {
            if artifacts
                .iter()
                .any(|a| a.kind == "xray_config" && a.action != "unchanged")
                || existing_cfg.as_ref().is_none_or(|c| !c.any_xray_enabled())
            {
                "restart"
            } else {
                "keep"
            }
        } else {
            "stop_disable"
        }
        .into(),
        reason: if xray_enabled {
            "Xray 入站已启用"
        } else {
            "未启用 Xray 协议"
        }
        .into(),
    });

    services.push(PlannedService {
        unit: "vps-sub-meter-singbox.service".into(),
        action: if sb_enabled {
            if artifacts
                .iter()
                .any(|a| a.kind == "singbox_config" && a.action != "unchanged")
                || existing_cfg
                    .as_ref()
                    .is_none_or(|c| !c.any_singbox_enabled())
            {
                "restart"
            } else {
                "keep"
            }
        } else {
            "stop_disable"
        }
        .into(),
        reason: if sb_enabled {
            "sing-box 入站已启用"
        } else {
            "未启用 sing-box 协议"
        }
        .into(),
    });

    services.push(PlannedService {
        unit: "vps-sub-meter-cert-renew.timer".into(),
        action: if !config.is_ip_mode() {
            "start"
        } else {
            "stop_disable"
        }
        .into(),
        reason: if !config.is_ip_mode() {
            "域名模式需自动续期证书"
        } else {
            "IP 模式无需 ACME 自动续期"
        }
        .into(),
    });

    let mut expected_resident_processes = vec!["vps-sub-meter".to_owned()];
    if xray_enabled {
        expected_resident_processes.push("xray".to_owned());
    }
    if sb_enabled {
        expected_resident_processes.push("sing-box".to_owned());
    }
    if argo_enabled {
        expected_resident_processes.push("cloudflared".to_owned());
    }

    Ok(DeploymentPlan {
        mode: mode.into(),
        tls_sni: config.tls_sni().into(),
        cert_source: cert_source.into(),
        source_root: source_root.display().to_string(),
        target_root: target_root.display().to_string(),
        base_revision,
        required_cores,
        listeners,
        artifacts,
        services,
        firewall_ports: collect_firewall_ports(config),
        expected_resident_processes,
    })
}

fn target_display(target_root: &Path, rel: &str) -> String {
    if target_root == Path::new("/") {
        format!("/{}", rel.trim_start_matches('/'))
    } else {
        target_root.join(rel).display().to_string()
    }
}

fn compute_planned_artifacts(
    source_root: &Path,
    target_root: &Path,
    config: &Config,
    existing_cfg: Option<&Config>,
) -> Vec<PlannedArtifact> {
    let mut artifacts = Vec::new();
    let secrets = Secrets::load_or_default(source_root).unwrap_or_default();
    let certs = render::cert_paths_for_target(target_root, config);

    let xray_doc = render::server::compile_xray_server(config, &secrets, &certs)
        .ok()
        .flatten();
    let prev_xray = store::read_to_string_no_follow(&source_root.join(XRAY_CONFIG_REL)).ok();
    let xray_action = match (&xray_doc, &prev_xray) {
        (Some(next), Some(prev)) if next == prev => "unchanged",
        (Some(_), Some(_)) => "update",
        (Some(_), None) => "create",
        (None, Some(_)) => "remove",
        (None, None) => "unchanged",
    };
    artifacts.push(PlannedArtifact {
        kind: "xray_config".into(),
        path: target_display(target_root, XRAY_CONFIG_REL),
        action: xray_action.into(),
        reason: if xray_doc.is_some() {
            "Xray 服务端入站与路由配置"
        } else {
            "Xray 未启用"
        }
        .into(),
    });

    let sb_doc = render::server::compile_singbox_server(config, &secrets, &certs)
        .ok()
        .flatten();
    let prev_sb = store::read_to_string_no_follow(&source_root.join(SINGBOX_CONFIG_REL)).ok();
    let sb_action = match (&sb_doc, &prev_sb) {
        (Some(next), Some(prev)) if next == prev => "unchanged",
        (Some(_), Some(_)) => "update",
        (Some(_), None) => "create",
        (None, Some(_)) => "remove",
        (None, None) => "unchanged",
    };
    artifacts.push(PlannedArtifact {
        kind: "singbox_config".into(),
        path: target_display(target_root, SINGBOX_CONFIG_REL),
        action: sb_action.into(),
        reason: if sb_doc.is_some() {
            "sing-box 服务端入站配置"
        } else {
            "sing-box 未启用"
        }
        .into(),
    });

    let current_meta = store::current_generation(source_root).ok().flatten();
    let bundle_changed = apply::has_pending_changes(source_root, config, current_meta.as_ref());
    artifacts.push(PlannedArtifact {
        kind: "client_generation".into(),
        path: target_display(target_root, "var/lib/vps-sub-meter/current.json"),
        action: if current_meta.is_none() {
            "create"
        } else if bundle_changed {
            "update"
        } else {
            "unchanged"
        }
        .into(),
        reason: "客户端多格式订阅批次".into(),
    });

    let old_hop = existing_cfg.and_then(|c| {
        c.nodes.hysteria2_hop.enabled.then(|| {
            (
                c.interface.clone(),
                c.parse_hop_range().ok().flatten(),
                c.nodes.hysteria2_hop.port,
            )
        })
    });
    let new_hop = config.nodes.hysteria2_hop.enabled.then(|| {
        (
            config.interface.clone(),
            config.parse_hop_range().ok().flatten(),
            config.nodes.hysteria2_hop.port,
        )
    });
    let hy2_action = match (&old_hop, &new_hop) {
        (None, None) => "unchanged",
        (Some(a), Some(b)) if a == b => "unchanged",
        (_, Some((_, Some(_), _))) => {
            if old_hop.is_some() {
                "update"
            } else {
                "create"
            }
        }
        (_, _) => "remove",
    };
    artifacts.push(PlannedArtifact {
        kind: "hy2_nft_rules".into(),
        path: "inet vps_sub_meter_hy2".into(),
        action: hy2_action.into(),
        reason: "Hysteria2 UDP 跳跃端口 nftables 规则".into(),
    });

    artifacts
}

fn probe_bind(bind: &str, port: u16, transport: Transport) -> bool {
    let ip: IpAddr = bind
        .trim()
        .parse()
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    match transport {
        Transport::Tcp => TcpListener::bind((ip, port)).is_ok(),
        Transport::Udp => UdpSocket::bind((ip, port)).is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::Secrets;

    #[test]
    fn plan_separates_source_and_target_roots_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.nodes.vless_reality_pqc.enabled = false;
        cfg.nodes.vless_xhttp_pqc.enabled = false;
        let mut sec = Secrets::default();
        sec.ensure_populated(&cfg, None).unwrap();
        sec.save(dir.path()).unwrap();

        let plan = build_plan(dir.path(), Path::new("/"), &cfg, false).unwrap();
        assert_eq!(plan.mode, "https");
        assert_eq!(plan.base_revision, "");
        assert_eq!(
            plan.expected_resident_processes,
            vec!["vps-sub-meter", "sing-box"]
        );
        assert!(
            plan.artifacts
                .iter()
                .any(|a| a.path == "/etc/vps-sub-meter/sing-box/config.json")
        );

        // Sanitized JSON must never contain secrets.
        let serialized = serde_json::to_string(&plan).unwrap();
        assert!(!serialized.contains(sec.primary_token().unwrap()));
        assert!(!serialized.contains(&sec.anytls_tcp.password));
        assert!(!serialized.contains(&sec.tuic_bbr.password));
    }
}
