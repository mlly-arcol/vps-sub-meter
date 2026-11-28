//! Pure dual-core server and multi-format client subscription compiler.

pub mod client;
pub mod server;

use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::secrets::Secrets;

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("配置校验失败: {0}")]
    Config(#[from] crate::config::ConfigError),
    #[error("读取模板文件失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("模板格式错误: {0}")]
    Format(String),
    #[error("无法为 IP 模式固定 TLS 证书 {path}: {reason}")]
    TlsCertificate { path: String, reason: String },
}

#[derive(Clone, Debug)]
pub struct ClientBundle {
    pub clash_yaml: String,
    pub sing_box_json: Option<String>,
    pub shadowrocket_txt: String,
    pub uri_txt: String,
    pub direct_node_names: Vec<String>,
    pub singbox_node_names: Vec<String>,
}

pub struct ArtifactFormat {
    pub id: &'static str,
    pub label: &'static str,
    pub filename: &'static str,
    pub mime: &'static str,
    pub attachment: Option<&'static str>,
    pub qr_route: &'static str,
    pub panel_qr: bool,
    content: fn(&ClientBundle) -> Option<&str>,
}

pub static ARTIFACT_FORMATS: &[ArtifactFormat] = &[
    ArtifactFormat {
        id: "clash",
        label: "Clash/Mihomo",
        filename: "clash.yaml",
        mime: "text/yaml; charset=utf-8",
        attachment: Some("vsm-clash.yaml"),
        qr_route: "qr/clash.svg",
        panel_qr: true,
        content: |bundle| Some(&bundle.clash_yaml),
    },
    ArtifactFormat {
        id: "sing_box",
        label: "sing-box",
        filename: "sing-box.json",
        mime: "application/json; charset=utf-8",
        attachment: Some("sing-box.json"),
        qr_route: "qr/sing-box.svg",
        panel_qr: true,
        content: |bundle| bundle.sing_box_json.as_deref(),
    },
    ArtifactFormat {
        id: "shadowrocket",
        label: "Shadowrocket",
        filename: "shadowrocket.txt",
        mime: "text/plain; charset=utf-8",
        attachment: Some("shadowrocket.txt"),
        qr_route: "qr/shadowrocket.svg",
        panel_qr: true,
        content: |bundle| Some(&bundle.shadowrocket_txt),
    },
    ArtifactFormat {
        id: "uri",
        label: "URI",
        filename: "uri.txt",
        mime: "text/plain; charset=utf-8",
        attachment: None,
        qr_route: "qr/uri.svg",
        panel_qr: false,
        content: |bundle| Some(&bundle.uri_txt),
    },
    #[cfg(test)]
    ArtifactFormat {
        id: "fixture",
        label: "Fixture",
        filename: "fixture.txt",
        mime: "text/plain; charset=utf-8",
        attachment: None,
        qr_route: "qr/fixture.svg",
        panel_qr: false,
        content: |_| Some("fixture content"),
    },
];

impl ArtifactFormat {
    pub fn is_published(&self, generation: &crate::store::GenerationMeta, argo: bool) -> bool {
        match (self.id, argo) {
            ("sing_box", false) => !generation.singbox_nodes.is_empty(),
            ("sing_box", true) => generation
                .argo_files
                .iter()
                .any(|file| file == self.filename),
            ("clash" | "shadowrocket" | "uri", _) => true,
            (_, true) => generation
                .argo_files
                .iter()
                .any(|file| file == self.filename),
            (_, false) => generation.files.iter().any(|file| file == self.filename),
        }
    }

    pub fn url(&self, base: &str) -> String {
        format!("{base}/{}", self.filename)
    }

    pub fn qr_payload(&self, url: &str, profile: &str, client_import: bool) -> String {
        use crate::config::pct;
        use base64::{Engine, engine::general_purpose::STANDARD};

        match self.id {
            "sing_box" => format!(
                "sing-box://import-remote-profile?url={}#{}",
                pct(url),
                pct(profile)
            ),
            "shadowrocket" if client_import => {
                format!("sub://{}#{}", STANDARD.encode(url.as_bytes()), pct(profile))
            }
            _ => url.to_owned(),
        }
    }
}

impl ClientBundle {
    pub fn artifacts(&self) -> impl Iterator<Item = (&'static ArtifactFormat, &str)> {
        ARTIFACT_FORMATS
            .iter()
            .filter_map(|format| (format.content)(self).map(|body| (format, body)))
    }
}

#[derive(Clone, Debug)]
pub struct CompiledDeployment {
    pub xray_server: Option<String>,
    pub singbox_server: Option<String>,
    pub clients: ClientBundle,
    pub argo_clients: Option<ClientBundle>,
}

#[derive(Clone, Debug)]
pub struct CertPaths {
    pub fullchain: String,
    pub privkey: String,
}

pub fn cert_paths(root: &Path, config: &Config) -> CertPaths {
    cert_paths_for_target(root, config)
}

pub fn cert_paths_for_target(target_root: &Path, config: &Config) -> CertPaths {
    let base = if target_root == Path::new("/") {
        PathBuf::from("/var/lib/vps-sub-meter/certificates")
    } else {
        target_root.join("var/lib/vps-sub-meter/certificates")
    };
    if config.is_external_cert() {
        external_cert_paths(&base, config.tls_sni())
    } else {
        CertPaths::in_dir(&base.join(config.tls_sni()))
    }
}

pub(crate) fn external_cert_paths(base: &Path, domain: &str) -> CertPaths {
    CertPaths::in_dir(&base.join(".external").join(domain))
}

impl CertPaths {
    fn in_dir(dir: &Path) -> Self {
        Self {
            fullchain: dir.join("fullchain.pem").to_string_lossy().into_owned(),
            privkey: dir.join("privkey.pem").to_string_lossy().into_owned(),
        }
    }
}
pub fn compile_all(
    root: &Path,
    config: &Config,
    secrets: &Secrets,
) -> Result<CompiledDeployment, CompileError> {
    compile_all_for_target(root, root, config, secrets)
}

pub fn compile_all_for_target(
    source_root: &Path,
    target_root: &Path,
    config: &Config,
    secrets: &Secrets,
) -> Result<CompiledDeployment, CompileError> {
    config.validate()?;
    let certs = cert_paths_for_target(target_root, config);
    let xray_server = server::compile_xray_server(config, secrets, &certs)?;
    let singbox_server = server::compile_singbox_server(config, secrets, &certs)?;
    let clients = client::compile_direct_clients(source_root, config, secrets)?;
    let argo_clients = if config.argo.enabled {
        Some(client::compile_argo_clients(source_root, config, secrets)?)
    } else {
        None
    };
    Ok(CompiledDeployment {
        xray_server,
        singbox_server,
        clients,
        argo_clients,
    })
}
