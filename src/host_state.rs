//! Host resource ownership manifest (`/var/lib/vps-sub-meter/host-state.json`).
//! Tracks project-created accounts, groups, directories, systemd units,
//! managed vs external core binaries, firewall rules, and sysctl overrides so
//! install, upgrade, and uninstall never clobber shared VPS resources.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use crate::store;

pub const HOST_STATE_REL: &str = "var/lib/vps-sub-meter/host-state.json";
pub const MANAGED_BIN_DIR_REL: &str = "usr/local/lib/vps-sub-meter/bin";
pub const MANAGED_XRAY_ASSET_REL: &str = "usr/local/lib/vps-sub-meter/share/xray";
pub const LEGACY_XRAY_ASSET_REL: &str = "usr/local/share/xray";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoreOwnership {
    #[default]
    Managed,
    External,
    Legacy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreRecord {
    pub ownership: CoreOwnership,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_dir: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ManagedCoresState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xray: Option<CoreRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sing_box: Option<CoreRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloudflared: Option<CoreRecord>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SysctlKeyRecord {
    pub original: String,
    pub applied: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SysctlState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_file: Option<String>,
    pub keys: BTreeMap<String, SysctlKeyRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostState {
    pub schema: u32,
    pub accounts_created: Vec<String>,
    pub groups_created: Vec<String>,
    pub dirs_created: Vec<String>,
    pub units_managed: Vec<String>,
    pub cores: ManagedCoresState,
    pub ufw_rules: Vec<String>,
    pub sysctl: SysctlState,
}

impl Default for HostState {
    fn default() -> Self {
        Self {
            schema: 1,
            accounts_created: Vec::new(),
            groups_created: Vec::new(),
            dirs_created: Vec::new(),
            units_managed: Vec::new(),
            cores: ManagedCoresState::default(),
            ufw_rules: Vec::new(),
            sysctl: SysctlState::default(),
        }
    }
}

impl HostState {
    pub fn path(root: &Path) -> PathBuf {
        root.join(HOST_STATE_REL)
    }

    pub fn load_or_default(root: &Path) -> io::Result<Self> {
        match store::read_no_follow(&Self::path(root)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("host-state.json 损坏: {e}"),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, root: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        store::write_atomic_preserving_owner(&Self::path(root), &bytes, 0o640)
    }

    pub fn core_record(&self, name: &str) -> Option<&CoreRecord> {
        match name {
            "xray" => self.cores.xray.as_ref(),
            "sing-box" => self.cores.sing_box.as_ref(),
            "cloudflared" => self.cores.cloudflared.as_ref(),
            _ => None,
        }
    }

    pub fn record_unit(&mut self, unit: &str) {
        if !self.units_managed.iter().any(|u| u == unit) {
            self.units_managed.push(unit.to_owned());
        }
    }
}

/// Resolves a binary path under `root`, honoring `host-state.json` first,
/// then project-managed `/usr/local/lib/vps-sub-meter/bin/<name>`,
/// and finally legacy `/usr/local/bin/<name>`.
pub fn resolve_core_binary(root: &Path, name: &str) -> Option<PathBuf> {
    if let Ok(state) = HostState::load_or_default(root)
        && let Some(rec) = state.core_record(name)
        && let Some(bin) = rec.bin.as_deref()
    {
        let p = resolve_under_root(root, bin);
        if p.is_file() {
            return Some(p);
        }
    }
    let managed = root.join(MANAGED_BIN_DIR_REL).join(name);
    if managed.is_file() {
        return Some(managed);
    }
    let legacy = root.join("usr/local/bin").join(name);
    legacy.is_file().then_some(legacy)
}

/// Resolves the Xray geoip/geosite asset directory under `root`.
pub fn resolve_xray_asset_dir(root: &Path) -> PathBuf {
    if let Ok(state) = HostState::load_or_default(root)
        && let Some(rec) = state.cores.xray.as_ref()
        && let Some(dir) = rec.asset_dir.as_deref()
    {
        let p = resolve_under_root(root, dir);
        if p.is_dir() {
            return p;
        }
    }
    let managed = root.join(MANAGED_XRAY_ASSET_REL);
    if managed.is_dir() {
        return managed;
    }
    root.join(LEGACY_XRAY_ASSET_REL)
}

pub fn resolve_under_root(root: &Path, raw_path: &str) -> PathBuf {
    if root == Path::new("/") {
        PathBuf::from(raw_path)
    } else {
        root.join(raw_path.trim_start_matches('/'))
    }
}

/// Returns the systemd unit path for a core binary (`host-state` override ->
/// managed `/usr/local/lib/vps-sub-meter/bin/<name>` -> legacy `/usr/local/bin/<name>`
/// if only the legacy binary exists).
pub fn resolve_core_unit_exec_path(root: &Path, name: &str) -> String {
    if let Ok(state) = HostState::load_or_default(root)
        && let Some(rec) = state.core_record(name)
        && let Some(bin) = rec.bin.as_deref()
    {
        return bin.to_owned();
    }
    let managed = root.join(MANAGED_BIN_DIR_REL).join(name);
    let legacy = root.join("usr/local/bin").join(name);
    if !managed.is_file() && legacy.is_file() {
        format!("/usr/local/bin/{name}")
    } else {
        format!("/{MANAGED_BIN_DIR_REL}/{name}")
    }
}

/// Returns the systemd unit `XRAY_LOCATION_ASSET` path.
pub fn resolve_xray_asset_unit_path(root: &Path) -> String {
    if let Ok(state) = HostState::load_or_default(root)
        && let Some(rec) = state.cores.xray.as_ref()
        && let Some(dir) = rec.asset_dir.as_deref()
    {
        return dir.to_owned();
    }
    let managed = root.join(MANAGED_XRAY_ASSET_REL);
    let legacy = root.join(LEGACY_XRAY_ASSET_REL);
    if !managed.is_dir() && legacy.is_dir() {
        format!("/{LEGACY_XRAY_ASSET_REL}")
    } else {
        format!("/{MANAGED_XRAY_ASSET_REL}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn host_state_roundtrips_and_defaults_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let empty = HostState::load_or_default(root).unwrap();
        assert_eq!(empty, HostState::default());

        let mut state = HostState::default();
        state.accounts_created.push("vps-sub-meter".into());
        state.ufw_rules.push("443/tcp".into());
        state.cores.xray = Some(CoreRecord {
            ownership: CoreOwnership::Managed,
            bin: Some("/usr/local/lib/vps-sub-meter/bin/xray".into()),
            asset_dir: Some("/usr/local/lib/vps-sub-meter/share/xray".into()),
        });
        state.sysctl.keys.insert(
            "net.ipv4.tcp_congestion_control".into(),
            SysctlKeyRecord {
                original: "cubic".into(),
                applied: "bbr".into(),
            },
        );
        state.save(root).unwrap();

        let loaded = HostState::load_or_default(root).unwrap();
        assert_eq!(loaded, state);
    }

    #[test]
    fn resolves_core_binary_in_priority_order() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Legacy fallback when only /usr/local/bin exists
        let legacy = root.join("usr/local/bin/xray");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(&legacy, b"legacy").unwrap();
        assert_eq!(resolve_core_binary(root, "xray"), Some(legacy.clone()));

        // Managed path overrides legacy when host-state has no override
        let managed = root.join(MANAGED_BIN_DIR_REL).join("xray");
        fs::create_dir_all(managed.parent().unwrap()).unwrap();
        fs::write(&managed, b"managed").unwrap();
        assert_eq!(resolve_core_binary(root, "xray"), Some(managed));

        // Explicit external path in host-state takes top precedence
        let ext = root.join("opt/custom/xray");
        fs::create_dir_all(ext.parent().unwrap()).unwrap();
        fs::write(&ext, b"external").unwrap();
        let mut state = HostState::default();
        state.cores.xray = Some(CoreRecord {
            ownership: CoreOwnership::External,
            bin: Some("/opt/custom/xray".into()),
            asset_dir: None,
        });
        state.save(root).unwrap();
        assert_eq!(resolve_core_binary(root, "xray"), Some(ext));
    }
}
