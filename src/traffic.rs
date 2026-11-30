//! Interface byte accounting with `boot_id` rollback protection and timezone-aware
//! monthly anchored resets.
//!
//! Client perspective convention (matching Clash/Mihomo/Shadowrocket `Subscription-Userinfo`):
//! - VPS `rx_bytes` (received by VPS)  => client `upload`
//! - VPS `tx_bytes` (transmitted by VPS) => client `download`

use chrono::{DateTime, Datelike, LocalResult, NaiveDate, TimeZone, Utc};
use chrono_tz::{GapInfo, Tz};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::config::{Config, ConfigError, TrafficConfig, VAR_DIR};
use crate::store;

pub const TRAFFIC_REL: &str = "var/lib/vps-sub-meter/runtime/traffic-state.json";

#[derive(Debug, thiserror::Error)]
pub enum TrafficError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("读取网卡流量统计失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("解析流量状态失败: {0}")]
    Parse(String),
    #[error("无效的时间或时区配置: {0}")]
    Schedule(String),
    #[error("主配置在编辑期间已修改，请刷新面板后重试")]
    StaleConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficState {
    pub schema: u32,
    pub interface: String,
    pub boot_id: String,
    pub baseline_rx: u64,
    pub baseline_tx: u64,
    pub accumulated_rx: u64,
    pub accumulated_tx: u64,
    pub cycle_next_reset_ts: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub interface: String,
    /// Client upload = VPS rx_bytes
    pub upload_bytes: u64,
    /// Client download = VPS tx_bytes
    pub download_bytes: u64,
    pub monthly_limit_bytes: u64,
    pub next_reset_ts: i64,
}

impl TrafficSnapshot {
    pub fn total_used(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }

    pub fn userinfo_header(&self) -> String {
        if self.monthly_limit_bytes > 0 {
            format!(
                "upload={}; download={}; total={}; expire={}; profile-update-interval=24",
                self.upload_bytes,
                self.download_bytes,
                self.monthly_limit_bytes,
                self.next_reset_ts
            )
        } else {
            format!(
                "upload={}; download={}; expire={}; profile-update-interval=24",
                self.upload_bytes, self.download_bytes, self.next_reset_ts
            )
        }
    }
}

pub fn state_path(root: &Path) -> PathBuf {
    root.join(TRAFFIC_REL)
}

pub fn read_iface_counters(root: &Path, iface: &str) -> Result<(u64, u64), TrafficError> {
    let base = root.join("sys/class/net").join(iface).join("statistics");
    let rx_s = store::read_to_string_no_follow(&base.join("rx_bytes"))?;
    let tx_s = store::read_to_string_no_follow(&base.join("tx_bytes"))?;
    let rx = rx_s
        .trim()
        .parse::<u64>()
        .map_err(|_| TrafficError::Parse("rx_bytes 非整数".into()))?;
    let tx = tx_s
        .trim()
        .parse::<u64>()
        .map_err(|_| TrafficError::Parse("tx_bytes 非整数".into()))?;
    Ok((rx, tx))
}

pub fn read_boot_id(root: &Path) -> String {
    store::read_to_string_no_follow(&root.join("proc/sys/kernel/random/boot_id"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".into())
}

/// Computes the next reset Unix timestamp strictly greater than `now` in `reset_tz`.
pub fn next_reset_after(config: &Config, now: DateTime<Utc>) -> Result<i64, TrafficError> {
    let tz: Tz = config
        .traffic
        .reset_tz
        .parse()
        .map_err(|_| TrafficError::Schedule("无效 reset_tz".into()))?;
    let (hour, min) = config
        .parse_reset_hm()
        .map_err(|e| TrafficError::Schedule(e.to_string()))?;
    let local_now = now.with_timezone(&tz);
    let mut year = local_now.year();
    let mut month = local_now.month();
    for _ in 0..24 {
        let day = u32::from(config.traffic.reset_day).min(days_in_month(year, month));
        let dt = resolve_local_datetime(tz, year, month, day, hour, min)?;
        if dt.timestamp() > now.timestamp() {
            return Ok(dt.timestamp());
        }
        month += 1;
        if month > 12 {
            month = 1;
            year += 1;
        }
    }
    Err(TrafficError::Schedule("无法计算下次重置时间".into()))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let (ny, nm) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    NaiveDate::from_ymd_opt(ny, nm, 1)
        .unwrap()
        .pred_opt()
        .unwrap()
        .day()
}

fn resolve_local_datetime(
    tz: Tz,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
) -> Result<DateTime<Utc>, TrafficError> {
    let invalid_time = || TrafficError::Schedule("无法解析账期的本地重置时间".into());
    let naive = NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|date| date.and_hms_opt(hour, min, 0))
        .ok_or_else(invalid_time)?;
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) | LocalResult::Ambiguous(dt, _) => Ok(dt.with_timezone(&Utc)),
        LocalResult::None => {
            let gap = GapInfo::new(&naive, &tz).ok_or_else(invalid_time)?;
            let (start, _) = gap.begin.ok_or_else(invalid_time)?;
            let end = gap.end.ok_or_else(invalid_time)?.with_timezone(&Utc);
            // Preserve the offset within the skipped interval using the actual gap length.
            end.checked_add_signed(naive.signed_duration_since(start))
                .ok_or_else(invalid_time)
        }
    }
}

pub fn load_state(root: &Path) -> Result<Option<TrafficState>, TrafficError> {
    match store::read_runtime_state(&state_path(root)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| TrafficError::Parse(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn save_state(root: &Path, state: &TrafficState) -> Result<(), TrafficError> {
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| TrafficError::Parse(e.to_string()))?;
    let path = state_path(root);
    store::write_atomic(&path, &bytes, 0o640)?;
    if root == Path::new("/") {
        store::chown_name(&path, Some("vps-sub-meter"), Some("vps-sub-meter"));
    }
    Ok(())
}

/// Updates traffic settings and reschedules the active cycle without changing its counters.
pub fn configure(root: &Path, edit: impl FnOnce(&mut TrafficConfig)) -> Result<bool, TrafficError> {
    configure_at_revision(root, None, edit)
}

pub fn configure_at_revision(
    root: &Path,
    revision: Option<&str>,
    edit: impl FnOnce(&mut TrafficConfig),
) -> Result<bool, TrafficError> {
    let _lock = store::lock_exclusive(&root.join(VAR_DIR))?;
    if let Some(revision) = revision
        && store::config_revision(root)? != revision
    {
        return Err(TrafficError::StaleConfig);
    }
    let mut config = Config::load(root)?;
    let previous = config.traffic.clone();
    edit(&mut config.traffic);
    if config.traffic == previous {
        return Ok(false);
    }
    config.validate()?;

    if config.traffic.reset_day != previous.reset_day
        || config.traffic.reset_time != previous.reset_time
        || config.traffic.reset_tz != previous.reset_tz
    {
        let now = Utc::now();
        if let Some(state) = load_state(root)?
            && state.interface == config.interface
            && now.timestamp() < state.cycle_next_reset_ts
        {
            let next_reset = next_reset_after(&config, now)?;
            if next_reset != state.cycle_next_reset_ts {
                let updated = TrafficState {
                    cycle_next_reset_ts: next_reset,
                    ..state.clone()
                };
                save_state(root, &updated)?;
                if let Err(error) = config.save(root) {
                    save_state(root, &state).map_err(|rollback| {
                        TrafficError::Schedule(format!("{error}，恢复原账期失败: {rollback}"))
                    })?;
                    return Err(error.into());
                }
                return Ok(true);
            }
        }
    }
    config.save(root)?;
    Ok(true)
}

/// Pure read-only live traffic calculation for HTTP responses and menu status.
pub fn snapshot_at(
    root: &Path,
    config: &Config,
    now: DateTime<Utc>,
) -> Result<TrafficSnapshot, TrafficError> {
    let (rx, tx) = read_iface_counters(root, &config.interface)?;
    let boot_id = read_boot_id(root);
    let next_reset = next_reset_after(config, now)?;
    let Some(state) = load_state(root)? else {
        return Ok(TrafficSnapshot {
            interface: config.interface.clone(),
            upload_bytes: 0,
            download_bytes: 0,
            monthly_limit_bytes: config.monthly_limit_bytes(),
            next_reset_ts: next_reset,
        });
    };
    if state.interface != config.interface || now.timestamp() >= state.cycle_next_reset_ts {
        return Ok(TrafficSnapshot {
            interface: config.interface.clone(),
            upload_bytes: 0,
            download_bytes: 0,
            monthly_limit_bytes: config.monthly_limit_bytes(),
            next_reset_ts: next_reset,
        });
    }
    let delta_rx = if state.boot_id == boot_id && rx >= state.baseline_rx {
        rx - state.baseline_rx
    } else {
        0
    };
    let delta_tx = if state.boot_id == boot_id && tx >= state.baseline_tx {
        tx - state.baseline_tx
    } else {
        0
    };
    Ok(TrafficSnapshot {
        interface: config.interface.clone(),
        upload_bytes: state.accumulated_rx.saturating_add(delta_rx),
        download_bytes: state.accumulated_tx.saturating_add(delta_tx),
        monthly_limit_bytes: config.monthly_limit_bytes(),
        next_reset_ts: state.cycle_next_reset_ts,
    })
}

pub fn snapshot(root: &Path, config: &Config) -> Result<TrafficSnapshot, TrafficError> {
    snapshot_at(root, config, Utc::now())
}

/// Persists accumulated deltas and handles monthly reset rollover.
pub fn checkpoint_at(
    root: &Path,
    config: &Config,
    now: DateTime<Utc>,
) -> Result<TrafficSnapshot, TrafficError> {
    let _lock = store::lock_exclusive(&root.join(VAR_DIR))?;
    checkpoint_locked(root, config, now)
}

fn checkpoint_locked(
    root: &Path,
    config: &Config,
    now: DateTime<Utc>,
) -> Result<TrafficSnapshot, TrafficError> {
    let (rx, tx) = read_iface_counters(root, &config.interface)?;
    let boot_id = read_boot_id(root);
    let next_reset = next_reset_after(config, now)?;
    let previous = load_state(root)?;
    let state = match previous.as_ref() {
        Some(st)
            if st.interface == config.interface && now.timestamp() < st.cycle_next_reset_ts =>
        {
            let mut st = st.clone();
            let delta_rx = if st.boot_id == boot_id && rx >= st.baseline_rx {
                rx - st.baseline_rx
            } else {
                0
            };
            let delta_tx = if st.boot_id == boot_id && tx >= st.baseline_tx {
                tx - st.baseline_tx
            } else {
                0
            };
            st.accumulated_rx = st.accumulated_rx.saturating_add(delta_rx);
            st.accumulated_tx = st.accumulated_tx.saturating_add(delta_tx);
            st.baseline_rx = rx;
            st.baseline_tx = tx;
            st.boot_id = boot_id;
            st
        }
        _ => TrafficState {
            schema: 1,
            interface: config.interface.clone(),
            boot_id,
            baseline_rx: rx,
            baseline_tx: tx,
            accumulated_rx: 0,
            accumulated_tx: 0,
            cycle_next_reset_ts: next_reset,
        },
    };
    if previous.as_ref() != Some(&state) {
        save_state(root, &state)?;
    }
    Ok(TrafficSnapshot {
        interface: state.interface,
        upload_bytes: state.accumulated_rx,
        download_bytes: state.accumulated_tx,
        monthly_limit_bytes: config.monthly_limit_bytes(),
        next_reset_ts: state.cycle_next_reset_ts,
    })
}

pub fn checkpoint(root: &Path, config: &Config) -> Result<TrafficSnapshot, TrafficError> {
    checkpoint_at(root, config, Utc::now())
}

pub fn checkpoint_current(root: &Path) -> Result<TrafficSnapshot, TrafficError> {
    let _lock = store::lock_exclusive(&root.join(VAR_DIR))?;
    let config = Config::load(root)?;
    checkpoint_locked(root, &config, Utc::now())
}

/// Manually sets the current cycle's client upload (VPS rx) and download (VPS tx) bytes.
pub fn set_used(
    root: &Path,
    config: &Config,
    upload_bytes: u64,
    download_bytes: u64,
) -> Result<TrafficSnapshot, TrafficError> {
    let _lock = store::lock_exclusive(&root.join(VAR_DIR))?;
    set_used_optional_locked(root, config, Some(upload_bytes), Some(download_bytes))
}

pub fn set_used_current(
    root: &Path,
    upload_bytes: u64,
    download_bytes: u64,
) -> Result<TrafficSnapshot, TrafficError> {
    let _lock = store::lock_exclusive(&root.join(VAR_DIR))?;
    let config = Config::load(root)?;
    set_used_optional_locked(root, &config, Some(upload_bytes), Some(download_bytes))
}

/// Manually updates either or both client upload/download counters while preserving
/// exact byte counts for any omitted (`None`) direction under a single NIC counter read.
pub fn set_used_optional_current(
    root: &Path,
    upload_bytes: Option<u64>,
    download_bytes: Option<u64>,
) -> Result<TrafficSnapshot, TrafficError> {
    let _lock = store::lock_exclusive(&root.join(VAR_DIR))?;
    let config = Config::load(root)?;
    set_used_optional_locked(root, &config, upload_bytes, download_bytes)
}

fn set_used_optional_locked(
    root: &Path,
    config: &Config,
    upload_bytes: Option<u64>,
    download_bytes: Option<u64>,
) -> Result<TrafficSnapshot, TrafficError> {
    let now = Utc::now();
    let (rx, tx) = read_iface_counters(root, &config.interface)?;
    let boot_id = read_boot_id(root);
    let existing = load_state(root)?;
    let active = existing
        .as_ref()
        .filter(|st| st.interface == config.interface && now.timestamp() < st.cycle_next_reset_ts);
    let (cur_up, cur_down, next_reset) = match active {
        Some(st) => {
            let delta_rx = if st.boot_id == boot_id && rx >= st.baseline_rx {
                rx - st.baseline_rx
            } else {
                0
            };
            let delta_tx = if st.boot_id == boot_id && tx >= st.baseline_tx {
                tx - st.baseline_tx
            } else {
                0
            };
            (
                st.accumulated_rx.saturating_add(delta_rx),
                st.accumulated_tx.saturating_add(delta_tx),
                st.cycle_next_reset_ts,
            )
        }
        None => (0, 0, next_reset_after(config, now)?),
    };
    let final_up = upload_bytes.unwrap_or(cur_up);
    let final_down = download_bytes.unwrap_or(cur_down);
    let state = TrafficState {
        schema: 1,
        interface: config.interface.clone(),
        boot_id,
        baseline_rx: rx,
        baseline_tx: tx,
        accumulated_rx: final_up,
        accumulated_tx: final_down,
        cycle_next_reset_ts: next_reset,
    };
    save_state(root, &state)?;
    Ok(TrafficSnapshot {
        interface: state.interface,
        upload_bytes: final_up,
        download_bytes: final_down,
        monthly_limit_bytes: config.monthly_limit_bytes(),
        next_reset_ts: next_reset,
    })
}

pub fn format_iec(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub fn format_time_in_tz(ts: i64, tz_name: &str) -> String {
    let tz: Tz = tz_name.parse().unwrap_or(chrono_tz::UTC);
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.with_timezone(&tz).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn seed_iface(root: &Path, iface: &str, boot: &str, rx: u64, tx: u64) {
        let stats = root.join("sys/class/net").join(iface).join("statistics");
        fs::create_dir_all(&stats).unwrap();
        fs::write(stats.join("rx_bytes"), rx.to_string()).unwrap();
        fs::write(stats.join("tx_bytes"), tx.to_string()).unwrap();
        let proc_dir = root.join("proc/sys/kernel/random");
        fs::create_dir_all(&proc_dir).unwrap();
        fs::write(proc_dir.join("boot_id"), boot).unwrap();
    }

    #[test]
    fn maps_vps_rx_to_client_upload_and_survives_reboot() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            ..crate::config::test_defaults()
        };
        cfg.traffic.monthly_gb = 500.0;
        cfg.traffic.reset_day = 11;
        cfg.traffic.reset_time = "01:32".into();

        seed_iface(dir.path(), "eth0", "boot-1", 1000, 5000);
        let t0 = DateTime::parse_from_rfc3339("2026-11-25T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let s0 = checkpoint_at(dir.path(), &cfg, t0).unwrap();
        assert_eq!(s0.upload_bytes, 0);
        assert_eq!(s0.download_bytes, 0);

        seed_iface(dir.path(), "eth0", "boot-1", 1500, 7000);
        let s1 = snapshot_at(dir.path(), &cfg, t0).unwrap();
        assert_eq!(s1.upload_bytes, 500);
        assert_eq!(s1.download_bytes, 2000);
        checkpoint_at(dir.path(), &cfg, t0).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let inode = fs::metadata(state_path(dir.path())).unwrap().ino();
            checkpoint_at(dir.path(), &cfg, t0).unwrap();
            assert_eq!(fs::metadata(state_path(dir.path())).unwrap().ino(), inode);
        }

        // Reboot resets NIC counters and changes boot_id: accumulated values remain.
        seed_iface(dir.path(), "eth0", "boot-2", 100, 200);
        let s2 = snapshot_at(dir.path(), &cfg, t0).unwrap();
        assert_eq!(s2.upload_bytes, 500);
        assert_eq!(s2.download_bytes, 2000);
    }

    #[test]
    fn anchored_los_angeles_reset_rolls_over_and_converts_to_shanghai() {
        let mut cfg = crate::config::test_defaults();
        cfg.traffic.reset_day = 11;
        cfg.traffic.reset_time = "01:32".into();
        cfg.traffic.reset_tz = "America/Los_Angeles".into();
        cfg.traffic.display_tz = "Asia/Shanghai".into();
        let now = DateTime::parse_from_rfc3339("2026-11-25T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let next = next_reset_after(&cfg, now).unwrap();
        // 2026-12-11 01:32 PST (-08:00) == 2026-12-11 17:32 +08:00 == 1796981520
        assert_eq!(next, 1_796_981_520);
        assert_eq!(
            format_time_in_tz(next, &cfg.traffic.display_tz),
            "2026-12-11 17:32"
        );
    }

    #[test]
    fn reset_in_a_skipped_local_date_moves_forward_by_the_gap() {
        let mut cfg = crate::config::test_defaults();
        cfg.traffic.reset_day = 30;
        cfg.traffic.reset_time = "10:15".into();
        cfg.traffic.reset_tz = "Pacific/Apia".into();
        let now = "2011-12-29T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let expected = "2011-12-30T20:15:00Z".parse::<DateTime<Utc>>().unwrap();

        assert_eq!(next_reset_after(&cfg, now).unwrap(), expected.timestamp());
    }

    #[test]
    fn set_used_optional_preserves_omitted_direction_and_active_reset_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            domain: "sub.example.com".into(),
            ..crate::config::test_defaults()
        };
        cfg.save(dir.path()).unwrap();
        seed_iface(dir.path(), "eth0", "boot-1", 1000, 5000);
        let pinned_reset = Utc::now().timestamp() + 86_400 * 10;
        save_state(
            dir.path(),
            &TrafficState {
                schema: 1,
                interface: "eth0".into(),
                boot_id: "boot-1".into(),
                baseline_rx: 1000,
                baseline_tx: 5000,
                accumulated_rx: 42_000,
                accumulated_tx: 99_000,
                cycle_next_reset_ts: pinned_reset,
            },
        )
        .unwrap();
        seed_iface(dir.path(), "eth0", "boot-1", 1777, 5500);
        let snap = set_used_optional_current(dir.path(), None, Some(123_456)).unwrap();
        assert_eq!(snap.upload_bytes, 42_777);
        assert_eq!(snap.download_bytes, 123_456);
        assert_eq!(snap.next_reset_ts, pinned_reset);
    }
}
