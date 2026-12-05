import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

MOD_PREPARE = runpy.run_path(str(Path(__file__).with_name("prepare-installer.py")))
MOD_MIGRATE = runpy.run_path(str(Path(__file__).with_name("migrate_legacy.py")))
run_migration = MOD_MIGRATE["run_migration"]
format_check_report = MOD_MIGRATE["format_check_report"]


class UpgradeAndMigrationTests(unittest.TestCase):
    def test_prepare_installer_pins_key_into_upgrade_sh(self):
        key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        rendered = MOD_PREPARE["render"](key, Path(__file__).with_name("upgrade.sh"))
        self.assertNotIn("@VSM_RELEASE_PUBLIC_KEY_PEM@", rendered)
        self.assertIn("-----BEGIN PUBLIC KEY-----", rendered)
        self.assertIn("migrate_legacy.py", rendered)

    def test_migrates_gen1_sub_srv_config_and_traffic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/sub-srv").mkdir(parents=True)
            (root / "var/lib/subsrv").mkdir(parents=True)
            (root / "sys/class/net/eth0/statistics").mkdir(parents=True)
            (root / "proc/sys/kernel/random").mkdir(parents=True)

            (root / "etc/sub-srv/config.conf").write_text(
                "\n".join(
                    [
                        "DOMAIN='sub.example.com'",
                        "TRAFFIC_LIMIT_GIB='500'",
                        "TZ_NAME='America/Los_Angeles'",
                        "RESET_MODE='anchored'",
                        "RESET_ANCHOR_DATE='2026-10-11'",
                        "RESET_HOUR='1'",
                        "RESET_MINUTE='32'",
                        "IFACE='eth0'",
                        "TOKEN='tok_v1_example_abcdef1234567890'",
                    ]
                ),
                encoding="utf-8",
            )
            (root / "var/lib/subsrv/tx_state.json").write_text(
                json.dumps({"base_rx": 1000, "base_tx": 2000}), encoding="utf-8"
            )
            (root / "sys/class/net/eth0/statistics/rx_bytes").write_text("5000", encoding="utf-8")
            (root / "sys/class/net/eth0/statistics/tx_bytes").write_text("9000", encoding="utf-8")
            (root / "proc/sys/kernel/random/boot_id").write_text("boot-gen1-test\n", encoding="utf-8")

            res = run_migration(root, check_only=False)
            self.assertEqual(res["generation"], "sub-srv-v1")
            self.assertTrue(res["migrated"])

            cfg_text = (root / "etc/vps-sub-meter/config.toml").read_text(encoding="utf-8")
            self.assertIn('domain = "sub.example.com"', cfg_text)
            self.assertIn("monthly_gb = 500.00", cfg_text)
            self.assertIn("reset_day = 11", cfg_text)
            self.assertIn('reset_time = "01:32"', cfg_text)

            sec = json.loads((root / "etc/vps-sub-meter/secrets.json").read_text(encoding="utf-8"))
            self.assertEqual(len(sec["tokens"]), 1)
            token = sec["tokens"][0]["token"]
            self.assertNotEqual(token, "tok_v1_example_abcdef1234567890")
            self.assertRegex(token, r"^[A-Za-z0-9_-]{43}$")
            run_migration(root, check_only=False)
            self.assertEqual(
                json.loads((root / "etc/vps-sub-meter/secrets.json").read_text())["tokens"][0]["token"],
                token,
            )

            tx = json.loads((root / "var/lib/vps-sub-meter/runtime/traffic-state.json").read_text(encoding="utf-8"))
            self.assertEqual(tx["accumulated_rx"], 4000)
            self.assertEqual(tx["accumulated_tx"], 7000)

    def test_migrates_gen2_sbctl_filters_revoked_tokens_and_preserves_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/sbctl").mkdir(parents=True)
            (root / "var/lib/sbctl").mkdir(parents=True)
            (root / "sys/class/net/eth0/statistics").mkdir(parents=True)
            (root / "proc/sys/kernel/random").mkdir(parents=True)

            (root / "etc/sbctl/config.toml").write_text(
                """
subscription_mode = "direct"
subscription_host = "203.0.113.10"
interface = "eth0"
ipv4_only = true
http_port = 2080
subscription_credential = "active_primary_token_1234567890"
monthly_traffic_limit = 536870912000
accounting_policy = "anchored-month"
accounting_timezone = "America/New_York"
client_display_timezone = "Asia/Shanghai"
anchored_reset_at = "2026-10-15T04:05"
reality_decoy_sni = "gateway.icloud.com"

[[subscription_credentials]]
credential = "active_extra_token_1234567890"
name = "laptop"

[[subscription_credentials]]
credential = "revoked_old_token_1234567890"
name = "lost-phone"
revoked_at = 1791872071

[vless_reality]
listen_port = 24443
uuid = "11111111-2222-3333-4444-555555555555"
private_key = "priv_test_key"
public_key = "pub_test_key"
short_id = "01020304"

[anytls]
listen_port = 36559
password = "anytls_pw_example"

[hysteria2]
listen_port = 32896
password = "hy2_pw_example"

[tuic]
listen_port = 58714
uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
password = "tuic_pw_example"
""",
                encoding="utf-8",
            )
            (root / "proc/sys/kernel/random/boot_id").write_text("boot-gen2-id\n", encoding="utf-8")
            (root / "sys/class/net/eth0/statistics/rx_bytes").write_text("1500", encoding="utf-8")
            (root / "sys/class/net/eth0/statistics/tx_bytes").write_text("2500", encoding="utf-8")
            (root / "var/lib/sbctl/state.json").write_text(
                json.dumps(
                    {
                        "boot_id": "boot-gen2-id",
                        "baseline_rx": 500,
                        "baseline_tx": 1000,
                        "accumulated_rx": 10000,
                        "accumulated_tx": 20000,
                    }
                ),
                encoding="utf-8",
            )

            res = run_migration(root, check_only=False)
            self.assertEqual(res["generation"], "sbctl")
            self.assertTrue(res["migrated"])

            cfg_text = (root / "etc/vps-sub-meter/config.toml").read_text(encoding="utf-8")
            self.assertIn('domain = ""', cfg_text)
            self.assertIn('public_ip = "203.0.113.10"', cfg_text)
            self.assertIn("ipv4_only = true", cfg_text)
            self.assertIn("reset_day = 15", cfg_text)
            self.assertNotIn("decoy_sni =", cfg_text)
            self.assertIn('reset_time = "04:05"', cfg_text)

            sec = json.loads((root / "etc/vps-sub-meter/secrets.json").read_text(encoding="utf-8"))
            tok_vals = [t["token"] for t in sec["tokens"]]
            self.assertEqual(
                tok_vals,
                ["active_primary_token_1234567890", "active_extra_token_1234567890"],
            )
            self.assertNotIn("revoked_old_token_1234567890", tok_vals)
            self.assertEqual(sec["vless_reality_pqc"]["x25519_private_key"], "priv_test_key")

            tx = json.loads((root / "var/lib/vps-sub-meter/runtime/traffic-state.json").read_text(encoding="utf-8"))
            self.assertEqual(tx["accumulated_rx"], 11000)
            self.assertEqual(tx["accumulated_tx"], 21500)

    def test_v2_deployment_is_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/vps-sub-meter").mkdir(parents=True)
            (root / "etc/vps-sub-meter/config.toml").write_text('domain = "sub.example.com"\n', encoding="utf-8")
            res = run_migration(root, check_only=False)
            self.assertEqual(res, {"generation": "v2", "migrated": False})

    def test_format_check_report_outputs_human_readable_text_for_all_generations(self):
        v2_report = format_check_report({"generation": "v2", "migrated": False})
        self.assertIn("vps-sub-meter v2", v2_report)
        self.assertIn("支持就地平滑升级", v2_report)
        self.assertNotIn("{", v2_report)

        sbctl_report = format_check_report(
            {
                "generation": "sbctl",
                "domain": "sub.example.com",
                "public_ip": "203.0.113.10",
                "interface": "eth0",
                "tokens_preserved": 2,
                "argo_enabled": True,
                "extra_https_port": 8443,
                "traffic_acc_rx": 2 * 1024**3,
                "traffic_acc_tx": 5 * 1024**3,
            }
        )
        self.assertIn("sbctl 历史部署", sbctl_report)
        self.assertIn("sub.example.com (HTTPS)", sbctl_report)
        self.assertIn("2 个有效订阅凭据", sbctl_report)
        self.assertIn("2.00 GiB", sbctl_report)
        self.assertIn("5.00 GiB", sbctl_report)
        self.assertIn("8443", sbctl_report)
        self.assertNotIn("{", sbctl_report)

        v1_report = format_check_report(
            {
                "generation": "sub-srv-v1",
                "domain": "",
                "public_ip": "203.0.113.20",
                "interface": "ens3",
                "tokens_preserved": 1,
                "argo_enabled": False,
                "extra_https_port": None,
                "traffic_acc_rx": 512 * 1024**2,
                "traffic_acc_tx": 1024**3,
            }
        )
        self.assertIn("sub-srv 早期部署", v1_report)
        self.assertIn("203.0.113.20 (IP / HTTP 模式)", v1_report)
        self.assertIn("512.00 MiB", v1_report)
        self.assertNotIn("{", v1_report)

    def test_cli_check_defaults_to_human_readable_and_supports_json_flag(self):
        script = str(Path(__file__).with_name("migrate_legacy.py"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/vps-sub-meter").mkdir(parents=True)
            (root / "etc/vps-sub-meter/config.toml").write_text('domain = "sub.example.com"\n', encoding="utf-8")

            human = subprocess.run(
                [sys.executable, script, "--root", str(root), "--check"],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertIn("部署检查报告", human.stdout)
            self.assertNotIn("{", human.stdout)

            raw = subprocess.run(
                [sys.executable, script, "--root", str(root), "--check", "--json"],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(json.loads(raw.stdout), {"generation": "v2", "migrated": False})

    def test_interrupted_sbctl_migration_resumes_without_clobbering_or_double_counting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/sbctl").mkdir(parents=True)
            (root / "var/lib/sbctl").mkdir(parents=True)
            (root / "sys/class/net/eth0/statistics").mkdir(parents=True)
            (root / "proc/sys/kernel/random").mkdir(parents=True)
            (root / "etc/sbctl/config.toml").write_text(
                """
subscription_mode = "direct"
subscription_host = "203.0.113.10"
interface = "eth0"
subscription_credential = "active_primary_token_1234567890"

[vless_reality]
listen_port = 24443
uuid = "11111111-2222-3333-4444-555555555555"
private_key = "priv_test_key"
public_key = "pub_test_key"
short_id = "01020304"
""",
                encoding="utf-8",
            )
            (root / "proc/sys/kernel/random/boot_id").write_text("boot-resume\n", encoding="utf-8")
            (root / "sys/class/net/eth0/statistics/rx_bytes").write_text("2000", encoding="utf-8")
            (root / "sys/class/net/eth0/statistics/tx_bytes").write_text("4000", encoding="utf-8")
            (root / "var/lib/sbctl/state.json").write_text(
                json.dumps(
                    {
                        "boot_id": "boot-resume",
                        "baseline_rx": 1000,
                        "baseline_tx": 1000,
                        "accumulated_rx": 5000,
                        "accumulated_tx": 8000,
                    }
                ),
                encoding="utf-8",
            )

            # 1) Fail right after config_written (simulates partial config.toml without current.json or secrets)
            with self.assertRaises(RuntimeError):
                run_migration(root, check_only=False, fail_after_stage="config_written")
            self.assertTrue((root / "etc/vps-sub-meter/config.toml").is_file())
            self.assertFalse((root / "etc/vps-sub-meter/secrets.json").is_file())
            self.assertEqual(MOD_MIGRATE["detect_generation"](root), "sbctl")

            # Also verify upgrade.sh detect_local_generation matches sbctl in this half-migrated state
            upgrade_sh = str(Path(__file__).with_name("upgrade.sh").resolve())
            if len(upgrade_sh) >= 2 and upgrade_sh[1] == ":":
                upgrade_sh_b = f"/mnt/{upgrade_sh[0].lower()}" + upgrade_sh[2:].replace("\\", "/")
            else:
                upgrade_sh_b = upgrade_sh.replace("\\", "/")
            root_str = str(root.resolve())
            if len(root_str) >= 2 and root_str[1] == ":":
                root_b = f"/mnt/{root_str[0].lower()}" + root_str[2:].replace("\\", "/")
            else:
                root_b = root_str.replace("\\", "/")
            det = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f"VSM_UPGRADE_SOURCE_ONLY=1 source '{upgrade_sh_b}'; detect_local_generation '{root_b}'"],
                capture_output=True,
            )
            self.assertEqual(det.returncode, 0)
            self.assertEqual(det.stdout.decode("utf-8", errors="replace").strip(), "sbctl")

            # 2) Resume and fail right after secrets_written (traffic-state.json still missing)
            with self.assertRaises(RuntimeError):
                run_migration(root, check_only=False, fail_after_stage="secrets_written")
            sec_path = root / "etc/vps-sub-meter/secrets.json"
            self.assertTrue(sec_path.is_file())
            sec_before = json.loads(sec_path.read_text(encoding="utf-8"))
            self.assertFalse((root / "var/lib/vps-sub-meter/runtime/traffic-state.json").is_file())

            # 3) Resume to completion; secrets must remain identical and traffic written once
            res = run_migration(root, check_only=False)
            self.assertTrue(res["migrated"])
            sec_after = json.loads(sec_path.read_text(encoding="utf-8"))
            self.assertEqual(sec_before, sec_after)
            tx1 = json.loads((root / "var/lib/vps-sub-meter/runtime/traffic-state.json").read_text(encoding="utf-8"))
            self.assertEqual(tx1["accumulated_rx"], 6000)
            self.assertEqual(tx1["accumulated_tx"], 11000)

            # 4) Running migration again is a no-op (stage=completed -> v2) and never double-counts
            res_twice = run_migration(root, check_only=False)
            self.assertEqual(res_twice, {"generation": "v2", "migrated": False})
            tx2 = json.loads((root / "var/lib/vps-sub-meter/runtime/traffic-state.json").read_text(encoding="utf-8"))
            self.assertEqual(tx2, tx1)

    def test_verified_backup_fails_cleanly_and_protects_shared_caddy(self):
        upgrade_sh = str(Path(__file__).with_name("upgrade.sh").resolve())
        if len(upgrade_sh) >= 2 and upgrade_sh[1] == ":":
            upgrade_sh_b = f"/mnt/{upgrade_sh[0].lower()}" + upgrade_sh[2:].replace("\\", "/")
        else:
            upgrade_sh_b = upgrade_sh.replace("\\", "/")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/vps-sub-meter").mkdir(parents=True)
            (root / "etc/vps-sub-meter/config.toml").write_text('domain = "sub.example.com"\n', encoding="utf-8")
            fake_bin = root / "bin"
            fake_bin.mkdir()
            (fake_bin / "tar").write_text("#!/usr/bin/env bash\nexit 2\n", encoding="utf-8", newline="\n")
            root_str = str(root.resolve())
            root_b = f"/mnt/{root_str[0].lower()}" + root_str[2:].replace("\\", "/") if len(root_str) >= 2 and root_str[1] == ":" else root_str.replace("\\", "/")
            fake_b = f"{root_b}/bin"
            backup_path = f"{root_b}/root/out.tar.gz"
            res = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"chmod +x '{fake_b}/tar'; export PATH='{fake_b}':\"$PATH\"; VSM_UPGRADE_SOURCE_ONLY=1 source '{upgrade_sh_b}'; create_verified_backup '{root_b}' '{backup_path}'",
                ],
                capture_output=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse((root / "root/out.tar.gz").exists())

            # Real tar succeeds and passes verification
            res_ok = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"VSM_UPGRADE_SOURCE_ONLY=1 source '{upgrade_sh_b}'; create_verified_backup '{root_b}' '{backup_path}'",
                ],
                capture_output=True,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr.decode("utf-8", errors="replace"))
            self.assertTrue((root / "root/out.tar.gz").is_file())

            # Shared Caddy detection: single-domain vs multi-domain Caddyfile
            caddy_single = root / "Caddyfile.single"
            caddy_single.write_text("sub.example.com {\n  reverse_proxy 127.0.0.1:8080\n}\n", encoding="utf-8")
            caddy_shared = root / "Caddyfile.shared"
            caddy_shared.write_text(
                "sub.example.com {\n  reverse_proxy 127.0.0.1:8080\n}\nblog.example.com {\n  file_server\n}\n",
                encoding="utf-8",
            )
            res_single = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f"VSM_UPGRADE_SOURCE_ONLY=1 source '{upgrade_sh_b}'; caddy_is_shared '{root_b}/Caddyfile.single' 'sub.example.com'"],
                capture_output=True,
            )
            self.assertNotEqual(res_single.returncode, 0)
            res_shared = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f"VSM_UPGRADE_SOURCE_ONLY=1 source '{upgrade_sh_b}'; caddy_is_shared '{root_b}/Caddyfile.shared' 'sub.example.com'"],
                capture_output=True,
            )
            self.assertEqual(res_shared.returncode, 0)


if __name__ == "__main__":
    unittest.main()
