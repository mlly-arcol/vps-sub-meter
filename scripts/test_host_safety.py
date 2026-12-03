from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent


def to_bash_path(path: Path) -> str:
    raw = str(path.resolve())
    if len(raw) >= 2 and raw[1] == ":":
        drive = raw[0].lower()
        rest = raw[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return raw.replace("\\", "/")


def run_bash(script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    prefix = ""
    if env:
        exports = " ".join(f'{k}="{v}"' for k, v in env.items())
        prefix = f"export {exports}\n"
    proc = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", prefix + script],
        capture_output=True,
    )
    return subprocess.CompletedProcess(
        proc.args,
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def ensure_test_jq(fake_bin: Path) -> None:
    """Provide a minimal python3-backed jq shim in PATH only when WSL lacks jq."""
    probe = run_bash("command -v jq >/dev/null 2>&1")
    if probe.returncode == 0:
        return
    jq_shim = fake_bin / "jq"
    jq_shim.write_text(
        """#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
raw = False
exit_status = False
str_vars = {}
json_vars = {}
pos = []
i = 0
while i < len(args):
    a = args[i]
    if a in ("-r", "-c", "-S"):
        if a == "-r":
            raw = True
        i += 1
    elif a == "-e":
        exit_status = True
        i += 1
    elif a == "--arg":
        str_vars[args[i + 1]] = args[i + 2]
        i += 3
    elif a == "--argjson":
        json_vars[args[i + 1]] = json.loads(args[i + 2])
        i += 3
    else:
        pos.append(a)
        i += 1

expr = pos[0]
data = json.loads(open(pos[1], encoding="utf-8").read()) if len(pos) > 1 else None

if expr == '.sysctl.managed_file = $mf | .sysctl.keys[$k] = {original: $orig, applied: $app}':
    data.setdefault("sysctl", {"managed_file": None, "keys": {}})
    data["sysctl"]["managed_file"] = str_vars["mf"]
    data["sysctl"].setdefault("keys", {})[str_vars["k"]] = {
        "original": str_vars["orig"],
        "applied": str_vars["app"],
    }
    print(json.dumps(data))
elif expr == 'del(.sysctl.keys[$k])':
    data.get("sysctl", {}).get("keys", {}).pop(str_vars["k"], None)
    print(json.dumps(data))
elif expr == '.sysctl.managed_file = null':
    data.setdefault("sysctl", {})["managed_file"] = None
    print(json.dumps(data))
elif expr == '.sysctl.keys[$k].applied // empty':
    v = data.get("sysctl", {}).get("keys", {}).get(str_vars["k"], {}).get("applied")
    if v:
        print(v)
elif expr == '.sysctl.keys[$k].original // empty':
    v = data.get("sysctl", {}).get("keys", {}).get(str_vars["k"], {}).get("original")
    if v:
        print(v)
elif expr == '.sysctl.keys // {} | keys[]':
    for k in data.get("sysctl", {}).get("keys", {}).keys():
        print(k)
elif expr == '.sysctl.keys | length > 0':
    ok = len(data.get("sysctl", {}).get("keys", {})) > 0
    print("true" if ok else "false")
    if exit_status and not ok:
        sys.exit(1)
elif expr == '.ufw_rules[]? // empty':
    for r in data.get("ufw_rules", []):
        print(r)
elif expr == '.accounts_created[]? // empty':
    for r in data.get("accounts_created", []):
        print(r)
elif expr == '.groups_created[]? // empty':
    for r in data.get("groups_created", []):
        print(r)
elif expr == '.cores[$k].ownership // empty':
    v = (data.get("cores", {}).get(str_vars["k"]) or {}).get("ownership")
    if v:
        print(v)
elif expr == '.cores[$k].bin // empty':
    v = (data.get("cores", {}).get(str_vars["k"]) or {}).get("bin")
    if v:
        print(v)
elif expr == '.cores[$k].asset_dir // empty':
    v = (data.get("cores", {}).get(str_vars["k"]) or {}).get("asset_dir")
    if v:
        print(v)
elif expr.startswith('.cores[$k] = ('):
    data.setdefault("cores", {})
    rec = {"ownership": str_vars["own"], "bin": str_vars["bin"]}
    if str_vars.get("asset"):
        rec["asset_dir"] = str_vars["asset"]
    data["cores"][str_vars["k"]] = rec
    print(json.dumps(data))
else:
    raise SystemExit(f"Unsupported test jq expr: {expr}")
""",
        encoding="utf-8",
        newline="\n",
    )


class HostSafetyTests(unittest.TestCase):
    def test_argo_setup_rejects_unverified_cloudflared_before_installing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            stubs = {
                "dpkg": "echo amd64",
                "curl": 'while [ "$1" != -o ]; do shift; done\nprintf %s fixture > "$2"',
            }
            for name, body in stubs.items():
                stub = fake_bin / name
                stub.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8", newline="\n")
                stub.chmod(0o755)

            result = run_bash(
                f"PATH='{to_bash_path(fake_bin)}':$PATH VSM_ROOT='{to_bash_path(root)}' "
                f"bash '{to_bash_path(REPO_ROOT / 'scripts/argo.sh')}' setup --token-stdin <<<'fixture'"
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("SHA-256 校验失败", result.stderr)
            managed_dir = root / "usr/local/lib/vps-sub-meter/bin"
            self.assertEqual(list(managed_dir.glob("cloudflared*")), [])

    def test_argo_subscription_probe_passes_private_urls_on_stdin(self):
        if run_bash("command -v jq >/dev/null").returncode != 0:
            self.skipTest("jq is required for the Argo check")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            vsm = root / "usr/local/bin/vps-sub-meter"
            vsm.parent.mkdir(parents=True)
            stubs = {
                vsm: """case "$3" in
  config) printf '%s\\n' '{"argo":{"loopback_sub_port":18081,"ws_inbounds":[]}}' ;;
  sub) printf '%s\\n' '{"argo":{"shadowrocket":"https://argo.example.com/sub/fixture-key/shadowrocket.txt"}}' ;;
  *) exit 1 ;;
esac""",
                fake_bin / "systemctl": "echo active",
                fake_bin / "curl": """case "$*" in
  */ready*) echo '{"readyConnections":1}' ;;
  *fixture-key*) exit 1 ;;
  *'--config -'*)
    IFS= read -r config
    case "$config" in
      'url = "http://127.0.0.1:18081/sub/fixture-key/shadowrocket.txt"'|\
      'url = "https://argo.example.com/sub/fixture-key/shadowrocket.txt"') printf 200 ;;
      *) exit 1 ;;
    esac ;;
  *) exit 1 ;;
esac""",
            }
            for stub, body in stubs.items():
                stub.write_text("#!/bin/bash\n" + body + "\n", encoding="utf-8", newline="\n")
                stub.chmod(0o755)

            result = run_bash(
                f"PATH='{to_bash_path(fake_bin)}':$PATH VSM_ROOT='{to_bash_path(root)}' "
                f"bash '{to_bash_path(REPO_ROOT / 'scripts/argo.sh')}' check"
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("本机订阅回源：HTTP 200", result.stdout)
            self.assertIn("公网 Argo 订阅：HTTP 200", result.stdout)
            self.assertNotIn("fixture-key", result.stdout + result.stderr)

    def test_install_from_local_dir_can_replace_an_existing_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            root = work / "root"
            bundle = work / "bundle"
            scripts = bundle / "scripts"
            scripts.mkdir(parents=True)
            (scripts / "ly.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            binary = bundle / "vps-sub-meter"
            installed = root / "usr/local/bin/vps-sub-meter"
            host_state = root / "var/lib/vps-sub-meter/host-state.json"
            install = (
                f"bash '{to_bash_path(REPO_ROOT / 'scripts/install.sh')}' "
                f"--root '{to_bash_path(root)}' --local-dir '{to_bash_path(bundle)}'"
            )

            binary.write_bytes(b"initial binary")
            first = run_bash(install)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(installed.read_bytes(), b"initial binary")
            recorded = host_state.read_bytes()

            legacy_ledger = host_state.parent / "traffic-state.json"
            runtime_ledger = host_state.parent / "runtime" / legacy_ledger.name
            ledger = b'{"accumulated_rx": 123}'
            legacy_ledger.write_bytes(ledger)

            binary.write_bytes(b"replacement binary")
            second = run_bash(install)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(installed.read_bytes(), b"replacement binary")
            self.assertEqual(host_state.read_bytes(), recorded)
            self.assertFalse(legacy_ledger.exists())
            self.assertEqual(runtime_ledger.read_bytes(), ledger)

    def test_release_workflow_injects_public_key_before_bundling(self):
        yml = (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        prep_idx = yml.index("prepare-installer.py --template scripts/upgrade.sh")
        tar_idx = yml.index("tar -czf dist/vps-sub-meter-bundle.tar.gz")
        manifest_idx = yml.index("bash scripts/generate-manifest.sh")
        self.assertLess(prep_idx, tar_idx)
        self.assertLess(tar_idx, manifest_idx)

    def test_release_workflow_requires_the_tag_to_match_the_build_commit(self):
        workflow = (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        script = workflow.split("      - id: release\n", 1)[1].split("        run: |\n", 1)[1]
        script = textwrap.dedent(script.split("\n  ci:", 1)[0])
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            validate = work / "validate.sh"
            validate.write_text(script, encoding="utf-8", newline="\n")
            result = run_bash(
                f"""
                cd '{to_bash_path(work)}'
                git init --quiet
                printf '%s\\n' '[package]' 'version = "1.0.0"' > Cargo.toml
                git add Cargo.toml
                git -c user.name=Fixture -c user.email=fixture@example.com commit --quiet -m first
                git -c user.name=Fixture -c user.email=fixture@example.com tag -a v1.0.0 -m release
                export INPUT_TAG=v1.0.0 PUBLIC_KEY_HEX=fixture DEV_PUBLIC_KEY_HEX=dev
                export GITHUB_OUTPUT="$PWD/outputs"
                bash validate.sh
                grep -Fx 'tag=v1.0.0' "$GITHUB_OUTPUT"
                grep -Fx "commit=$(git rev-parse HEAD)" "$GITHUB_OUTPUT"
                git -c user.name=Fixture -c user.email=fixture@example.com commit --quiet --allow-empty -m second
                if bash validate.sh; then exit 1; fi
                test "$(wc -l <"$GITHUB_OUTPUT")" -eq 2
                """,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("release tag must point to the workflow commit", result.stderr)

    def test_online_release_rejects_versions_below_the_installed_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            installed = Path(tmp) / "vps-sub-meter"
            installed.write_text(
                '#!/bin/sh\nprintf "%s\\n" "vps-sub-meter 2.3.2"\n', encoding="utf-8", newline="\n"
            )
            installed.chmod(0o755)
            version_check = to_bash_path(REPO_ROOT / "scripts/release-checks.sh")
            installed_b = to_bash_path(installed)
            result = run_bash(
                f"""
                source '{version_check}'
                check_release_version 2.3.2 '{installed_b}'
                check_release_version 2.4.0-rc.1 '{installed_b}'
                if check_release_version 2.3.1 '{installed_b}'; then exit 1; fi
                if check_release_version 2.3.2-rc.1 '{installed_b}'; then exit 1; fi
                release_version_at_least 2.3.2-rc.10 2.3.2-rc.2
                if release_version_at_least 2.3.2-alpha10 2.3.2-alpha2; then exit 1; fi
                """,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stderr.count("拒绝在线降级"), 2)

    def test_release_binary_must_match_the_host_architecture(self):
        release_checks = to_bash_path(REPO_ROOT / "scripts/release-checks.sh")
        result = run_bash(
            f"""
            source '{release_checks}'
            native=$(dpkg --print-architecture)
            case "$native" in
              amd64) other=arm64 ;;
              arm64) other=amd64 ;;
              *) exit 77 ;;
            esac
            check_release_binary_arch /bin/sh "$native"
            if check_release_binary_arch /bin/sh "$other"; then exit 1; fi
            if check_release_binary_arch /dev/null "$native"; then exit 1; fi
            """,
        )
        if result.returncode == 77:
            self.skipTest("release artifacts are only available for amd64 and arm64")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr.count("不匹配"), 2)

    def test_signed_older_installer_manifest_is_rejected_before_payload_download(self):
        if run_bash("command -v jq >/dev/null").returncode != 0:
            self.skipTest("jq is required for the signed installer test")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            installed = work / "root/usr/local/bin/vps-sub-meter"
            installed.parent.mkdir(parents=True)
            installed.write_text(
                '#!/bin/sh\nprintf "%s\\n" "vps-sub-meter 2.3.2"\n', encoding="utf-8", newline="\n"
            )
            installed.chmod(0o755)
            stubs = work / "bin"
            stubs.mkdir()
            curl = stubs / "curl"
            curl.write_text(
                '#!/bin/bash\ncase "${@: -1}" in\n'
                '  https://fixture.example/manifest.json) cat manifest.json ;;\n'
                '  *) touch payload-requested; exit 1 ;;\nesac\n', encoding="utf-8", newline="\n"
            )
            curl.chmod(0o755)
            pack = to_bash_path(REPO_ROOT / "scripts/prepare-installer.py")
            result = run_bash(
                f"""
                cd '{to_bash_path(work)}'
                openssl genpkey -algorithm ED25519 -out fixture.pem
                public_key=$(openssl pkey -in fixture.pem -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \\n')
                VSM_RELEASE_PUBLIC_KEY_HEX="$public_key" python3 '{pack}' install.sh
                printf '%s' '{{"schema":1,"vps_sub_meter":{{"url":"https://fixture.example/payload","version":"2.3.1"}}}}' > canonical.json
                openssl pkeyutl -sign -inkey fixture.pem -rawin -in canonical.json -out fixture.sig
                jq --arg sig "$(base64 -w0 fixture.sig)" '. + {{signature:$sig}}' canonical.json > manifest.json
                PATH="$PWD/bin:$PATH" VSM_MANIFEST_URL=https://fixture.example/manifest.json bash install.sh --root "$PWD/root"
                """,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("拒绝在线降级", result.stderr)
            self.assertFalse((work / "payload-requested").exists())

    def test_release_upgrade_without_key_stops_before_download_or_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir(parents=True)
            marker = root / "unexpected-command-ran"
            for executable in ("curl", "cargo", "apt-get"):
                stub = fake_bin / executable
                stub.write_text(
                    f"#!/usr/bin/env bash\ntouch '{to_bash_path(marker)}'\nexit 99\n",
                    encoding="utf-8",
                    newline="\n",
                )
                stub.chmod(0o755)
            upgrade_sh = to_bash_path(REPO_ROOT / "scripts/upgrade.sh")
            res = run_bash(
                f"PATH='{to_bash_path(fake_bin)}':$PATH bash '{upgrade_sh}' --release-only",
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("未嵌入发布公钥", res.stderr)
            self.assertFalse(marker.exists())

    def test_net_sh_selective_sysctl_tune_and_safe_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            sysctl_dir = root / "fake_sysctl"
            fake_bin.mkdir(parents=True)
            sysctl_dir.mkdir(parents=True)
            ensure_test_jq(fake_bin)

            (sysctl_dir / "net.core.default_qdisc").write_text("pfifo_fast\n", encoding="utf-8", newline="\n")
            (sysctl_dir / "net.ipv4.tcp_congestion_control").write_text("cubic\n", encoding="utf-8", newline="\n")
            (sysctl_dir / "net.core.rmem_max").write_text("212992\n", encoding="utf-8", newline="\n")

            sysctl_dir_b = to_bash_path(sysctl_dir)
            (fake_bin / "sysctl").write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
dir="{sysctl_dir_b}"
if [[ "${{1:-}}" == "-n" ]]; then
  cat "${{dir}}/$2" 2>/dev/null || echo ""
elif [[ "${{1:-}}" == "-w" ]]; then
  kv="$2"
  k="${{kv%%=*}}"
  v="${{kv#*=}}"
  printf '%s\\n' "$v" > "${{dir}}/$k"
fi
""",
                encoding="utf-8",
                newline="\n",
            )

            net_sh = to_bash_path(REPO_ROOT / "scripts/net.sh")
            root_b = to_bash_path(root)
            res = run_bash(
                f"""
                chmod +x '{to_bash_path(fake_bin)}'/*
                export PATH='{to_bash_path(fake_bin)}':"$PATH"
                export VSM_ROOT='{root_b}'
                bash '{net_sh}' tune-sysctl --keys net.core.default_qdisc,net.ipv4.tcp_congestion_control
                """,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual((sysctl_dir / "net.core.default_qdisc").read_text().strip(), "fq")
            self.assertEqual((sysctl_dir / "net.ipv4.tcp_congestion_control").read_text().strip(), "bbr")
            self.assertEqual((sysctl_dir / "net.core.rmem_max").read_text().strip(), "212992")

            (sysctl_dir / "net.ipv4.tcp_congestion_control").write_text("reno\n", encoding="utf-8", newline="\n")
            res2 = run_bash(
                f"""
                export PATH='{to_bash_path(fake_bin)}':"$PATH"
                export VSM_ROOT='{root_b}'
                bash '{net_sh}' restore-sysctl
                """,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual((sysctl_dir / "net.core.default_qdisc").read_text().strip(), "pfifo_fast")
            self.assertEqual((sysctl_dir / "net.ipv4.tcp_congestion_control").read_text().strip(), "reno")

    def test_uninstall_preserves_untracked_or_external_cores_and_removes_managed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir(parents=True)
            ensure_test_jq(fake_bin)
            (root / "usr/local/bin").mkdir(parents=True)
            (root / "etc/vps-sub-meter").mkdir(parents=True)
            (root / "var/lib/vps-sub-meter").mkdir(parents=True)
            (root / "etc/sysctl.d").mkdir(parents=True)
            ext_xray = root / "usr/local/bin/xray"
            ext_sb = root / "usr/local/bin/sing-box"
            legacy_sysctl = root / "etc/sysctl.d/99-vps-sub-meter.conf"
            ext_xray.write_text("external-xray", encoding="utf-8")
            ext_sb.write_text("external-sb", encoding="utf-8")
            legacy_sysctl.write_text("net.ipv4.tcp_congestion_control = bbr\n", encoding="utf-8")

            uninstall_sh = to_bash_path(REPO_ROOT / "scripts/uninstall.sh")
            root_b = to_bash_path(root)
            res = run_bash(
                f"""
                chmod +x '{to_bash_path(fake_bin)}'/* 2>/dev/null || true
                export PATH='{to_bash_path(fake_bin)}':"$PATH"
                bash '{uninstall_sh}' --root '{root_b}' --yes --no-backup
                """
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(ext_xray.exists())
            self.assertTrue(ext_sb.exists())
            self.assertTrue(legacy_sysctl.exists())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir(parents=True)
            ensure_test_jq(fake_bin)
            managed_xray = root / "usr/local/lib/vps-sub-meter/bin/xray"
            external_sb = root / "usr/local/bin/sing-box"
            managed_xray.parent.mkdir(parents=True)
            external_sb.parent.mkdir(parents=True)
            managed_xray.write_text("managed-xray", encoding="utf-8")
            external_sb.write_text("external-sb", encoding="utf-8")
            (root / "var/lib/vps-sub-meter").mkdir(parents=True)
            (root / "var/lib/vps-sub-meter/host-state.json").write_text(
                """{
  "schema": 1,
  "accounts_created": [],
  "groups_created": [],
  "dirs_created": [],
  "units_managed": [],
  "cores": {
    "xray": {"ownership": "managed", "bin": "/usr/local/lib/vps-sub-meter/bin/xray"},
    "sing_box": {"ownership": "external", "bin": "/usr/local/bin/sing-box"}
  },
  "ufw_rules": [],
  "sysctl": {"managed_file": null, "keys": {}}
}
""",
                encoding="utf-8",
            )
            root_b = to_bash_path(root)
            res = run_bash(
                f"""
                chmod +x '{to_bash_path(fake_bin)}'/* 2>/dev/null || true
                export PATH='{to_bash_path(fake_bin)}':"$PATH"
                bash '{uninstall_sh}' --root '{root_b}' --yes --no-backup
                """
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(managed_xray.exists())
            self.assertTrue(external_sb.exists())

    def test_cores_sh_selective_ensure_external_reuse_and_managed_migration(self):
        cores_sh = to_bash_path(REPO_ROOT / "scripts/cores.sh")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir(parents=True)
            ensure_test_jq(fake_bin)
            # Fail loudly if curl is ever invoked for an unselected core!
            (fake_bin / "curl").write_text("#!/usr/bin/env bash\nexit 88\n", encoding="utf-8", newline="\n")

            # Seed legacy global xray & sing-box binaries reporting sufficient versions
            global_bin = root / "usr/local/bin"
            global_bin.mkdir(parents=True)
            (global_bin / "xray").write_text(
                "#!/usr/bin/env bash\necho 'Xray 26.11.9 (custom)'\n",
                encoding="utf-8",
                newline="\n",
            )
            (global_bin / "sing-box").write_text(
                "#!/usr/bin/env bash\necho 'sing-box version 1.14.2'\n",
                encoding="utf-8",
                newline="\n",
            )
            (root / "usr/local/share/xray").mkdir(parents=True)

            root_b = to_bash_path(root)
            fake_b = to_bash_path(fake_bin)
            # 1) Register external xray and run ensure --cores xray (sing-box untouched, curl never called)
            res1 = run_bash(
                f"""
                chmod +x '{fake_b}'/* '{root_b}/usr/local/bin/xray' '{root_b}/usr/local/bin/sing-box'
                export PATH='{fake_b}':"$PATH"
                bash '{cores_sh}' ensure --root '{root_b}' --cores xray --use-existing xray=/usr/local/bin/xray
                """,
            )
            self.assertEqual(res1.returncode, 0, res1.stderr)
            state1 = (root / "var/lib/vps-sub-meter/host-state.json").read_text(encoding="utf-8")
            self.assertIn('"external"', state1)
            self.assertFalse((root / "usr/local/lib/vps-sub-meter/bin/sing-box").exists())

            # 2) Migrate legacy globals into project-managed directory
            res2 = run_bash(
                f"""
                export PATH='{fake_b}':"$PATH"
                bash '{cores_sh}' ensure --root '{root_b}' --cores xray,sing-box --migrate-managed
                """,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertTrue((root / "usr/local/lib/vps-sub-meter/bin/xray").is_file())
            self.assertTrue((root / "usr/local/lib/vps-sub-meter/bin/sing-box").is_file())
            state2 = (root / "var/lib/vps-sub-meter/host-state.json").read_text(encoding="utf-8")
            self.assertIn('"managed"', state2)

    def test_ly_sh_cloudflared_version_cache_and_main_menu_update_notice(self):
        ly_lines = (REPO_ROOT / "scripts/ly.sh").read_text(encoding="utf-8").splitlines()
        self.assertEqual(ly_lines[-1], "main")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ly_lib = root / "ly_lib.sh"
            ly_lib.write_text("\n".join(ly_lines[:-1]) + "\n", encoding="utf-8", newline="\n")
            fake_bin = root / "bin"
            cache_dir = root / "cache"
            fake_bin.mkdir(parents=True)
            cache_dir.mkdir(parents=True)
            ensure_test_jq(fake_bin)

            cf_release = root / "cf-release"
            cf_dev = root / "cf-dev"
            cf_release.write_text(
                "#!/usr/bin/env bash\necho 'cloudflared version 2026.11.2 (built 2026-11-18-1748 UTC)'\n",
                encoding="utf-8",
                newline="\n",
            )
            cf_dev.write_text(
                "#!/usr/bin/env bash\necho 'cloudflared version DEV (built 2026-11-18)'\n",
                encoding="utf-8",
                newline="\n",
            )

            opt_cf = root / "opt/cf/cloudflared"
            managed_cf = root / "usr/local/lib/vps-sub-meter/bin/cloudflared"
            global_cf = root / "usr/local/bin/cloudflared"
            for p in (opt_cf, managed_cf, global_cf):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8", newline="\n")

            host_state = root / "var/lib/vps-sub-meter/host-state.json"
            host_state.parent.mkdir(parents=True, exist_ok=True)
            host_state.write_text(
                '{"cores":{"cloudflared":{"ownership":"external","bin":"/opt/cf/cloudflared"}}}\n',
                encoding="utf-8",
                newline="\n",
            )

            root_b = to_bash_path(root)
            ly_lib_b = to_bash_path(ly_lib)
            fake_b = to_bash_path(fake_bin)
            cache_b = to_bash_path(cache_dir)
            cf_release_b = to_bash_path(cf_release)
            cf_dev_b = to_bash_path(cf_dev)

            res = run_bash(
                f"""
                chmod +x '{cf_release_b}' '{cf_dev_b}' '{to_bash_path(opt_cf)}' '{to_bash_path(managed_cf)}' '{to_bash_path(global_cf)}'
                export PATH='{fake_b}':"$PATH"
                export XDG_CACHE_HOME='{cache_b}'
                set --
                set +e
                source '{ly_lib_b}'

                # 1. extract_cf_version
                v_rel=$(extract_cf_version '{cf_release_b}')
                [[ $v_rel == '2026.11.2' ]] || {{ echo "unexpected release ver: $v_rel" >&2; exit 11; }}
                v_dev=$(extract_cf_version '{cf_dev_b}' || true)
                [[ -z $v_dev ]] || {{ echo "unexpected dev ver: $v_dev" >&2; exit 12; }}

                # 2. read_version_cache (legacy cache missing cloudflared= vs fresh cache)
                now=$(date +%s)
                printf 'ts=%s\\nvsm=2.3.3\\nxray=26.11.9\\nsingbox=1.14.2\\nipv4=1.2.3.4\\n' "$now" >'{cache_b}/.vsm-ly-version-cache'
                if read_version_cache; then
                  echo "legacy cache without cloudflared key should be treated as stale" >&2
                  exit 13
                fi
                printf 'ts=%s\\nvsm=2.3.3\\nxray=26.11.9\\nsingbox=1.14.2\\ncloudflared=2026.12.0\\nipv4=1.2.3.4\\n' "$now" >'{cache_b}/.vsm-ly-version-cache'
                read_version_cache || {{ echo "fresh cache with cloudflared key should succeed" >&2; exit 14; }}
                [[ $LATEST_CF_VER == '2026.12.0' ]] || {{ echo "unexpected LATEST_CF_VER: $LATEST_CF_VER" >&2; exit 15; }}

                # 3. evaluate_update_flags
                CUR_VSM_VER='2.3.3'
                CUR_XRAY_VER='26.11.9'
                CUR_SB_VER='1.14.2'
                LATEST_VSM_VER='2.3.3'
                LATEST_XRAY_VER='26.11.9'
                LATEST_SB_VER='1.14.2'

                CUR_CF_VER='2026.11.2'
                LATEST_CF_VER='2026.12.0'
                evaluate_update_flags
                ((HAS_CF_UPDATE == 1)) || {{ echo "expected HAS_CF_UPDATE=1" >&2; exit 16; }}

                LATEST_CF_VER='2026.11.2'
                evaluate_update_flags
                ((HAS_CF_UPDATE == 0)) || {{ echo "expected HAS_CF_UPDATE=0 when equal" >&2; exit 17; }}

                LATEST_CF_VER='2026.12.0'
                for skip_ver in '未安装' '未知'; do
                  CUR_CF_VER=$skip_ver
                  evaluate_update_flags
                  ((HAS_CF_UPDATE == 0)) || {{ echo "expected HAS_CF_UPDATE=0 for $skip_ver" >&2; exit 18; }}
                done

                # 4. render_main_menu_body
                interactive=true
                color=false
                TERM_COLS=120
                TERM_LINES=40
                DASH_INITIALIZED=0
                VPS_INFO_LOADED=1

                CUR_CF_VER='2026.11.2'
                LATEST_CF_VER='2026.12.0'
                SVC_ARGO_STATE='运行中'
                evaluate_update_flags
                out_upd=$(render_main_menu_body 0)
                grep -Fq 'cloudflared: [运行中] v2026.11.2 → 新版 v2026.12.0' <<<"$out_upd" || {{ echo "missing update notice in:\n$out_upd" >&2; exit 19; }}

                LATEST_CF_VER='2026.11.2'
                evaluate_update_flags
                out_cur=$(render_main_menu_body 0)
                grep -Fq 'cloudflared: [运行中] v2026.11.2 (最新)' <<<"$out_cur" || {{ echo "missing latest badge in:\n$out_cur" >&2; exit 20; }}

                CUR_CF_VER='未安装'
                SVC_ARGO_STATE='未运行'
                LATEST_CF_VER='2026.12.0'
                evaluate_update_flags
                out_none=$(render_main_menu_body 0)
                grep -Fq 'cloudflared: [未运行] 未安装' <<<"$out_none" || {{ echo "missing uninstalled badge in:\n$out_none" >&2; exit 21; }}

                # 5. resolve_cf_bin
                root='{root_b}'
                prefix='{root_b}'
                p1=$(resolve_cf_bin)
                [[ $p1 == '{root_b}/opt/cf/cloudflared' ]] || {{ echo "unexpected host-state bin: $p1" >&2; exit 22; }}

                rm -f '{to_bash_path(opt_cf)}'
                p2=$(resolve_cf_bin)
                [[ $p2 == '{root_b}/usr/local/lib/vps-sub-meter/bin/cloudflared' ]] || {{ echo "unexpected managed bin: $p2" >&2; exit 23; }}

                rm -f '{to_bash_path(managed_cf)}'
                p3=$(resolve_cf_bin)
                [[ $p3 == '{root_b}/usr/local/bin/cloudflared' ]] || {{ echo "unexpected global bin: $p3" >&2; exit 24; }}

                rm -f '{to_bash_path(global_cf)}'
                if resolve_cf_bin >/dev/null; then
                  echo "expected resolve_cf_bin to fail when absent" >&2
                  exit 25
                fi
                """,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
