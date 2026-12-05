import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def to_bash_path(path: Path) -> str:
    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    if drive and len(drive) == 1:
        tail = resolved.as_posix().split(":", 1)[1]
        return f"/mnt/{drive}{tail}"
    return resolved.as_posix()


def ensure_test_jq(fake_bin: Path) -> None:
    if shutil.which("jq"):
        return
    jq_shim = fake_bin / "jq"
    jq_shim.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == '-n':\n"
        "    vals = {}\n"
        "    i = 1\n"
        "    while i < len(args):\n"
        "        if args[i] == '--arg':\n"
        "            vals[args[i+1]] = args[i+2]; i += 3\n"
        "        elif args[i] == '--argjson':\n"
        "            vals[args[i+1]] = json.loads(args[i+2]); i += 3\n"
        "        else:\n"
        "            i += 1\n"
        "    obj = {\n"
        "        'domain': vals.get('domain', ''),\n"
        "        'status': vals.get('status', ''),\n"
        "        'source': vals.get('source', ''),\n"
        "        'provider': vals.get('provider', ''),\n"
        "        'attempted_at': vals.get('attempted_at', 0),\n"
        "        'last_success_at': vals.get('last_success_at'),\n"
        "        'consecutive_failures': vals.get('consecutive_failures', 0),\n"
        "        'detail': None if not vals.get('detail') else vals.get('detail'),\n"
        "        'error': None if not vals.get('error') else vals.get('error'),\n"
        "    }\n"
        "    print(json.dumps(obj))\n"
        "    sys.exit(0)\n"
        "sys.exit(0)\n",
        encoding="utf-8",
        newline="\n",
    )
    jq_shim.chmod(0o755)


def run_bash(script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(
        ["bash", "-c", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=merged,
    )
    return subprocess.CompletedProcess(
        proc.args,
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def gen_self_signed(cert_out: Path, key_out: Path, san_dns: str) -> None:
    cmd = (
        f'openssl ecparam -genkey -name prime256v1 -noout -out "{to_bash_path(key_out)}" && '
        f'openssl req -new -x509 -key "{to_bash_path(key_out)}" -days 30 '
        f'-subj "/CN={san_dns}" -addext "subjectAltName=DNS:{san_dns}" '
        f'-out "{to_bash_path(cert_out)}"'
    )
    res = run_bash(cmd)
    if res.returncode != 0:
        raise RuntimeError(f"openssl failed: {res.stderr}")


def gen_expired_cert(work: Path, cert_out: Path, key_out: Path, san_dns: str) -> None:
    ca_dir = work / "expired_ca"
    (ca_dir / "newcerts").mkdir(parents=True, exist_ok=True)
    (ca_dir / "index.txt").write_text("", encoding="utf-8")
    (ca_dir / "serial").write_text("01\n", encoding="utf-8")
    ca_key = ca_dir / "ca.key"
    ca_crt = ca_dir / "ca.crt"
    csr = ca_dir / "leaf.csr"
    cnf = ca_dir / "openssl.cnf"
    cnf.write_text(
        "[ca]\n"
        "default_ca = CA_default\n"
        "[CA_default]\n"
        f"dir = {to_bash_path(ca_dir)}\n"
        "database = $dir/index.txt\n"
        "new_certs_dir = $dir/newcerts\n"
        "serial = $dir/serial\n"
        "default_md = sha256\n"
        "policy = policy_any\n"
        "copy_extensions = copy\n"
        "[policy_any]\n"
        "commonName = supplied\n"
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "req_extensions = v3_req\n"
        "[dn]\n"
        f"CN = {san_dns}\n"
        "[v3_req]\n"
        f"subjectAltName = DNS:{san_dns}\n",
        encoding="utf-8",
        newline="\n",
    )
    cmd = (
        f'openssl ecparam -genkey -name prime256v1 -noout -out "{to_bash_path(ca_key)}" && '
        f'openssl req -new -x509 -key "{to_bash_path(ca_key)}" -days 3650 -subj "/CN=TestCA" '
        f'-out "{to_bash_path(ca_crt)}" && '
        f'openssl ecparam -genkey -name prime256v1 -noout -out "{to_bash_path(key_out)}" && '
        f'openssl req -new -key "{to_bash_path(key_out)}" -config "{to_bash_path(cnf)}" -out "{to_bash_path(csr)}" && '
        f'openssl ca -batch -config "{to_bash_path(cnf)}" -keyfile "{to_bash_path(ca_key)}" '
        f'-cert "{to_bash_path(ca_crt)}" -startdate 20200101000000Z -enddate 20200102000000Z '
        f'-in "{to_bash_path(csr)}" -out "{to_bash_path(cert_out)}"'
    )
    res = run_bash(cmd)
    if res.returncode != 0:
        raise RuntimeError(f"openssl expired cert failed: {res.stderr}")


class CertValidationTests(unittest.TestCase):
    def test_certificate_reload_records_only_successful_service_updates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert_dir = root / "sub.example.com"
            cert_dir.mkdir()
            (cert_dir / "fullchain.pem").write_text("certificate")
            (cert_dir / "privkey.pem").write_text("key")
            fake_bin = root / "bin"
            fake_bin.mkdir()
            commands = {
                "getent": "exit 0",
                "chown": "exit 0",
                "systemctl": (
                    'case "$1" in\n'
                    '  show) printf "loaded\\n";;\n'
                    '  try-restart) [[ $2 != vps-sub-meter-singbox.service || $FAIL_RELOAD == 0 ]];;\n'
                    '  try-reload-or-restart) exit 0;;\n'
                    '  *) exit 1;;\n'
                    'esac'
                ),
            }
            for name, body in commands.items():
                command = fake_bin / name
                command.write_text(f"#!/usr/bin/env bash\n{body}\n", newline="\n")
                command.chmod(0o755)
            env = {
                "PATH": f"{to_bash_path(fake_bin)}:{os.environ['PATH']}",
                "VSM_ROOT": "/",
                "VSM_BIN": to_bash_path(root / "no-vsm"),
                "CERT_BASE": to_bash_path(root),
                "CONFIG_FILE": to_bash_path(root / "no-config"),
                "FAIL_RELOAD": "1",
            }
            script = f'bash "{to_bash_path(REPO_ROOT / "scripts/cert.sh")}" reload sub.example.com'
            marker = cert_dir / ".loaded-fingerprint"
            self.assertNotEqual(run_bash(script, env).returncode, 0)
            self.assertFalse(marker.exists())
            retry = run_bash(script, {**env, "FAIL_RELOAD": "0"})
            self.assertEqual(retry.returncode, 0, retry.stderr)
            self.assertTrue(marker.is_file())

    def test_acme_bootstrap_rejects_unverified_archive_before_extracting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            stubs = {
                "curl": 'while [ "$1" != -o ]; do shift; done\nprintf %s fixture > "$2"',
                "tar": 'touch "$VSM_ROOT/tar-ran"',
            }
            for name, body in stubs.items():
                stub = fake_bin / name
                stub.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8", newline="\n")
                stub.chmod(0o755)

            result = run_bash(
                f"PATH='{to_bash_path(fake_bin)}':$PATH VSM_ROOT='{to_bash_path(root)}' "
                f"bash '{to_bash_path(REPO_ROOT / 'scripts/cert.sh')}' issue sub.example.com"
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("SHA-256 校验失败", result.stderr)
            self.assertFalse((root / "tar-ran").exists())

    def test_validate_pair_and_import_external_strict_checks(self) -> None:
        cert_sh = to_bash_path(REPO_ROOT / "scripts" / "cert.sh")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            valid_cert = src / "valid.crt"
            valid_key = src / "valid.key"
            gen_self_signed(valid_cert, valid_key, "sub.example.com")

            other_cert = src / "other.crt"
            other_key = src / "other.key"
            gen_self_signed(other_cert, other_key, "other.example.com")

            wrong_host_cert = src / "wrong_host.crt"
            wrong_host_key = src / "wrong_host.key"
            gen_self_signed(wrong_host_cert, wrong_host_key, "wrong.example.com")

            expired_cert = src / "expired.crt"
            expired_key = src / "expired.key"
            gen_expired_cert(src, expired_cert, expired_key, "sub.example.com")

            corrupt_cert = src / "corrupt.crt"
            corrupt_key = src / "corrupt.key"
            corrupt_cert.write_text("NOT A CERT\n", encoding="utf-8")
            corrupt_key.write_text("NOT A KEY\n", encoding="utf-8")

            env_cmd = f'VSM_ROOT="{to_bash_path(root)}" bash "{cert_sh}"'

            # 1. Valid pair passes
            ok = run_bash(
                f'{env_cmd} validate-pair sub.example.com "{to_bash_path(valid_cert)}" "{to_bash_path(valid_key)}"'
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            # 2. Mismatched key fails
            mismatch = run_bash(
                f'{env_cmd} validate-pair sub.example.com "{to_bash_path(valid_cert)}" "{to_bash_path(other_key)}"'
            )
            self.assertNotEqual(mismatch.returncode, 0)

            # 3. Corrupt PEM fails
            corrupt = run_bash(
                f'{env_cmd} validate-pair sub.example.com "{to_bash_path(corrupt_cert)}" "{to_bash_path(corrupt_key)}"'
            )
            self.assertNotEqual(corrupt.returncode, 0)

            # 4. Wrong domain fails
            wrong = run_bash(
                f'{env_cmd} validate-pair sub.example.com "{to_bash_path(wrong_host_cert)}" "{to_bash_path(wrong_host_key)}"'
            )
            self.assertNotEqual(wrong.returncode, 0)

            # 5. Expired cert fails
            expired = run_bash(
                f'{env_cmd} validate-pair sub.example.com "{to_bash_path(expired_cert)}" "{to_bash_path(expired_key)}"'
            )
            self.assertNotEqual(expired.returncode, 0)

            # 6. Import external succeeds & writes regular copies, then failed replacement preserves old valid cert
            link_cert = src / "live_fullchain.pem"
            link_key = src / "live_privkey.pem"
            try:
                link_cert.symlink_to(valid_cert)
                link_key.symlink_to(valid_key)
                cert_arg, key_arg = to_bash_path(link_cert), to_bash_path(link_key)
            except OSError:
                cert_arg, key_arg = to_bash_path(valid_cert), to_bash_path(valid_key)

            imp = run_bash(
                f'{env_cmd} import-external --no-reload sub.example.com "{cert_arg}" "{key_arg}"'
            )
            self.assertEqual(imp.returncode, 0, imp.stderr)

            dest_cert = root / "var/lib/vps-sub-meter/certificates/.external/sub.example.com/fullchain.pem"
            dest_key = root / "var/lib/vps-sub-meter/certificates/.external/sub.example.com/privkey.pem"
            self.assertTrue(dest_cert.is_file() and not dest_cert.is_symlink())
            self.assertTrue(dest_key.is_file() and not dest_key.is_symlink())
            saved_cert = dest_cert.read_bytes()
            saved_key = dest_key.read_bytes()

            bad_imp = run_bash(
                f'{env_cmd} import-external --no-reload sub.example.com "{to_bash_path(valid_cert)}" "{to_bash_path(other_key)}"'
            )
            self.assertNotEqual(bad_imp.returncode, 0)
            self.assertEqual(dest_cert.read_bytes(), saved_cert)
            self.assertEqual(dest_key.read_bytes(), saved_key)

    def test_renew_propagates_install_failure_and_writes_failed_status(self) -> None:
        cert_sh = to_bash_path(REPO_ROOT / "scripts" / "cert.sh")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "fake_bin"
            fake_bin.mkdir()
            ensure_test_jq(fake_bin)

            acme_dir = root / "root/.acme.sh/sub.example.com_ecc"
            acme_dir.mkdir(parents=True)
            (acme_dir / "fullchain.cer").write_text("dummy", encoding="utf-8")
            acme_sh = root / "root/.acme.sh/acme.sh"
            acme_sh.write_text(
                "#!/usr/bin/env bash\n"
                "case \"${1:-}\" in\n"
                "  --renew) exit 0 ;;\n"
                "  --install-cert) echo 'install permission denied' >&2; exit 3 ;;\n"
                "  *) exit 0 ;;\n"
                "esac\n",
                encoding="utf-8",
                newline="\n",
            )
            acme_sh.chmod(0o755)

            res = run_bash(
                f'PATH="{to_bash_path(fake_bin)}:$PATH" '
                f'VSM_ROOT="{to_bash_path(root)}" bash "{cert_sh}" renew sub.example.com'
            )
            self.assertEqual(res.returncode, 3, f"stdout={res.stdout}\nstderr={res.stderr}")
            status_file = root / "var/lib/vps-sub-meter/cert-renew-status.json"
            self.assertTrue(status_file.is_file())
            rec = json.loads(status_file.read_text(encoding="utf-8"))
            self.assertEqual(rec["domain"], "sub.example.com")
            self.assertEqual(rec["status"], "failed")
            self.assertEqual(rec["provider"], "acme")
            self.assertEqual(rec["consecutive_failures"], 1)


if __name__ == "__main__":
    unittest.main()
