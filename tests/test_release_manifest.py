"""Release completeness and archive-handling regressions for #221."""

import io
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import release_manifest as release

# The proxy is an experimental Linux-only release asset, so it builds for the two musl targets.
PROXY_TARGETS = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
NON_PROXY_TARGETS = tuple(t for t in release.TARGETS if t not in PROXY_TARGETS)
PROXY = "lodeline-proxy"


def packages_on(target):
    return [name for name in ("lodeline", "lodeline-manager", PROXY)
            if name != PROXY or target in PROXY_TARGETS]


def binaries_of(package):
    return {"lodeline": release.BINARIES, "lodeline-manager": ("lodeline-manager",),
            PROXY: (PROXY,)}[package]


PAIRS = [(name, target) for target in release.TARGETS
         for package in packages_on(target) for name in binaries_of(package)]


class ReleaseManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dist = self.root / "dist"
        self.dist.mkdir()
        self.version = "0.8.1"

    def archive(self, target, names=None, duplicate=False, symlink=False,
                windows_separators=False, package="lodeline"):
        names = names or binaries_of(package)
        path = self.dist / release.archive_name(self.version, target, package)
        prefix = f"{package}-{self.version}-{target}"
        entries = list(names) + ([names[0]] if duplicate else [])
        if path.suffix == ".zip":
            with zipfile.ZipFile(path, "w") as bundle:
                for name in entries:
                    member = f"{prefix}/{name}.exe"
                    if windows_separators:
                        member = member.replace("/", "\\")
                    info = zipfile.ZipInfo(member)
                    if symlink:
                        info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    bundle.writestr(info, name.encode())
        else:
            with tarfile.open(path, "w:gz") as bundle:
                for name in entries:
                    info = tarfile.TarInfo(f"{prefix}/{name}")
                    info.size = len(name)
                    if symlink:
                        info.type = tarfile.SYMTYPE
                        info.linkname = "../../outside"
                    bundle.addfile(info, io.BytesIO(name.encode()))
                outside = tarfile.TarInfo("../../outside")
                outside.size = 1
                bundle.addfile(outside, io.BytesIO(b"x"))
        return path

    def archives(self, target):
        for package in packages_on(target):
            self.archive(target, package=package)

    def manifest(self):
        return {"manifest": {"schema_version": 1, "git_sha": "test-sha", "artifacts": [
            {"name": name, "target": target, "blake3": "a" * 64} for name, target in PAIRS
        ]}, "signature": "test-signature"}

    def test_manager_version_follows_the_workspace_version(self):
        def version(path, section):
            text = (ROOT / path).read_text(encoding="utf-8")
            return re.search(rf'^\[{section}\]\n(?:.*\n)*?version = "([^"]+)"', text, re.M).group(1)

        # A release-prep PR that bumps the workspace must bump the console too.
        self.assertEqual(version("apps/manager/Cargo.toml", "package"),
                         version("Cargo.toml", re.escape("workspace.package")))

    def test_all_tar_and_zip_binaries_keep_canonical_names(self):
        for target in release.TARGETS:
            for package in packages_on(target):
                self.archive(target, windows_separators=True, package=package)
            files = release.extract_target(self.dist, self.version, target, self.root / "out")
            self.assertEqual(set(files), {name for name, t in PAIRS if t == target})
            self.assertIn("lodeline-manager", files)
            self.assertEqual(PROXY in files, target in PROXY_TARGETS)
            for name, path in files.items():
                self.assertEqual(path.read_bytes(), name.encode())
                self.assertEqual(path.suffix, ".exe" if "windows" in target else "")
        self.assertFalse((self.root / "outside").exists())

    def test_missing_binary_fails_for_each_archive_format(self):
        for target in (release.TARGETS[0], release.TARGETS[-1]):
            self.archive(target, names=release.BINARIES[:-1])
            with self.assertRaisesRegex(ValueError, "missing binaries"):
                release.extract_binaries(self.dist, self.version, target, self.root / "out")
            self.archive(target, names=["lodeline"], package="lodeline-manager")
            with self.assertRaisesRegex(ValueError, "missing binaries"):
                release.extract_binaries(self.dist, self.version, target, self.root / "out",
                                         "lodeline-manager")

    def test_duplicate_or_symlink_binary_is_rejected(self):
        for target in (release.TARGETS[0], release.TARGETS[-1]):
            with self.subTest(target=target):
                self.archive(target, duplicate=True)
                with self.assertRaisesRegex(ValueError, "duplicate binary"):
                    release.extract_binaries(self.dist, self.version, target, self.root / "duplicate")
                self.archive(target, symlink=True)
                with self.assertRaisesRegex(ValueError, "invalid binary member"):
                    release.extract_binaries(self.dist, self.version, target, self.root / "link")

    def test_missing_archive_never_invokes_signer(self):
        cases = [(package, release.TARGETS[-1]) for package in ("lodeline", "lodeline-manager")]
        cases += [(PROXY, target) for target in PROXY_TARGETS]
        for missing, target in cases:
            with self.subTest(missing=missing, target=target):
                for each in release.TARGETS:
                    self.archives(each)
                (self.dist / release.archive_name(self.version, target, missing)).unlink()
                with patch.object(release.subprocess, "run") as run:
                    with self.assertRaisesRegex(
                            ValueError, f"archive set mismatch: missing=\\[[^\\]]*'{missing}-"):
                        release.sign(self.dist, self.version, self.root / "key", "test-sha",
                                     "test-url")
                    run.assert_not_called()

    def test_proxy_archive_for_a_target_without_one_never_invokes_signer(self):
        for target in release.TARGETS:
            self.archives(target)
        (self.dist / f"{PROXY}-{self.version}-aarch64-apple-darwin.tar.gz").write_bytes(b"")
        with patch.object(release.subprocess, "run") as run:
            with self.assertRaisesRegex(
                    ValueError, re.escape(
                        "archive set mismatch: missing=[], extra="
                        f"['{PROXY}-{self.version}-aarch64-apple-darwin.tar.gz']")):
                release.sign(self.dist, self.version, self.root / "key", "test-sha", "test-url")
            run.assert_not_called()

    def test_proxy_archive_name_exists_only_for_linux_musl_targets(self):
        for target in PROXY_TARGETS:
            self.assertEqual(release.archive_name(self.version, target, PROXY),
                             f"{PROXY}-{self.version}-{target}.tar.gz")
        for target in NON_PROXY_TARGETS:
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError, "unsupported release target"):
                    release.archive_name(self.version, target, PROXY)

    def test_proxy_archive_holds_one_binary_and_rejects_duplicate_or_symlink(self):
        target = PROXY_TARGETS[0]
        self.archive(target, package=PROXY)
        files = release.extract_binaries(self.dist, self.version, target, self.root / "ok", PROXY)
        self.assertEqual(set(files), {PROXY})
        self.archive(target, duplicate=True, package=PROXY)
        with self.assertRaisesRegex(ValueError, "duplicate binary"):
            release.extract_binaries(self.dist, self.version, target, self.root / "dup", PROXY)
        self.archive(target, symlink=True, package=PROXY)
        with self.assertRaisesRegex(ValueError, "invalid binary member"):
            release.extract_binaries(self.dist, self.version, target, self.root / "link", PROXY)

    def test_signer_receives_every_pair_and_output_is_validated(self):
        for target in release.TARGETS:
            self.archives(target)

        def sign(command, **kwargs):
            artifacts = [command[i + 1] for i, arg in enumerate(command) if arg == "--artifact"]
            specs = [dict(part.split("=", 1) for part in artifact.split(","))
                     for artifact in artifacts]
            self.assertEqual(sorted((s["name"], s["target"]) for s in specs), sorted(PAIRS))
            self.assertEqual(len(specs), 37)
            for spec in specs:
                self.assertEqual(Path(spec["file"]).read_bytes(), spec["name"].encode())
            self.assertNotIn("SIGNING_KEY", kwargs["env"])
            Path(command[command.index("--out") + 1]).write_text(json.dumps(self.manifest()))

        with patch.object(release.subprocess, "run", side_effect=sign):
            release.sign(self.dist, self.version, self.root / "key", "test-sha", "test-url")
        release.validate_manifest(self.dist / "build-manifest.json", "test-sha")

    def test_manifest_rejects_missing_duplicate_wrong_commit_and_bad_hash(self):
        path = self.dist / "build-manifest.json"
        for case in ("missing", "duplicate", "commit", "hash", "exe-name", "no-manager", "no-proxy",
                     "proxy-on-macos", "proxy-on-windows", "proxy-twice"):
            with self.subTest(case=case):
                signed = self.manifest()
                manifest = signed["manifest"]
                if case == "missing":
                    manifest["artifacts"].pop()
                elif case == "duplicate":
                    manifest["artifacts"][-1] = manifest["artifacts"][0]
                elif case == "commit":
                    manifest["git_sha"] = "wrong"
                elif case == "hash":
                    manifest["artifacts"][0]["blake3"] = "bad"
                elif case == "no-proxy":
                    manifest["artifacts"] = [a for a in manifest["artifacts"] if a["name"] != PROXY]
                elif case in ("proxy-on-macos", "proxy-on-windows"):
                    target = NON_PROXY_TARGETS[0 if case == "proxy-on-macos" else -1]
                    manifest["artifacts"].append(
                        {"name": PROXY, "target": target, "blake3": "a" * 64})
                elif case == "proxy-twice":
                    manifest["artifacts"].append(
                        next(a for a in manifest["artifacts"] if a["name"] == PROXY))
                elif case == "no-manager":
                    manifest["artifacts"] = [a for a in manifest["artifacts"]
                                             if a["name"] != "lodeline-manager"]
                else:
                    manifest["artifacts"][-1]["name"] += ".exe"
                path.write_text(json.dumps(signed))
                with self.assertRaises(ValueError):
                    release.validate_manifest(path, "test-sha")

    def test_native_verification_requires_explicit_signature_rejection(self):
        target = release.TARGETS[-1]
        self.archives(target)
        manifest = self.dist / "build-manifest.json"
        manifest.write_text(json.dumps(self.manifest()))
        versions = []
        for code, message, accepted in (
            (1, "manifest verification failed: bad signature", True),
            (0, "manifest verification failed", False),
            (1, "unrelated failure", False),
        ):
            with self.subTest(code=code, message=message):
                def run(command, **kwargs):
                    name = Path(command[0]).name.removesuffix(".exe")
                    if command[1] == "--version":
                        versions.append(name)
                        return subprocess.CompletedProcess(command, 0, f"{name} {self.version}\n")
                    self.assertEqual(Path(command[0]).name, "lodeline.exe")
                    if Path(command[-1]) == manifest.resolve():
                        self.assertTrue(kwargs["check"])
                        return subprocess.CompletedProcess(command, 0)
                    modified = json.loads(Path(command[-1]).read_text())
                    self.assertNotEqual(modified["manifest"], self.manifest()["manifest"])
                    self.assertEqual(modified["signature"], self.manifest()["signature"])
                    return subprocess.CompletedProcess(command, code, message)

                with patch.object(release.subprocess, "run", side_effect=run):
                    if accepted:
                        release.verify(self.dist, self.version, target, "test-sha")
                    else:
                        with self.assertRaisesRegex(ValueError, "did not explicitly reject"):
                            release.verify(self.dist, self.version, target, "test-sha")
        self.assertNotIn(PROXY, versions)
        self.assertIn("lodeline-manager", versions)

    def test_native_verification_stops_on_wrong_version_or_failed_signature(self):
        target = release.TARGETS[0]
        self.archives(target)
        (self.dist / "build-manifest.json").write_text(json.dumps(self.manifest()))
        with patch.object(release.subprocess, "run", return_value=
                          subprocess.CompletedProcess([], 0, "lodeline 0.8.0")) as run:
            with self.assertRaisesRegex(ValueError, "lodeline version mismatch"):
                release.verify(self.dist, self.version, target, "test-sha")
            self.assertEqual(run.call_count, 1)
        with patch.object(release.subprocess, "run", side_effect=[
            subprocess.CompletedProcess([], 0, f"lodeline {self.version}"),
            subprocess.CompletedProcess([], 0, "lodeline-manager 0.0.0"),
        ]) as run:
            with self.assertRaisesRegex(ValueError, "lodeline-manager version mismatch"):
                release.verify(self.dist, self.version, target, "test-sha")
            self.assertTrue(run.call_args.args[0][0].endswith("lodeline-manager"))
        with patch.object(release.subprocess, "run", side_effect=[
            subprocess.CompletedProcess([], 0, f"lodeline {self.version}"),
            subprocess.CompletedProcess([], 0, f"lodeline-manager {self.version}"),
            subprocess.CompletedProcess([], 0, f"{PROXY} 0.0.0"),
        ]) as run:
            with self.assertRaisesRegex(ValueError, f"{PROXY} version mismatch"):
                release.verify(self.dist, self.version, target, "test-sha")
            self.assertTrue(run.call_args.args[0][0].endswith(PROXY))
            self.assertEqual(run.call_args.args[0][1], "--version")
        with patch.object(release.subprocess, "run", side_effect=[
            subprocess.CompletedProcess([], 0, f"lodeline {self.version}"),
            subprocess.CompletedProcess([], 0, f"lodeline-manager {self.version}"),
            subprocess.CompletedProcess([], 0, f"{PROXY} {self.version}"),
            subprocess.CalledProcessError(1, ["lodeline", "doctor"]),
        ]) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                release.verify(self.dist, self.version, target, "test-sha")
            self.assertEqual(run.call_count, 4)


SCRIPT = ROOT / "packaging" / "check_proxy_package.sh"
RPM_LISTING = """/usr/bin/lodeline-proxy
/usr/lib/systemd/system/lodeline-proxy.service
/etc/lodeline/proxy.yaml.example
/usr/lib/sysusers.d/lodeline-proxy.conf
"""
DEB_LISTING = """drwxr-xr-x root/root 0 2026-01-01 00:00 ./
-rwxr-xr-x root/root 100 2026-01-01 00:00 ./usr/bin/lodeline-proxy
-rw-r--r-- root/root 100 2026-01-01 00:00 ./usr/lib/systemd/system/lodeline-proxy.service
-rw-r--r-- root/root 100 2026-01-01 00:00 ./etc/lodeline/proxy.yaml.example
"""
GOOD_SCRIPTS = """systemd-sysusers /usr/lib/sysusers.d/lodeline-proxy.conf
systemctl daemon-reload
deb-systemd-helper update-state lodeline-proxy.service
deb-systemd-helper unmask lodeline-proxy.service
deb-systemd-helper was-enabled lodeline-proxy.service
systemctl preset lodeline-proxy.service
if systemctl is-enabled lodeline-proxy.service; then deb-systemd-invoke try-restart lodeline-proxy.service; fi
"""


class CheckProxyPackageTests(unittest.TestCase):
    def check(self, listing, scripts):
        with tempfile.TemporaryDirectory() as temp:
            files = Path(temp)
            (files / "listing").write_text(listing, encoding="utf-8")
            (files / "scripts").write_text(scripts, encoding="utf-8")
            return subprocess.run(
                ["sh", str(SCRIPT), "--listing", str(files / "listing"),
                 "--scripts", str(files / "scripts")], capture_output=True, text=True)

    def test_a_disabled_package_without_a_live_config_passes(self):
        for listing in (RPM_LISTING, DEB_LISTING):
            result = self.check(listing, GOOD_SCRIPTS)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_each_forbidden_shape_fails_with_its_reason(self):
        cases = {
            "live config (rpm)": (RPM_LISTING + "/etc/lodeline/proxy.yaml\n", GOOD_SCRIPTS, "live"),
            "live config (deb)": (DEB_LISTING + "-rw-r--r-- root/root 5 2026-01-01 00:00 ./etc/lodeline/proxy.yaml\n",
                                  GOOD_SCRIPTS, "live"),
            "enable": (RPM_LISTING, GOOD_SCRIPTS + "systemctl enable lodeline-proxy.service\n", "enable or start"),
            "enable now": (RPM_LISTING, GOOD_SCRIPTS + "systemctl --no-reload enable --now lodeline-proxy\n",
                           "enable or start"),
            "start": (RPM_LISTING, GOOD_SCRIPTS + "systemctl start lodeline-proxy.service\n", "enable or start"),
            "deb enable": (DEB_LISTING, GOOD_SCRIPTS + "deb-systemd-helper enable lodeline-proxy.service\n",
                           "enable or start"),
            "deb start": (DEB_LISTING, GOOD_SCRIPTS + "deb-systemd-invoke start lodeline-proxy.service\n",
                          "enable or start"),
            "semodule": (RPM_LISTING, GOOD_SCRIPTS + "semodule -i lodeline.pp\n", "SELinux"),
            "no unit": (RPM_LISTING.replace("/usr/lib/systemd/system/lodeline-proxy.service\n", ""),
                        GOOD_SCRIPTS, "unit"),
            "no example": (RPM_LISTING.replace("/etc/lodeline/proxy.yaml.example\n", ""),
                           GOOD_SCRIPTS, "example"),
            "no binary": (RPM_LISTING.replace("/usr/bin/lodeline-proxy\n", ""), GOOD_SCRIPTS, "binary"),
        }
        for name, (listing, scripts, reason) in cases.items():
            with self.subTest(name):
                result = self.check(listing, scripts)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)

    def test_the_scripts_cargo_deb_generates_for_a_disabled_unit_pass(self):
        generated = (ROOT / "tests" / "fixtures" / "cargo_deb_proxy_scripts.txt").read_text(encoding="utf-8")
        result = self.check(DEB_LISTING, generated)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_was_enabled_guard_for_the_same_unit_allows_its_enable(self):
        guarded = ("if deb-systemd-helper debian-installed lodeline-proxy.service; then\n"
                   "\tif deb-systemd-helper --quiet was-enabled lodeline-proxy.service; then\n"
                   "\t\tdeb-systemd-helper enable lodeline-proxy.service >/dev/null || true\n"
                   "\tfi\nfi\n")
        self.assertEqual(self.check(DEB_LISTING, guarded).returncode, 0)

    def test_an_enable_without_its_own_was_enabled_guard_fails(self):
        other = "lodeline-sender.service"
        cases = {
            "bare": "deb-systemd-helper enable lodeline-proxy.service\n",
            "other unit guard": f"if deb-systemd-helper --quiet was-enabled {other}; then\n"
                                "\tdeb-systemd-helper enable lodeline-proxy.service\nfi\n",
            "after the fi": "if deb-systemd-helper --quiet was-enabled lodeline-proxy.service; then\n"
                            "\ttrue\nfi\ndeb-systemd-helper enable lodeline-proxy.service\n",
            "inside another if": "if deb-systemd-helper --quiet was-enabled lodeline-proxy.service; then\n"
                                 "\tif [ -d /run/systemd/system ]; then\n"
                                 "\t\tdeb-systemd-helper enable lodeline-proxy.service\n\tfi\nfi\n",
            "else branch": "if deb-systemd-helper --quiet was-enabled lodeline-proxy.service; then\n"
                           "\ttrue\nelse\n\tdeb-systemd-helper enable lodeline-proxy.service\nfi\n",
            "systemctl enable now": "if deb-systemd-helper --quiet was-enabled lodeline-proxy.service; then\n"
                                    "\tsystemctl enable --now lodeline-proxy\nfi\n",
            "invoke start": "if deb-systemd-helper --quiet was-enabled lodeline-proxy.service; then\n"
                            "\tdeb-systemd-invoke start lodeline-proxy.service\nfi\n",
        }
        for name, scripts in cases.items():
            with self.subTest(name):
                result = self.check(DEB_LISTING, GOOD_SCRIPTS + scripts)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("enable or start", result.stderr)

    def test_try_restart_and_stop_still_pass(self):
        scripts = ("deb-systemd-invoke try-restart lodeline-proxy.service\n"
                   "deb-systemd-invoke stop lodeline-proxy.service\n")
        self.assertEqual(self.check(DEB_LISTING, scripts).returncode, 0)

    def test_a_missing_or_unknown_package_is_an_error(self):
        for args in ([], ["/nonexistent/lodeline-proxy.rpm"], ["pkg.tar"]):
            with self.subTest(args=args):
                result = subprocess.run(["sh", str(SCRIPT), *args], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)


WORKFLOW = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")


def steps(text):
    return re.split(r"\n(?=      - (?:name|uses): )", text)


class ReleaseWorkflowTests(unittest.TestCase):
    def test_proxy_packages_are_no_longer_removed_before_upload(self):
        self.assertNotIn("rm -f pkgs/lodeline-proxy", WORKFLOW)

    def test_packages_job_checks_each_proxy_package_before_upload(self):
        step = next(s for s in steps(WORKFLOW) if "check_proxy_package.sh" in s)
        self.assertIn("pkgs/lodeline-proxy", step)
        self.assertLess(WORKFLOW.index("check_proxy_package.sh"),
                        WORKFLOW.index("name: linux-packages-"))

    def test_proxy_tarball_is_built_only_on_musl_targets(self):
        packed = [s for s in steps(WORKFLOW) if "tar -czf" in s and "lodeline-proxy" in s]
        self.assertEqual(len(packed), 1)
        self.assertIn("endsWith(matrix.target, '-linux-musl')", packed[0])
        self.assertIn("lodeline-proxy-${ver}-", packed[0])
        for step in steps(WORKFLOW):
            if "shell: pwsh" in step:
                self.assertNotIn("lodeline-proxy", step)

    def test_release_notes_call_the_proxy_experimental_observe_only_and_linux_only(self):
        start = WORKFLOW.index("## Lodeline Proxy")
        section = WORKFLOW[start:WORKFLOW.index("\n          EOF", start)]
        for word in ("experimental", "observe", "Linux", "install.sh"):
            self.assertIn(word, section)

    def test_install_sh_does_not_offer_the_proxy(self):
        install = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertNotIn("lodeline-proxy", install)


if __name__ == "__main__":
    unittest.main()
