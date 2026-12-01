"""Packaged systemd units must match what the daemons demand."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
UNITS = ROOT / "packaging" / "systemd"
LIMITS = ROOT / "crates" / "lodeline-proxy" / "src" / "limits.rs"


class ProxyUnitTests(unittest.TestCase):
    def test_state_dir_mode_is_0700(self):
        # lodeline-proxy rejects a state dir with any group/other bit (state_dir.rs).
        lines = (UNITS / "lodeline-proxy.service").read_text(encoding="utf-8").splitlines()
        self.assertIn("StateDirectoryMode=0700", lines)

    def test_stop_timeout_exceeds_shutdown_grace(self):
        # SIGTERM starts a drain bounded by shutdown_grace_secs; systemd must wait longer.
        unit = (UNITS / "lodeline-proxy.service").read_text(encoding="utf-8")
        timeout = re.search(r"^TimeoutStopSec=(\d+)$", unit, re.M)
        self.assertIsNotNone(timeout, "TimeoutStopSec is missing")
        grace = re.search(r"shutdown_grace_secs: (\d+),", LIMITS.read_text(encoding="utf-8"))
        self.assertIsNotNone(grace, "default shutdown_grace_secs not found in limits.rs")
        self.assertGreater(int(timeout.group(1)), int(grace.group(1)))


if __name__ == "__main__":
    unittest.main()
