"""scripts/ci/ci_no_runner.py reruns a run only when every failed job got no runner."""

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ci" / "ci_no_runner.py"
FIXTURES = ROOT / "tests" / "fixtures" / "ci_no_runner"

spec = importlib.util.spec_from_file_location("ci_no_runner", SCRIPT)
ci_no_runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_no_runner)


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))["jobs"]


def cancelled_job(jobs):
    return next(j for j in jobs if j["conclusion"] == "cancelled")


class DecideTests(unittest.TestCase):
    def test_release_run_that_lost_one_runner_is_rerun(self):
        jobs = fixture("release_46645397884_attempt1.json")
        self.assertEqual(cancelled_job(jobs)["steps"], [])
        self.assertTrue(ci_no_runner.decide(jobs))

    def test_packages_run_with_real_failures_is_not_rerun(self):
        jobs = fixture("packages_46601038419_attempt1.json")
        self.assertTrue(any(j["conclusion"] == "failure" for j in jobs))
        self.assertFalse(ci_no_runner.decide(jobs))

    def test_real_failure_next_to_a_no_runner_cancel_is_not_rerun(self):
        jobs = fixture("release_46645397884_attempt1.json")
        ok = next(j for j in jobs if j["conclusion"] == "success")
        ok["conclusion"] = "failure"
        self.assertFalse(ci_no_runner.decide(jobs))

    def test_cancel_after_a_step_started_is_not_rerun(self):
        jobs = fixture("release_46645397884_attempt1.json")
        cancelled_job(jobs)["steps"] = [
            {"name": "Set up job", "status": "completed",
             "conclusion": "success", "started_at": "2026-12-01T12:22:30Z"}
        ]
        self.assertFalse(ci_no_runner.decide(jobs))

    def test_cancel_after_a_runner_was_assigned_is_not_rerun(self):
        jobs = fixture("release_46645397884_attempt1.json")
        cancelled_job(jobs)["runner_name"] = "GitHub Actions 1"
        self.assertFalse(ci_no_runner.decide(jobs))

    def test_short_cancel_is_a_superseded_run_and_is_not_rerun(self):
        jobs = fixture("release_46645397884_attempt1.json")
        job = cancelled_job(jobs)
        job["completed_at"] = "2026-12-01T12:23:22Z"
        self.assertFalse(ci_no_runner.decide(jobs))

    def test_run_without_a_failed_job_is_not_rerun(self):
        jobs = fixture("release_46645397884_attempt1.json")
        cancelled_job(jobs)["conclusion"] = "success"
        self.assertFalse(ci_no_runner.decide(jobs))

    def test_job_still_running_is_not_rerun(self):
        jobs = fixture("release_46645397884_attempt1.json")
        ok = next(j for j in jobs if j["conclusion"] == "success")
        ok["status"] = "in_progress"
        ok["conclusion"] = None
        self.assertFalse(ci_no_runner.decide(jobs))

    def test_timed_out_job_is_not_rerun(self):
        jobs = fixture("release_46645397884_attempt1.json")
        job = cancelled_job(jobs)
        job["conclusion"] = "timed_out"
        self.assertFalse(ci_no_runner.decide(jobs))

    def test_no_jobs_is_not_rerun(self):
        self.assertFalse(ci_no_runner.decide([]))


class CliTests(unittest.TestCase):
    def run_cli(self, *files):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), *map(str, files)],
            capture_output=True, text=True,
        )

    def test_rerun_exits_zero_and_says_so(self):
        out = self.run_cli(FIXTURES / "release_46645397884_attempt1.json")
        self.assertEqual((out.returncode, out.stdout.strip()), (0, "RERUN"))

    def test_no_exits_one_and_says_so(self):
        out = self.run_cli(FIXTURES / "packages_46601038419_attempt1.json")
        self.assertEqual((out.returncode, out.stdout.strip()), (1, "NO"))

    def test_unreadable_json_exits_two(self):
        bad = FIXTURES / "does_not_exist.json"
        self.assertEqual(self.run_cli(bad).returncode, 2)

    def test_paginated_output_is_joined(self):
        page1 = {"jobs": fixture("release_46645397884_attempt1.json")[:8]}
        page2 = {"jobs": fixture("release_46645397884_attempt1.json")[8:]}
        joined = ci_no_runner.load_jobs(json.dumps(page1) + "\n" + json.dumps(page2))
        self.assertEqual(len(joined), 16)
        self.assertTrue(ci_no_runner.decide(joined))


if __name__ == "__main__":
    unittest.main()
