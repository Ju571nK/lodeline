"""Decide whether a workflow run lost jobs only because no runner picked them up.

Input is the jobs JSON of one run attempt, as `gh api
repos/{repo}/actions/runs/{id}/attempts/{n}/jobs --paginate` prints it. Prints
RERUN and exits 0 when at least one job did not pass and every such job is a
no-runner cancel. A job still running counts as not passed. Prints NO and exits
1 otherwise, and exits 2 when the input cannot be read.
"""

import json
import sys
from datetime import datetime

MIN_WAIT_SECONDS = 600
PASSED = {"success", "skipped"}


def _seconds(job):
    try:
        start = datetime.fromisoformat(job["started_at"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(job["completed_at"].replace("Z", "+00:00"))
    except (KeyError, AttributeError, ValueError):
        return 0
    return (end - start).total_seconds()


def is_no_runner_cancel(job):
    """A job GitHub cancelled after it waited for a runner that never came.

    A superseded run is cancelled quickly and also has no steps, so the wait
    must be long. A cancel after any step started is a real stop.
    """
    return (
        job.get("conclusion") == "cancelled"
        and not job.get("runner_name")
        and not any(step.get("started_at") for step in job.get("steps") or [])
        and _seconds(job) >= MIN_WAIT_SECONDS
    )


def decide(jobs):
    unfinished_or_failed = [j for j in jobs if j.get("conclusion") not in PASSED]
    return bool(unfinished_or_failed) and all(
        is_no_runner_cancel(j) for j in unfinished_or_failed
    )


def load_jobs(text):
    """Join the objects `gh api --paginate` prints, one per page."""
    decoder = json.JSONDecoder()
    jobs, pos = [], 0
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return jobs
        page, pos = decoder.raw_decode(text, pos)
        jobs.extend(page["jobs"])


def main(argv):
    try:
        with open(argv[0], encoding="utf-8") as f:
            jobs = load_jobs(f.read())
    except (IndexError, OSError, ValueError, KeyError, TypeError) as err:
        print(f"unreadable jobs JSON: {err}", file=sys.stderr)
        return 2
    rerun = decide(jobs)
    print("RERUN" if rerun else "NO")
    return 0 if rerun else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
