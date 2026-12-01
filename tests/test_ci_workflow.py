"""ci.yml must run on the same paths for push and pull_request."""

from pathlib import Path
import re
import unittest

CI = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"


def trigger_paths(text, event):
    lines = text.splitlines()
    start = lines.index(f"  {event}:")
    paths = []
    in_paths = False
    for line in lines[start + 1 :]:
        if line and not line.startswith("    "):
            break
        if line.strip() == "paths:":
            in_paths = True
        elif in_paths:
            item = re.match(r"\s+- (.+)$", line)
            if item:
                paths.append(item.group(1).strip())
            elif line.strip() and not line.strip().startswith("#"):
                break
    return paths


class CiPathsTests(unittest.TestCase):
    def test_push_and_pull_request_paths_match(self):
        text = CI.read_text(encoding="utf-8")
        push = trigger_paths(text, "push")
        pull_request = trigger_paths(text, "pull_request")
        self.assertTrue(push, "no push paths parsed")
        self.assertEqual(push, pull_request)


if __name__ == "__main__":
    unittest.main()
