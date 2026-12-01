"""Decide whether a workflow run lost jobs only because no runner picked them up."""

import sys


def decide(jobs):
    raise NotImplementedError


def load_jobs(text):
    raise NotImplementedError


def main(argv):
    raise NotImplementedError


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
