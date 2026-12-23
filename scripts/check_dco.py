"""Every commit of a pull request carries a Signed-off-by line for its author (Developer Certificate of Origin).

Usage: python scripts/check_dco.py BASE_SHA HEAD_SHA. Merge commits are skipped. Exit code 1 lists the commits
that need `git commit -s` (or `git rebase --signoff BASE`).
"""

from __future__ import annotations

import subprocess
import sys


def commits(base: str, head: str) -> list[tuple[str, str, str, str]]:
    out = subprocess.run(["git", "log", "--no-merges", "--format=%H%x1f%an%x1f%ae%x1f%B%x1e", f"{base}..{head}"],
                         check=True, capture_output=True, text=True).stdout
    rows = []
    for rec in out.split("\x1e"):
        rec = rec.strip("\n")
        if rec:
            sha, name, email, body = rec.split("\x1f", 3)
            rows.append((sha, name, email, body))
    return rows


def signed_off(name: str, email: str, body: str) -> bool:
    want = f"signed-off-by: {name} <{email}>".lower()
    return any(line.strip().lower() == want for line in body.splitlines())


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    missing = [(sha, name, email) for sha, name, email, body in commits(argv[1], argv[2])
               if not signed_off(name, email, body)]
    for sha, name, email in missing:
        print(f"{sha[:12]} needs: Signed-off-by: {name} <{email}>")
    if missing:
        print(f"\n{len(missing)} commit(s) without a sign-off. Add it with: git rebase --signoff {argv[1][:12]}"
              " && git push --force-with-lease\nSee CONTRIBUTING.md.")
        return 1
    print("Every commit is signed off.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
