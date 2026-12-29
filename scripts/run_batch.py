#!/usr/bin/env python3
"""Run teardown pipeline (scheduled RSS or MANUAL_URLS) and commit/push in one place."""
import datetime
import os
import re
import subprocess
import sys
import time


def commit_and_push(label: str) -> bool:
    st = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, check=False)
    if not st.stdout.strip():
        print(f"[INFO] No library changes to commit ({label}).", flush=True)
        return True
    subprocess.run(["git", "add", "-A", "teardowns/", "data/", "README.md"], check=True)
    commit_res = subprocess.run(
        ["git", "commit", "-m", f"chore(rnd): add vetted threat research teardown ({label})"],
        check=False,
    )
    if commit_res.returncode != 0:
        print(f"[ERROR] git commit failed for {label}.", flush=True)
        return False
    for attempt in (1, 2, 3):
        r1 = subprocess.run(["git", "pull", "--rebase", "origin", "main"], check=False)
        r2 = subprocess.run(["git", "push"], check=False)
        if r1.returncode == 0 and r2.returncode == 0:
            return True
        time.sleep(attempt * 3)
    print(f"[ERROR] Push failed for {label} after 3 attempts.", flush=True)
    return False


def main() -> int:
    raw = os.environ.get("MANUAL_URLS", "").strip()
    if not raw:
        rc = subprocess.run([sys.executable, "-u", "scripts/run_teardown.py"], check=False).returncode
        if rc != 0:
            return rc
        today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        return 0 if commit_and_push(today) else 1
    urls = [u.strip() for u in re.split(r"\s+", raw) if u.strip()]
    failed = 0
    push_failed = 0
    for i, url in enumerate(urls, 1):
        print(f"\n=== [{i}/{len(urls)}] {url} ===", flush=True)
        env = os.environ.copy()
        env["MANUAL_URL"] = url
        rc = subprocess.run([sys.executable, "-u", "scripts/run_teardown.py"], env=env, check=False).returncode
        if rc == 0:
            if not commit_and_push(f"{i}/{len(urls)}"):
                push_failed += 1
        else:
            print(f"[WARN] Non-zero exit ({rc}) for {url}", flush=True)
            failed += 1
    if push_failed:
        print(f"[ERROR] {push_failed} per-article push(es) failed.", flush=True)
        return 1
    if failed and failed == len(urls):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
