#!/usr/bin/env python3
"""Restore the pinned rweather/noise-c commit used by TurboP2P."""

import argparse
import pathlib
import subprocess
import sys

NOISE_C_REPO = "https://github.com/rweather/noise-c.git"
NOISE_C_COMMIT = "cfe25410979a87391bb9ac8d4d4bef64e9f268c6"
ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_DEST = ROOT / "build" / "vendor" / "noise-c"


def run_git(args, cwd=None):
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        check=True,
        capture_output=True,
        text=True,
    )


def verify_checkout(dest: pathlib.Path) -> None:
    head = run_git(["rev-parse", "HEAD"], cwd=dest).stdout.strip()
    if head != NOISE_C_COMMIT:
        raise RuntimeError(
            f"Noise-C HEAD mismatch: expected {NOISE_C_COMMIT}, got {head}"
        )
    status = run_git(
        ["status", "--porcelain", "--untracked-files=no"], cwd=dest
    ).stdout.strip()
    if status:
        raise RuntimeError(
            f"Noise-C checkout has modified tracked files:\n{status}"
        )
    header = dest / "include" / "noise" / "protocol.h"
    if not header.is_file():
        raise RuntimeError(f"Missing expected Noise-C header: {header}")


def restore(dest: pathlib.Path) -> None:
    if (dest / ".git").exists():
        try:
            verify_checkout(dest)
            print(f"Noise-C already restored at {dest} ({NOISE_C_COMMIT})")
            return
        except Exception:
            pass
        run_git(["fetch", "--depth", "1", "origin", NOISE_C_COMMIT], cwd=dest)
        run_git(["checkout", "--detach", NOISE_C_COMMIT], cwd=dest)
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        run_git(["init", str(dest)])
        run_git(["remote", "add", "origin", NOISE_C_REPO], cwd=dest)
        run_git(["fetch", "--depth", "1", "origin", NOISE_C_COMMIT], cwd=dest)
        run_git(["checkout", "--detach", NOISE_C_COMMIT], cwd=dest)
    verify_checkout(dest)
    print(f"Noise-C restored at {dest} ({NOISE_C_COMMIT})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--destination",
        type=pathlib.Path,
        default=DEFAULT_DEST,
        help="Destination directory for pinned rweather/noise-c checkout",
    )
    args = parser.parse_args()
    restore(args.destination.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
