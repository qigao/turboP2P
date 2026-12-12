#!/usr/bin/env python3
"""Restore the pinned prebuilt vcpkg_installed archive from qigao/vcpkg-cache."""

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]

PINNED = {
    "0.1.9": {
        "qigao-x64-windows-llvm-mingw": {
            "asset": "installed-qigao-x64-windows-llvm-mingw.tar.xz",
            "sha256": "55e2b2277bb8904607a67ffe3e7fa416cf7a23d8f932207a5707a624fefec706",
        }
    }
}


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="0.1.9", choices=sorted(PINNED))
    parser.add_argument(
        "--triplet",
        default="qigao-x64-windows-llvm-mingw",
        help="vcpkg triplet to restore",
    )
    parser.add_argument(
        "--dest",
        default=ROOT / "build/vcpkg-mingw",
        type=pathlib.Path,
        help="Destination directory for vcpkg_installed",
    )
    parser.add_argument(
        "--archives",
        default=ROOT / "build/sdk-archives",
        type=pathlib.Path,
    )
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    entry = PINNED[args.version].get(args.triplet)
    if not entry:
        parser.error(f"No pinned vcpkg-cache asset for {args.version}/{args.triplet}")

    args.dest = args.dest.resolve()
    args.archives = args.archives.resolve()
    if args.dest.exists():
        if not args.force:
            raise RuntimeError(f"Destination already exists (pass --force): {args.dest}")
        shutil.rmtree(args.dest)
    args.dest.parent.mkdir(parents=True, exist_ok=True)
    args.archives.mkdir(parents=True, exist_ok=True)

    filename = f"vcpkg-cache-{args.version}-{entry['asset']}"
    archive = args.archives / filename
    url = (
        f"https://github.com/qigao/vcpkg-cache/releases/download/"
        f"v{args.version}/{entry['asset']}"
    )
    if archive.exists():
        actual = sha256_file(archive)
        if actual != entry["sha256"]:
            raise RuntimeError(f"Cached archive SHA256 mismatch: {archive}")
    else:
        partial = archive.with_name(filename + ".part")
        if partial.exists():
            partial.unlink()
        subprocess.run(
            [
                "curl",
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--connect-timeout",
                "15",
                "--max-time",
                "600",
                url,
                "--output",
                str(partial),
            ],
            check=True,
        )
        actual = sha256_file(partial)
        if actual != entry["sha256"]:
            partial.unlink(missing_ok=True)
            raise RuntimeError(
                f"Downloaded vcpkg-cache SHA256 mismatch: expected {entry['sha256']}, got {actual}"
            )
        partial.rename(archive)

    with tempfile.TemporaryDirectory(prefix="vcpkg-cache-", dir=args.dest.parent) as tmp:
        stage = pathlib.Path(tmp)
        with tarfile.open(archive) as bundle:
            bundle.extractall(stage, filter="data")
        payload = stage / "vcpkg_installed"
        source = payload if payload.is_dir() else stage
        source.rename(args.dest)

    print(
        json.dumps(
            {
                "version": args.version,
                "triplet": args.triplet,
                "vcpkg_installed": args.dest.as_posix(),
                "sha256": entry["sha256"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
