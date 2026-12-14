#!/usr/bin/env python3
"""Restore pinned upstream Salts/TurboP2P SDK archives from GitHub Releases."""

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile


PROFILES = (
    "linux-clang-x64",
    "linux-clang-arm64",
    "macos-clang-arm64",
    "windows-llvm-mingw-x64",
    "windows-msvc-x64",
    "android-x64",
    "android-arm64",
)

ROOT = pathlib.Path(__file__).resolve().parents[2]
RELEASES = json.loads((ROOT / "slates/SDKReleases.json").read_text(encoding="utf-8"))


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def acquire_archive(archives: pathlib.Path, name: str, package: dict, profile: str):
    prefix = package.get("asset_prefix", name)
    extension = package.get("extension", "tar")
    asset_profile = package.get("asset_profiles", {}).get(profile, profile)
    filename = f"{prefix}-{package['version']}-{asset_profile}.{extension}"
    url = (
        f"https://github.com/{package['repository']}/releases/download/"
        f"v{package['version']}/{filename}"
    )
    archive = archives / filename
    expected_sha = package["sha256"][profile]
    if archive.exists():
        actual = sha256_file(archive)
        if actual != expected_sha:
            raise RuntimeError(
                f"Cached SDK archive SHA256 mismatch: {archive} "
                f"(expected {expected_sha}, got {actual})"
            )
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
                "300",
                url,
                "--output",
                str(partial),
            ],
            check=True,
        )
        actual = sha256_file(partial)
        if actual != expected_sha:
            partial.unlink(missing_ok=True)
            raise RuntimeError(
                f"Downloaded SDK archive SHA256 mismatch: {url} "
                f"(expected {expected_sha}, got {actual})"
            )
        partial.rename(archive)
    return archive, {
        "repository": package["repository"],
        "version": package["version"],
        "url": url,
        "sha256": expected_sha,
    }


def extract_zip_safe(archive: pathlib.Path, destination: pathlib.Path) -> None:
    resolved_dest = destination.resolve()
    with zipfile.ZipFile(archive, "r") as bundle:
        for info in bundle.infolist():
            member_path = pathlib.PurePosixPath(info.filename.replace("\\", "/"))
            if member_path.is_absolute() or ".." in member_path.parts:
                raise RuntimeError(f"Unsafe zip member path in {archive}: {info.filename}")
            target = (resolved_dest / pathlib.Path(*member_path.parts)).resolve()
            if target != resolved_dest and resolved_dest not in target.parents:
                raise RuntimeError(f"Zip entry escapes destination: {info.filename}")
        bundle.extractall(resolved_dest)


def extract_archive(archive: pathlib.Path, destination: pathlib.Path, extension: str) -> None:
    if extension == "zip":
        extract_zip_safe(archive, destination)
    else:
        with tarfile.open(archive) as bundle:
            if hasattr(tarfile, "data_filter"):
                bundle.extractall(destination, filter="data")
            else:
                bundle.extractall(destination)


def export_environment(roots: dict) -> None:
    github_env = os.environ.get("GITHUB_ENV")
    if not github_env:
        return
    environment = {name: root.as_posix() for name, root in roots.items()}
    libraries = os.pathsep.join((root / "lib").as_posix() for root in roots.values())
    loader = "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
    environment[loader] = libraries + (
        os.pathsep + os.environ[loader] if os.environ.get(loader) else ""
    )
    with open(github_env, "a", encoding="utf-8") as output:
        for name, value in environment.items():
            output.write(f"{name}={value}\n")
    github_path = os.environ.get("GITHUB_PATH")
    if os.name == "nt" and github_path:
        with open(github_path, "a", encoding="utf-8") as output:
            for root in roots.values():
                output.write(str(root / "bin") + "\n")
                output.write(str(root / "lib") + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sdk",
        default=None,
        type=pathlib.Path,
        help="Destination root directory for extracted SDKs (defaults to build/sdk/<profile>)",
    )
    parser.add_argument(
        "--archives",
        default=ROOT / "build/sdk-archives",
        type=pathlib.Path,
        help="Cache directory for downloaded release archives",
    )
    parser.add_argument(
        "--profile",
        default="windows-llvm-mingw-x64",
        choices=PROFILES,
    )
    parser.add_argument(
        "--sdk-set",
        default="salts",
        choices=[key for key in RELEASES if key not in ("schema", "default_profile")],
    )
    parser.add_argument(
        "--packages",
        nargs="+",
        help="Subset of packages to restore (defaults to all packages published for --profile)",
    )
    parser.add_argument(
        "--without-wasm",
        action="store_true",
        help="Skip restoring the optional turbowasm SDK (for *-nowasm presets)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing --sdk destination directory",
    )
    parser.add_argument("--export-env", action="store_true")
    args = parser.parse_args()

    packages = RELEASES[args.sdk_set]
    if args.packages:
        requested = args.packages
        for name in requested:
            if name not in packages or args.profile not in packages[name]["sha256"]:
                parser.error(
                    f"{name} has no pinned published SDK for {args.sdk_set}/{args.profile}"
                )
    else:
        requested = [
            name for name, pkg in packages.items() if args.profile in pkg["sha256"]
        ]
    if args.without_wasm:
        requested = [name for name in requested if name != "turbowasm"]

    args.sdk = (args.sdk if args.sdk is not None else ROOT / "build/sdk" / args.profile).resolve()
    args.archives = args.archives.resolve()
    if args.sdk.exists():
        if not args.force:
            raise RuntimeError(
                f"SDK destination already exists (pass --force to replace): {args.sdk}"
            )
        shutil.rmtree(args.sdk)
    args.sdk.parent.mkdir(parents=True, exist_ok=True)
    args.archives.mkdir(parents=True, exist_ok=True)

    receipt = {
        "schema": 1,
        "profile": args.profile,
        "sdk_set": args.sdk_set,
        "packages": {},
    }
    roots = {}
    with tempfile.TemporaryDirectory(
        prefix="turbop2p-sdk-", dir=args.sdk.parent
    ) as temporary:
        stage = pathlib.Path(temporary)
        for name in requested:
            package = packages[name]
            archive, receipt["packages"][name] = acquire_archive(
                args.archives, name, package, args.profile
            )
            destination = stage / name
            destination.mkdir()
            extract_archive(archive, destination, package.get("extension", "tar"))
            relative = pathlib.Path(name)
            if package.get("nested_profile_root"):
                asset_profile = package.get("asset_profiles", {}).get(
                    args.profile, args.profile
                )
                if (destination / asset_profile).is_dir():
                    relative = relative / asset_profile
            roots[package["environment"]] = args.sdk / relative
        (stage / "sdk-provenance.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        stage.rename(args.sdk)

    if args.export_env:
        export_environment(roots)
    print(
        json.dumps(
            {
                "roots": {key: value.as_posix() for key, value in roots.items()},
                **receipt,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
