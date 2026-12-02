"""Restore exact released Linux Clang x64 SDK inputs using the shared curl transport.

The lock pins the original producer archives; this is not an SDK ABI probe.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tarfile
import zipfile

root = Path(__file__).resolve().parents[1]
lock = json.loads((root / "cmake/dependencies/linux-clang-x64.json").read_text())
infra = root / "build/ci-infrastructure/vcpkg-cache"
spec = importlib.util.spec_from_file_location(
    "qigao_download", infra / "scripts/setup-compiler-toolchain.py"
)
transport = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transport)
stage = Path(os.environ["RUNNER_TEMP"]) / "turbop2p-split-sdk"
stage.mkdir()
archives = stage / "archives"
archives.mkdir()
env = {"VCPKG_TARGET_TRIPLET": lock["triplet"]}
library_paths = []
for item in lock["inputs"]:
    archive = archives / item["asset"]
    url = f"https://github.com/{item['repository']}/releases/download/v{item['version']}/{item['asset']}"
    transport.verified_download(url, archive, item["sha256"], item["size"])
    if archive.stat().st_size != item["size"]:
        raise ValueError(f"Wrong release archive size: {item['asset']}")
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != item["sha256"]:
            raise ValueError(f"Wrong release archive digest: {item['asset']}")
    destination = stage / item["repository"].split("/")[-1]
    destination.mkdir()
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as package:
            package.extractall(destination)
    else:
        with tarfile.open(archive, "r:*") as package:
            package.extractall(destination, filter="data")
    payload = (destination / item["payload"]).resolve(strict=True)
    root_variable = item["environment"]
    env[root_variable] = payload.as_posix()
    if root_variable.endswith("_ROOT"):
        env[root_variable.removesuffix("_ROOT") + "_VERSION"] = item["version"]
        library_paths.append((payload / "lib").as_posix())
    print(f"{item['repository']} {item['version']} {item['sha256']}", flush=True)

# TurboWasm's installed Config uses the producer's CNet root spelling.
# Both names refer to the exact same restored SaltsCNet archive.
env["SALTSCORE_ROOT"] = env["SALTS_CNET_ROOT"]
env["LD_LIBRARY_PATH"] = ":".join(library_paths)
with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as output:
    for name, value in env.items():
        output.write(f"{name}={value}\n")
