"""Restore exact released native SDK inputs using the shared curl transport.

The lock pins the original producer archives; this is not an SDK ABI probe.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tarfile
import zipfile

root = Path(__file__).resolve().parents[1]
profile = {"Linux": "linux-clang-x64", "Windows": "windows-llvm-mingw-x64"}[os.environ["RUNNER_OS"]]
lock = json.loads((root / "cmake/dependencies" / f"{profile}.json").read_text())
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
sdk_roots = []
for item in lock["inputs"]:
    if item["environment"] == "TURBOWASM_ROOT" and os.environ.get("RESTORE_TURBOWASM") == "OFF":
        continue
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
        sdk_roots.append(payload)
    print(f"{item['repository']} {item['version']} {item['sha256']}", flush=True)

if os.environ["RUNNER_OS"] == "Windows":
    # The Windows vcpkg release includes xxHash. The product also needs the
    # OpenSSL headers, UCRT import libraries and matching runtime DLLs.
    openssl = lock["openssl"]
    archive = archives / openssl["asset"]
    transport.verified_download(
        f"https://repo.msys2.org/mingw/clang64/{archive.name}", archive,
        openssl["sha256"], openssl["size"],
        initial_hosts=("repo.msys2.org",), redirect_hosts=("repo.msys2.org",),
    )
    subprocess.run([
        "cmake", "-E", "tar", "xf", str(archive), "--", "clang64/include/openssl",
        "clang64/lib/libcrypto.dll.a", "clang64/lib/libssl.dll.a",
        "clang64/bin/libcrypto-3-x64.dll", "clang64/bin/libssl-3-x64.dll",
    ], cwd=stage, check=True)
    openssl_root = stage / "clang64"
    env["OPENSSL_ROOT_DIR"] = openssl_root.as_posix()
    # tunnel_create loads Wintun from the executable directory before any
    # adapter is opened. Stage the published x64 runtime for the CTest job.
    wintun = lock["wintun"]
    archive = archives / wintun["asset"]
    transport.verified_download(
        f"https://www.wintun.net/builds/{archive.name}", archive,
        wintun["sha256"], wintun["size"],
        initial_hosts=("www.wintun.net",), redirect_hosts=("www.wintun.net",),
    )
    with zipfile.ZipFile(archive) as package:
        package.extract("wintun/LICENSE.txt", stage)
        runtime = package.extract("wintun/bin/amd64/wintun.dll", stage)
    env["WINTUN_DLL"] = Path(runtime).as_posix()
    dll_roots = [*sdk_roots, Path(env["VCPKG_INSTALLED_DIR"]) / lock["triplet"], openssl_root]
    with Path(os.environ["GITHUB_PATH"]).open("a", encoding="utf-8") as output:
        for directory in dll_roots:
            if (directory / "bin").is_dir():
                output.write(f"{directory / 'bin'}\n")
else:
    # TurboWasm's installed Config uses the producer's CNet root spelling.
    env["SALTSCORE_ROOT"] = env["SALTS_CNET_ROOT"]
    env["LD_LIBRARY_PATH"] = ":".join((path / "lib").as_posix() for path in sdk_roots)

with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as output:
    for name, value in env.items():
        output.write(f"{name}={value}\n")
