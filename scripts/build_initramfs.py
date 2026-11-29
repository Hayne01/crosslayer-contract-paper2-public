from __future__ import annotations

import argparse
import gzip
import os
from pathlib import Path
import platform
import shutil
import subprocess

INIT_SCRIPT = r'''#!/bin/sh
set -e
export PATH=/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
modprobe virtio_pci || true
modprobe virtio_blk || true
i=0
while [ ! -b /dev/vda ] && [ "$i" -lt 50 ]; do
  sleep 0.1
  i=$((i + 1))
done
[ -b /dev/vda ]
mode=populate-pause
fs=ext4
opts=
for token in $(cat /proc/cmdline); do
  case "$token" in
    crosslayer.mode=*) mode=${token#crosslayer.mode=} ;;
    crosslayer.fs=*) fs=${token#crosslayer.fs=} ;;
    crosslayer.opts=*) opts=${token#crosslayer.opts=} ;;
  esac
done
case "$fs" in
  ext4)
    modprobe ext4 || true
    modprobe jbd2 || true
    modprobe mbcache || true
    ;;
  xfs) modprobe xfs || true ;;
  f2fs) modprobe f2fs || true ;;
  *) echo "UNSUPPORTED_FILESYSTEM $fs"; exit 1 ;;
esac
if ! grep -qw "$fs" /proc/filesystems; then
  echo "FILESYSTEM_UNAVAILABLE $fs"
  dmesg | tail -n 30
  exit 1
fi
mkdir -p /mnt
if [ -n "$opts" ]; then
  mount -t "$fs" -o "$opts" /dev/vda /mnt
else
  mount -t "$fs" /dev/vda /mnt
fi
echo NBD_GUEST_READY
"/leveldb_worker" "$mode" /mnt/db
echo WORKER_FAILED
poweroff -f
'''


def copy_binary_with_libraries(root: Path, binary: Path, destination: Path) -> None:
    binary = binary.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink() or destination.exists():
        destination.unlink()
    shutil.copy2(binary, destination)
    dependencies = subprocess.check_output(
        ["ldd", str(binary)], text=True, stderr=subprocess.STDOUT
    )
    for line in dependencies.splitlines():
        for field in line.split():
            library = Path(field)
            if library.is_absolute() and library.is_file():
                target = root / str(library).lstrip("/\\")
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.exists():
                    shutil.copy2(library, target)


def parse_module_dependencies(output: str) -> list[Path]:
    sources: list[Path] = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] == "insmod":
            sources.append(Path(fields[1]).resolve())
    return sources


def copy_kernel_modules(root: Path, kernel_release: str, modprobe: Path) -> list[Path]:
    modules = (Path("/lib/modules") / kernel_release).resolve()
    if not modules.is_dir():
        raise FileNotFoundError(f"kernel modules not found: {modules}")
    requested = ("virtio_pci", "virtio_blk", "ext4", "jbd2", "mbcache", "xfs", "f2fs")
    sources: list[Path] = []
    for module in requested:
        dependencies = subprocess.check_output(
            [str(modprobe), "-S", kernel_release, "--show-depends", module],
            text=True,
        )
        sources.extend(parse_module_dependencies(dependencies))
    sources = list(dict.fromkeys(sources))
    for source in sources:
        if not source.is_file():
            raise FileNotFoundError(f"kernel module not found: {source}")
    destination = root / "lib" / "modules" / kernel_release
    destination.mkdir(parents=True, exist_ok=True)
    for source in sources:
        relative = source.relative_to(modules)
        if source.name.endswith(".zst"):
            relative = relative.with_suffix("")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.suffix == ".zst":
            with target.open("wb") as handle:
                subprocess.run(["zstd", "-d", "-q", "-c", str(source)], stdout=handle, check=True)
        else:
            shutil.copy2(source, target)
    for metadata in ("modules.builtin", "modules.builtin.modinfo", "modules.order"):
        source = modules / metadata
        if source.is_file():
            shutil.copy2(source, destination / metadata)
    return sources


def build_initramfs(output: Path, worker: Path, busybox: Path, kernel_release: str) -> None:
    root = output.parent / f"{output.stem}-root"
    if root.exists():
        shutil.rmtree(root)
    for directory in ("bin", "sbin", "dev", "proc", "sys", "tmp", "mnt", "lib", "lib64"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    shutil.copy2(busybox, root / "bin" / "busybox")
    applets = subprocess.check_output([str(busybox), "--list"], text=True).splitlines()
    for applet in applets:
        if applet == "modprobe":
            continue
        link = root / "bin" / applet
        if not link.exists():
            link.symlink_to("busybox")
    modprobe = Path(shutil.which("modprobe") or "")
    if not modprobe.is_file():
        raise FileNotFoundError("modprobe is required to load compressed kernel modules")
    copy_binary_with_libraries(root, modprobe, root / "bin" / "modprobe")
    shutil.copy2(worker, root / "leveldb_worker")
    copy_kernel_modules(root, kernel_release, modprobe)
    subprocess.run(["depmod", "-b", str(root), kernel_release], check=True)
    init = root / "init"
    init.write_text(INIT_SCRIPT, encoding="utf-8", newline="\n")
    init.chmod(0o755)
    archive = subprocess.Popen(
        ["cpio", "--null", "-o", "-H", "newc"],
        cwd=root,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert archive.stdin is not None and archive.stdout is not None
    paths = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
    payload = b"".join(os.fsencode(path) + b"\0" for path in paths)
    compressed, errors = archive.communicate(payload)
    if archive.returncode != 0:
        raise RuntimeError(errors.decode("utf-8", errors="replace"))
    with gzip.GzipFile(filename=str(output), mode="wb", compresslevel=6, mtime=0) as handle:
        handle.write(compressed)
    shutil.rmtree(root)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--busybox", type=Path)
    parser.add_argument("--kernel-release", default=platform.release())
    args = parser.parse_args()
    busybox = args.busybox or Path(shutil.which("busybox") or "")
    if not busybox.is_file():
        parser.error("busybox is required")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    build_initramfs(args.output.resolve(), args.worker.resolve(), busybox.resolve(), args.kernel_release)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
