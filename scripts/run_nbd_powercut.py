from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import time

from build_initramfs import build_initramfs
from nbd_server import NbdServer


def find_kernel(release: str) -> Path:
    exact = Path("/boot") / f"vmlinuz-{release}"
    if exact.is_file():
        return exact
    candidates = sorted(Path("/boot").glob("vmlinuz-*"))
    if not candidates:
        raise FileNotFoundError("no guest kernel found under /boot")
    return candidates[-1]


def run_command(command: list[str], *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=True, capture_output=True, text=True, timeout=timeout)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=("populate-pause", "repair-pause"), default="populate-pause")
    parser.add_argument("--mount-opts", default="")
    parser.add_argument("--size-mib", type=int, default=64)
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        parser.error("output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    worker = args.worker.resolve()
    qemu = shutil.which("qemu-system-x86_64")
    busybox = shutil.which("busybox")
    if qemu is None or busybox is None:
        parser.error("qemu-system-x86_64 and busybox are required")
    image = output / "disk.img"
    with image.open("wb") as handle:
        handle.truncate(args.size_mib * 1024 * 1024)
    run_command(["mkfs.ext4", "-F", "-q", str(image)])
    initramfs = output / "initramfs.cpio.gz"
    build_initramfs(initramfs, worker, Path(busybox), platform.release())
    kernel = output / "vmlinuz"
    run_command(["sudo", "install", "-m", "0644", str(find_kernel(platform.release())), str(kernel)])
    server = NbdServer(image)
    server.start()
    guest_log = output / "guest.log"
    command = [
        qemu,
        "-machine",
        "accel=tcg",
        "-cpu",
        "max",
        "-m",
        "512",
        "-smp",
        "1",
        "-nodefaults",
        "-display",
        "none",
        "-serial",
        f"file:{guest_log}",
        "-monitor",
        "none",
        "-no-reboot",
        "-kernel",
        str(kernel),
        "-initrd",
        str(initramfs),
        "-append",
        f"console=ttyS0 panic=-1 quiet crosslayer.mode={args.mode} crosslayer.opts={args.mount_opts}",
        "-drive",
        f"file=nbd://127.0.0.1:{server.port},format=raw,if=virtio,cache=none",
    ]
    (output / "qemu-command.json").write_text(json.dumps(command, indent=2) + "\n", encoding="utf-8")
    qemu_stderr = output / "qemu.stderr.log"
    with qemu_stderr.open("wb") as error_handle:
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=error_handle)
    crash_ready = False
    deadline = time.monotonic() + args.timeout
    try:
        while True:
            guest_text = guest_log.read_text(encoding="utf-8", errors="replace") if guest_log.exists() else ""
            if "CRASH_READY" in guest_text:
                crash_ready = True
                break
            if process.poll() is not None:
                guest_tail = guest_text[-4000:]
                error_tail = qemu_stderr.read_text(encoding="utf-8", errors="replace")[-4000:]
                server_tail = f"NBD server error: {server.error}\n" if server.error is not None else ""
                raise RuntimeError(f"QEMU exited before CRASH_READY with code {process.returncode}: {server_tail}{error_tail}{guest_tail}")
            if time.monotonic() >= deadline:
                guest_tail = guest_text[-4000:]
                error_tail = qemu_stderr.read_text(encoding="utf-8", errors="replace")[-4000:]
                server_tail = f"NBD server error: {server.error}\n" if server.error is not None else ""
                raise TimeoutError(f"guest did not reach CRASH_READY: {server_tail}{error_tail}{guest_tail}")
            time.sleep(0.05)
        process.kill()
        process.wait(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        server.close()
    collected = guest_log.read_text(encoding="utf-8", errors="replace").splitlines()
    mountpoint = output / "recovered"
    mountpoint.mkdir()
    mounted = False
    scan_returncode: int | None = None
    scan_stdout = ""
    scan_stderr = ""
    current_exists: bool | None = None
    try:
        run_command(["sudo", "mount", "-o", "loop", str(image), str(mountpoint)])
        mounted = True
        current_exists = (mountpoint / "db" / "CURRENT").is_file()
        scan = subprocess.run([str(worker), "scan", str(mountpoint / "db")], capture_output=True, text=True, timeout=60)
        scan_returncode = scan.returncode
        scan_stdout = scan.stdout
        scan_stderr = scan.stderr
    finally:
        if mounted:
            run_command(["sudo", "umount", str(mountpoint)])
    (output / "scan.stdout.jsonl").write_text(scan_stdout, encoding="utf-8")
    (output / "scan.stderr.txt").write_text(scan_stderr, encoding="utf-8")
    acknowledged = any('"acknowledged":true' in line for line in collected)
    recovered = []
    for line in scan_stdout.splitlines():
        if line.strip():
            recovered.append(json.loads(line))
    expected_key = b"key-000000".hex()
    recovered_expected_key = any(record.get("key_hex") == expected_key for record in recovered)
    nbd_stats = server.disk.stats()
    if server.error is not None:
        raise RuntimeError(f"NBD server failed: {server.error}")
    violation_candidate = crash_ready and acknowledged and current_exists is False and scan_returncode != 0
    summary = {
        "mode": args.mode,
        "mount_options": args.mount_opts,
        "evidence_origin": "qemu_vm_with_flush_committed_nbd",
        "reachability": "T1_candidate" if violation_candidate else "control",
        "crash_ready": crash_ready,
        "durable_ack_observed": acknowledged,
        "nbd": nbd_stats,
        "current_exists_before_recovery_scan": current_exists,
        "scan_returncode": scan_returncode,
        "recovered_expected_key": recovered_expected_key,
        "violation_candidate": violation_candidate,
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if crash_ready and nbd_stats["flush_count"] > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
