from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import time

from build_initramfs import build_initramfs
from nbd_server import NbdServer

DEFAULT_IMAGE_SIZE_MIB = {"ext4": 64, "xfs": 512, "f2fs": 256}


def find_kernel(release: str) -> Path:
    exact = Path("/boot") / f"vmlinuz-{release}"
    if exact.is_file():
        return exact
    raise FileNotFoundError(f"guest kernel not found: {exact}")


def run_command(command: list[str], *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=True, capture_output=True, text=True, timeout=timeout)


def is_current_missing_error(stderr: str) -> bool:
    return "does not exist (create_if_missing is false)" in stderr.lower()


def acknowledgement_state(lines: list[str]) -> tuple[bool, bool]:
    acknowledged = False
    durable = False
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict) or record.get("acknowledged") is not True:
            continue
        acknowledged = True
        durable = durable or record.get("sync") is True
    return acknowledged, durable


def expected_key_value(mode: str) -> tuple[str, str]:
    key = b"key-000000"
    value = (
        b"durable-before-crash"
        if mode == "populate-pause"
        else b"value-" + key + b"-" + b"x" * 32
    )
    return key.hex(), value.hex()


def acknowledgement_matches_expected(lines: list[str], mode: str) -> bool:
    expected_key, expected_value = expected_key_value(mode)
    key = bytes.fromhex(expected_key).decode("utf-8")
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (
            isinstance(record, dict)
            and record.get("acknowledged") is True
            and record.get("sync") is True
            and record.get("key") == key
            and record.get("value_hex") == expected_value
        ):
            return True
    return False


def has_expected_record(records: list[dict[str, object]], mode: str) -> bool:
    expected_key, expected_value = expected_key_value(mode)
    return any(
        record.get("key_hex") == expected_key
        and record.get("value_hex") == expected_value
        for record in records
    )


def has_ordered_markers(lines: list[str], markers: tuple[str, ...]) -> bool:
    position = 0
    for line in lines:
        if position < len(markers) and line == markers[position]:
            position += 1
    return position == len(markers)


def classify_recovery(
    *,
    mode: str,
    crash_ready: bool,
    durable_ack: bool,
    acknowledged_expected: bool,
    flush_count: int,
    current_exists: bool | None,
    scan_returncode: int | None,
    restart_returncode: int | None,
    current_missing_error: bool,
    restart_current_missing_error: bool,
    recovered_expected_record: bool,
    restart_recovered_expected_record: bool,
    repair_markers: bool,
) -> tuple[str, bool, bool]:
    common = crash_ready and durable_ack and acknowledged_expected and flush_count > 0
    violation = (
        common
        and mode == "repair-pause"
        and repair_markers
        and current_exists is False
        and scan_returncode != 0
        and restart_returncode != 0
        and current_missing_error
        and restart_current_missing_error
    )
    control = (
        common
        and mode == "populate-pause"
        and current_exists is True
        and scan_returncode == 0
        and restart_returncode == 0
        and recovered_expected_record
        and restart_recovered_expected_record
    )
    reachability = "T1_candidate" if violation else "control" if control else "evaluation_error"
    return reachability, violation, control


def namespace_state(path: Path) -> dict[str, object]:
    current = path / "CURRENT"
    current_target = None
    if current.is_file():
        try:
            current_target = current.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            pass
    return {
        "current_exists": current.is_file(),
        "current_target": current_target,
        "manifest_files": sorted(entry.name for entry in path.glob("MANIFEST-*")),
        "log_files": sorted(entry.name for entry in path.glob("*.log")),
        "entries": sorted(entry.name for entry in path.iterdir()) if path.is_dir() else [],
    }


def decode_mount_field(value: str) -> str:
    return (
        value.replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", "\\")
    )


def mount_state(path: Path) -> dict[str, str | None]:
    for line in Path("/proc/mounts").read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) >= 4 and Path(decode_mount_field(fields[1])) == path:
            return {"filesystem": fields[2], "options": fields[3]}
    return {"filesystem": None, "options": None}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=("populate-pause", "repair-pause"), default="populate-pause")
    parser.add_argument("--filesystem", choices=("ext4", "xfs", "f2fs"), default="ext4")
    parser.add_argument("--kernel-release")
    parser.add_argument("--mount-opts", default="")
    parser.add_argument("--size-mib", type=int)
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()
    guest_kernel_release = args.kernel_release or platform.release()
    size_mib = args.size_mib
    if size_mib is None:
        size_mib = DEFAULT_IMAGE_SIZE_MIB[args.filesystem]
    if size_mib <= 0:
        parser.error("--size-mib must be positive")
    output = args.output.resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        parser.error("output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    worker = args.worker.resolve()
    qemu = shutil.which("qemu-system-x86_64")
    busybox = shutil.which("busybox")
    mkfs = f"mkfs.{args.filesystem}"
    if qemu is None or busybox is None or shutil.which(mkfs) is None:
        parser.error(f"qemu-system-x86_64, busybox, and {mkfs} are required")
    environment = {
        "host_kernel_release": platform.release(),
        "guest_kernel_release": guest_kernel_release,
        "qemu_version": subprocess.check_output([qemu, "--version"], text=True).splitlines()[0],
        "filesystem": args.filesystem,
        "image_size_mib": size_mib,
        "mkfs_tool": mkfs,
        "mkfs_version": subprocess.check_output(
            [mkfs, "-V"], text=True, stderr=subprocess.STDOUT
        ).splitlines()[0],
    }
    image = output / "disk.img"
    with image.open("wb") as handle:
        handle.truncate(size_mib * 1024 * 1024)
    if args.filesystem == "ext4":
        format_command = [mkfs, "-F", "-q", str(image)]
    elif args.filesystem == "xfs":
        format_command = [mkfs, "-f", "-q", str(image)]
    else:
        format_command = [mkfs, "-f", str(image)]
    run_command(format_command)
    initramfs = output / "initramfs.cpio.gz"
    build_initramfs(initramfs, worker, Path(busybox), guest_kernel_release)
    kernel = output / "vmlinuz"
    run_command(["sudo", "install", "-m", "0644", str(find_kernel(guest_kernel_release)), str(kernel)])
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
        f"console=ttyS0 panic=-1 quiet crosslayer.mode={args.mode} crosslayer.fs={args.filesystem} crosslayer.opts={args.mount_opts}",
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
    with image.open("rb") as handle:
        disk_sha256_before_recovery = hashlib.file_digest(handle, "sha256").hexdigest()
    mountpoint = output / "recovered"
    mountpoint.mkdir()
    mounted = False
    scan_returncode: int | None = None
    scan_stdout = ""
    scan_stderr = ""
    restart_returncode: int | None = None
    restart_stdout = ""
    restart_stderr = ""
    namespace: dict[str, object] | None = None
    restart_namespace: dict[str, object] | None = None
    observed_mount: dict[str, str | None] | None = None
    restart_observed_mount: dict[str, str | None] | None = None
    try:
        run_command(["sudo", "mount", "-o", "loop", str(image), str(mountpoint)])
        mounted = True
        observed_mount = mount_state(mountpoint)
        if observed_mount["filesystem"] != args.filesystem:
            raise RuntimeError(f"mounted filesystem does not match request: {observed_mount}")
        namespace = namespace_state(mountpoint / "db")
        scan = subprocess.run(
            ["sudo", "-n", str(worker), "scan", str(mountpoint / "db")],
            capture_output=True,
            text=True,
            timeout=60,
        )
        scan_returncode = scan.returncode
        scan_stdout = scan.stdout
        scan_stderr = scan.stderr
        run_command(["sudo", "umount", str(mountpoint)])
        mounted = False
        run_command(["sudo", "mount", "-o", "loop", str(image), str(mountpoint)])
        mounted = True
        restart_observed_mount = mount_state(mountpoint)
        if restart_observed_mount["filesystem"] != args.filesystem:
            raise RuntimeError(
                f"remounted filesystem does not match request: {restart_observed_mount}"
            )
        restart_namespace = namespace_state(mountpoint / "db")
        restart = subprocess.run(
            ["sudo", "-n", str(worker), "scan", str(mountpoint / "db")],
            capture_output=True,
            text=True,
            timeout=60,
        )
        restart_returncode = restart.returncode
        restart_stdout = restart.stdout
        restart_stderr = restart.stderr
    finally:
        if mounted:
            run_command(["sudo", "umount", str(mountpoint)])
    (output / "namespace-before-recovery.json").write_text(
        json.dumps(namespace, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output / "namespace-before-restart.json").write_text(
        json.dumps(restart_namespace, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output / "scan.stdout.jsonl").write_text(scan_stdout, encoding="utf-8")
    (output / "scan.stderr.txt").write_text(scan_stderr, encoding="utf-8")
    (output / "restart.stdout.jsonl").write_text(restart_stdout, encoding="utf-8")
    (output / "restart.stderr.txt").write_text(restart_stderr, encoding="utf-8")
    acknowledged, durable_ack = acknowledgement_state(collected)
    acknowledged_expected = acknowledgement_matches_expected(collected, args.mode)
    recovered = [json.loads(line) for line in scan_stdout.splitlines() if line.strip()]
    recovered_expected_record = has_expected_record(recovered, args.mode)
    restart_recovered = [
        json.loads(line) for line in restart_stdout.splitlines() if line.strip()
    ]
    restart_recovered_expected_record = has_expected_record(restart_recovered, args.mode)
    nbd_stats = server.disk.stats()
    if server.error is not None:
        raise RuntimeError(f"NBD server failed: {server.error}")
    current_exists = namespace["current_exists"] if namespace is not None else None
    restart_current_exists = (
        restart_namespace["current_exists"] if restart_namespace is not None else None
    )
    current_missing_error = is_current_missing_error(scan_stderr)
    restart_current_missing_error = is_current_missing_error(restart_stderr)
    repair_markers = has_ordered_markers(
        collected, ("CURRENT_DELETED", "REPAIR_BEGIN", "REPAIR_RETURNED", "CRASH_READY")
    )
    reachability, violation_candidate, control_valid = classify_recovery(
        mode=args.mode,
        crash_ready=crash_ready,
        durable_ack=durable_ack,
        acknowledged_expected=acknowledged_expected,
        flush_count=nbd_stats["flush_count"],
        current_exists=current_exists,
        scan_returncode=scan_returncode,
        restart_returncode=restart_returncode,
        current_missing_error=current_missing_error,
        restart_current_missing_error=restart_current_missing_error,
        recovered_expected_record=recovered_expected_record,
        restart_recovered_expected_record=restart_recovered_expected_record,
        repair_markers=repair_markers,
    )
    summary = {
        "mode": args.mode,
        "filesystem": args.filesystem,
        "output_directory": output.name,
        "mount_options": args.mount_opts,
        "observed_mount": observed_mount,
        "disk_sha256_before_recovery": disk_sha256_before_recovery,
        "evidence_origin": "qemu_vm_with_flush_committed_nbd",
        "environment": environment,
        "reachability": reachability,
        "crash_ready": crash_ready,
        "acknowledged": acknowledged,
        "durable_ack_observed": durable_ack,
        "acknowledged_expected_record": acknowledged_expected,
        "repair_markers_observed": repair_markers,
        "nbd": nbd_stats,
        "namespace_before_recovery_scan": namespace,
        "current_exists_before_recovery_scan": current_exists,
        "scan_returncode": scan_returncode,
        "scan_stderr": scan_stderr,
        "current_missing_error": current_missing_error,
        "recovered_expected_record": recovered_expected_record,
        "restart_namespace_before_scan": restart_namespace,
        "restart_observed_mount": restart_observed_mount,
        "restart_current_exists_before_scan": restart_current_exists,
        "restart_scan_returncode": restart_returncode,
        "restart_scan_stderr": restart_stderr,
        "restart_current_missing_error": restart_current_missing_error,
        "restart_recovered_expected_record": restart_recovered_expected_record,
        "violation_candidate": violation_candidate,
        "control_valid": control_valid,
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if violation_candidate or control_valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
