from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_initramfs  # noqa: E402


@pytest.mark.skipif(os.name == "nt", reason="uses Linux absolute library paths")
def test_copy_binary_with_libraries_replaces_busybox_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    binary = tmp_path / "kmod"
    library = tmp_path / "libzstd.so.1"
    busybox = root / "bin" / "busybox"
    destination = root / "bin" / "modprobe"
    binary.write_bytes(b"distribution-kmod")
    library.write_bytes(b"zstd-library")
    busybox.parent.mkdir(parents=True)
    busybox.write_bytes(b"busybox")
    destination.symlink_to("busybox")
    monkeypatch.setattr(
        build_initramfs.subprocess,
        "check_output",
        lambda *args, **kwargs: f"libzstd.so.1 => {library} (0x0001)\n",
    )

    build_initramfs.copy_binary_with_libraries(root, binary, destination)

    assert not destination.is_symlink()
    assert destination.read_bytes() == b"distribution-kmod"
    assert busybox.read_bytes() == b"busybox"
    copied_library = root / str(library).lstrip("/")
    assert copied_library.read_bytes() == b"zstd-library"


def test_parse_module_dependencies_ignores_diagnostics() -> None:
    dependencies = build_initramfs.parse_module_dependencies(
        "insmod /lib/modules/test/kernel/drivers/virtio.ko.zst\n"
        "modprobe: diagnostic\n"
        "insmod /lib/modules/test/kernel/fs/xfs/xfs.ko.zst\n"
    )

    assert dependencies == [
        Path("/lib/modules/test/kernel/drivers/virtio.ko.zst").resolve(),
        Path("/lib/modules/test/kernel/fs/xfs/xfs.ko.zst").resolve(),
    ]
