"""
targets.py - Central target registry for QNX fuzz harnesses.
"""

from __future__ import annotations

import os
from importlib import import_module
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class TargetSpec:
    name: str
    harness_module: str
    harness_class_name: str
    corpus_dirname: str
    crashes_subdir: str
    default_mode: str
    allowed_modes: tuple[str, ...]
    generator_script: str
    binary_env_var: str
    binary_default_relpath: str
    findings_subdir: str

    def corpus_dir(self, base: Path) -> Path:
        return base / self.corpus_dirname

    def crashes_dir(self, base: Path) -> Path:
        return base / "crashes" / self.crashes_subdir

    def findings_dir(self, base: Path) -> Path:
        return base / "findings" / self.findings_subdir

    def generator_path(self, base: Path) -> Path:
        return base / self.generator_script

    def harness_script_path(self, base: Path) -> Path:
        return base / f"{self.harness_module}.py"

    def binary_path(self, base: Path) -> Path:
        return Path(os.environ.get(self.binary_env_var, str(base / self.binary_default_relpath)))

    def load_harness_cls(self) -> type:
        module = import_module(self.harness_module)
        return getattr(module, self.harness_class_name)


TARGETS: dict[str, TargetSpec] = {
    "shmem": TargetSpec(
        name="shmem",
        harness_module="harness_shmem",
        harness_class_name="ShmemHarness",
        corpus_dirname="corpus_shmem",
        crashes_subdir="shmem",
        default_mode="full",
        allowed_modes=("factory", "data", "vread", "full"),
        generator_script="gen_corpus_shmem.py",
        binary_env_var="VDEV_SHMEM_SO",
        binary_default_relpath="bin_files/vdev-shmem.so.sym",
        findings_subdir="shmem",
    ),
    "vioblk": TargetSpec(
        name="vioblk",
        harness_module="harness_vioblk",
        harness_class_name="VioblkHarness",
        corpus_dirname="corpus_vioblk",
        crashes_subdir="vioblk",
        default_mode="full",
        allowed_modes=("vwrite", "vread", "full"),
        generator_script="gen_corpus_vioblk.py",
        binary_env_var="VDEV_VIOBLK_SO",
        binary_default_relpath="bin_files/vdev-virtio-blk.so.sym",
        findings_subdir="vioblk",
    ),
    "vionet": TargetSpec(
        name="vionet",
        harness_module="harness_vionet",
        harness_class_name="VionetHarness",
        corpus_dirname="corpus_vionet",
        crashes_subdir="vionet",
        default_mode="full",
        allowed_modes=("vwrite", "vread", "full"),
        generator_script="gen_corpus_vionet.py",
        binary_env_var="VDEV_VIONET_SO",
        binary_default_relpath="bin_files/vdev-virtio-net.so.sym",
        findings_subdir="vionet",
    ),
}


def get_target_spec(name: str) -> TargetSpec:
    try:
        return TARGETS[name]
    except KeyError as exc:
        raise ValueError(f"unknown target: {name}") from exc
