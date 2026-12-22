"""Loads the cryptographic profile and RAN interface definitions from ``config/``.

Author: Rajib Dash
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

import yaml


def config_dir() -> Path:
    """Locate the YAML files: env override, then installed package, then repo checkout."""
    override = os.environ.get("RAN_PQC_CONFIG_DIR")
    if override:
        return Path(override)
    package_root = Path(__file__).resolve().parents[1]
    packaged = package_root / "config"
    return packaged if packaged.is_dir() else package_root.parent / "config"


def _load(name: str) -> Dict[str, Any]:
    with (config_dir() / name).open("r", encoding="utf-8") as fh:
        data: Dict[str, Any] = yaml.safe_load(fh)
    return data


_profiles_doc = _load("pqc_profiles.yaml")
_interfaces_doc = _load("ran_interfaces.yaml")

PROFILES: Dict[str, Dict[str, Any]] = _profiles_doc["profiles"]
INTERFACES: Dict[str, Dict[str, Any]] = _interfaces_doc["interfaces"]
TRANSPORT_OVERHEAD_BYTES: int = _interfaces_doc["transport_overhead_bytes"]
ADDITIONAL_PROHIBITED_PROFILES = frozenset(_profiles_doc["additional_prohibited_profiles"])
