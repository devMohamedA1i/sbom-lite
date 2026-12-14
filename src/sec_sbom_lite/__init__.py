"""Minimal CycloneDX SBOM generation."""

from .core import (
    build_sbom,
    from_package_json,
    from_package_lock,
    from_requirements,
    sbom_from_paths,
)

__version__ = "0.1.0"
__all__ = [
    "build_sbom",
    "from_package_json",
    "from_package_lock",
    "from_requirements",
    "sbom_from_paths",
]
