"""Minimal CycloneDX SBOM generation from lock/manifest files."""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path


def _component(name, version, ptype, licenses=None, hashes=None):
    return {
        "type": "library",
        "bom-ref": f"{name}@{version}" if version else name,
        "name": name,
        "version": version or "",
        "purl": f"pkg:{ptype}/{name}" + (f"@{version}" if version else ""),
        "licenses": [{"license": {"id": lic}} for lic in (licenses or [])],
        "hashes": [{"alg": alg, "content": content} for alg, content in (hashes or {}).items()],
    }


def from_requirements(path):
    components = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:\[.*?\])?\s*(?:==\s*([^\s;]+))?", line)
        if match:
            components.append(_component(match.group(1), match.group(2) or "", "pypi"))
    return components


def from_package_json(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for section in ("dependencies", "devDependencies"):
        for name, version in (data.get(section) or {}).items():
            clean = str(version).lstrip("^~>=< ")
            out.append(_component(name, clean, "npm"))
    return out


def from_package_lock(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = {}
    for pkg_path, entry in (data.get("packages") or {}).items():
        if not isinstance(entry, dict):
            continue
        name = entry.get("name") or ""
        if not name and "node_modules/" in pkg_path:
            name = pkg_path.rsplit("node_modules/", 1)[-1]
        version = str(entry.get("version", ""))
        if not name:
            continue
        hashes = {}
        integrity = str(entry.get("integrity", ""))
        for prefix, alg in (("sha512-", "SHA-512"), ("sha384-", "SHA-384"), ("sha256-", "SHA-256")):
            if integrity.startswith(prefix):
                hashes[alg] = integrity[len(prefix) :]
                break
        comp = _component(name, version, "npm", hashes=hashes)
        out[comp["bom-ref"]] = comp
    return list(out.values())


def build_sbom(components, metadata=None):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata or {"component": {"type": "application", "name": "app"}},
        "components": sorted(components, key=lambda c: c.get("name", "").lower()),
    }


def sbom_from_paths(paths):
    components = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for candidate in ("requirements.txt", "package-lock.json", "package.json"):
                child = path / candidate
                if child.exists():
                    components.extend(sbom_from_paths([child])["components"])
            continue
        if path.name == "requirements.txt":
            components.extend(from_requirements(path))
        elif path.name == "package-lock.json":
            components.extend(from_package_lock(path))
        elif path.name == "package.json":
            components.extend(from_package_json(path))
        else:
            raise ValueError(f"unsupported SBOM input: {path}")
    seen = {}
    for comp in components:
        seen.setdefault(comp["bom-ref"], comp)
    return build_sbom(list(seen.values()))
