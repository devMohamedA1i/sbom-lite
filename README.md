# sec-sbom-lite

Generates minimal CycloneDX JSON SBOMs directly from Python requirements and Node manifests/lockfiles.
Written in Python for application security and software supply-chain safety, it runs locally and its test suite is fully testable offline.

## Problem

Security reviews need a component inventory without heavyweight scanners. This tool emits CycloneDX JSON from the files already in the repo.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Generate an SBOM:

```bash
sec-sbom-lite requirements.txt package-lock.json --output sbom.json
```

3. Scan a project directory:

```bash
sec-sbom-lite . --output sbom.json
```

## Architecture

Requirements pins and npm manifest/lock entries become CycloneDX library components with package URLs. Lockfile integrity hashes are preserved as SHA-512 when present; duplicates are removed by bom-ref.

## Usage

```python
from sec_sbom_lite import sbom_from_paths

sbom = sbom_from_paths(["requirements.txt"])
print(sbom["bomFormat"], len(sbom["components"]))
```

CLI flags: positional `paths` and `--output/-o`.

## License

Apache-2.0. See [LICENSE](LICENSE).
