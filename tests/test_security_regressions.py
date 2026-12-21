import json

from sec_sbom_lite.core import from_package_lock


def test_package_lock_v3_infers_names_and_keeps_multiple_versions(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "packages": {
                    "": {"name": "root", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.21", "integrity": "sha256-abc"},
                    "node_modules/a/node_modules/lodash": {"version": "4.17.15"},
                }
            }
        )
    )
    comps = from_package_lock(lock)
    refs = {c["bom-ref"] for c in comps}
    assert "lodash@4.17.21" in refs
    assert "lodash@4.17.15" in refs
