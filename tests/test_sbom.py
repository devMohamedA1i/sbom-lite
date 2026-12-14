import json

from sec_sbom_lite import from_package_json, from_requirements, sbom_from_paths


def test_requirements(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("requests==2.32.0\nhttpx>=0.27\n")
    comps = from_requirements(path)
    assert comps[0]["purl"] == "pkg:pypi/requests@2.32.0"


def test_package_json(tmp_path):
    path = tmp_path / "package.json"
    path.write_text(json.dumps({"dependencies": {"react": "^18.3.1"}}))
    comps = from_package_json(path)
    assert comps[0]["version"] == "18.3.1"


def test_sbom_combined(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.32.0\n")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"react": "18"}}))
    sbom = sbom_from_paths([tmp_path])
    assert sbom["bomFormat"] == "CycloneDX"
    assert {c["name"] for c in sbom["components"]} == {"requests", "react"}
