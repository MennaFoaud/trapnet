import csv
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
RAW = REPO / "nilemed" / "raw"
CLEAN = REPO / "nilemed" / "clean"


def run(raw, out, map_path):
    command = [sys.executable, REPO / "anonymiser" / "anonymise.py", raw, out, "--map", map_path]
    return subprocess.run(command, capture_output=True, text=True)


def load(folder):
    data = {}
    for name in ("roles.csv", "firewall.csv"):
        with open(folder / name, newline="", encoding="utf-8") as f:
            data[name] = list(csv.DictReader(f))
    data["network.yaml"] = yaml.safe_load((folder / "network.yaml").read_text(encoding="utf-8"))
    return data


def file_bytes(folder):
    return {p.name: p.read_bytes() for p in folder.iterdir()}


@pytest.fixture
def done(tmp_path):
    """Run the anonymiser once on a copy of Maya's raw files."""
    shutil.copytree(RAW, tmp_path / "raw")
    result = run(tmp_path / "raw", tmp_path / "clean", tmp_path / "private" / "mapping.json")
    assert result.returncode == 0, result.stderr
    return tmp_path


def test_correct_output(done):
    assert load(done / "clean") == load(CLEAN)


def test_no_leaks(done):
    mapping = json.loads((done / "private" / "mapping.json").read_text(encoding="utf-8"))
    secrets = [real for table in mapping.values() for real in table]
    secrets += [m["admin_password"] for m in load(RAW)["network.yaml"]["machines"] if "admin_password" in m]
    secrets.append("nilemed")
    text = "\n".join(p.read_text(encoding="utf-8") for p in (done / "clean").iterdir()).lower()
    assert [s for s in secrets if s.lower() in text] == []


def test_same_label_everywhere(done):
    data = load(done / "clean")
    assert data["roles.csv"][0]["username"] == "FIN-MGR-01"
    assert data["network.yaml"]["machines"][1]["assigned_user"] == "FIN-MGR-01"


@pytest.mark.parametrize("map_name", ["mapping.json", "new.json"])
def test_repeatable(done, map_name):
    assert run(done / "raw", done / "again", done / "private" / map_name).returncode == 0
    assert file_bytes(done / "again") == file_bytes(done / "clean")


def test_new_employee(done):
    with open(done / "raw" / "roles.csv", "a", encoding="utf-8") as f:
        f.write("\nTest Person,t.person,t.person@nilemed.example,Finance,Staff,Finance,finance_share\n")
    assert run(done / "raw", done / "again", done / "private" / "mapping.json").returncode == 0
    before, after = load(done / "clean")["roles.csv"], load(done / "again")["roles.csv"]
    assert after[:-1] == before
    assert after[-1]["full_name"] == "USER-021"
    assert after[-1]["username"] == "FIN-STF-04"


def test_meaning_kept(done):
    before, after = load(RAW), load(done / "clean")

    def pick(rows, fields):
        return [[row[field] for field in fields] for row in rows]

    for name, fields in {
        "firewall.csv": ["rule_id", "port", "protocol", "action"],
        "roles.csv": ["department", "role", "groups", "can_access"],
    }.items():
        assert pick(before[name], fields) == pick(after[name], fields)
    for part, fields in {"zones": ["name"], "machines": ["type", "os", "zone"]}.items():
        assert pick(before["network.yaml"][part], fields) == pick(after["network.yaml"][part], fields)


def test_subnets_kept(done):
    network = load(done / "clean")["network.yaml"]
    subnets = {zone["name"]: zone["subnet"] for zone in network["zones"]}
    for machine in network["machines"]:
        assert machine["ip"].rsplit(".", 1)[0] + ".0/24" == subnets[machine["zone"]]


def test_missing_file(tmp_path):
    shutil.copytree(RAW, tmp_path / "raw")
    (tmp_path / "raw" / "firewall.csv").unlink()
    result = run(tmp_path / "raw", tmp_path / "clean", tmp_path / "mapping.json")
    assert result.returncode != 0
    assert "Missing file" in result.stderr
    assert not (tmp_path / "clean").exists()


def test_mapping_stays_private(done):
    assert sorted(p.name for p in (done / "clean").iterdir()) == ["firewall.csv", "network.yaml", "roles.csv"]
    assert run(done / "raw", done / "again", done / "again" / "mapping.json").returncode != 0


@pytest.mark.parametrize("source", ["NM-UNKNOWN", "10.99.1.5"])
def test_unknown_firewall_value_stops(done, source):
    with open(done / "raw" / "firewall.csv", "a", encoding="utf-8") as f:
        f.write(f"\n6,{source},any,22,tcp,allow,\n")
    result = run(done / "raw", done / "again", done / "private" / "mapping.json")
    assert f"firewall.csv rule 6: '{source}'" in result.stderr
    assert not (done / "again").exists()


def test_input_folder_is_never_overwritten(done):
    assert run(done / "raw", done / "raw", done / "private" / "mapping.json").returncode != 0
    assert file_bytes(done / "raw") == file_bytes(RAW)


def test_unknown_field_stops(done):
    path = done / "raw" / "network.yaml"
    text = path.read_text(encoding="utf-8").replace("os: debian_12,", "os: debian_12, note: ask Omar,", 1)
    path.write_text(text, encoding="utf-8")
    result = run(done / "raw", done / "again", done / "private" / "mapping.json")
    assert "unknown field" in result.stderr
    assert not (done / "again").exists()