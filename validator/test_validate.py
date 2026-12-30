"""Run from the main folder: python -m pytest validator"""
import csv
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
CLEAN = ROOT / "nilemed" / "clean"
RAW = ROOT / "nilemed" / "raw"
BROKEN = ROOT / "nilemed" / "broken"
SELECTIONS = ROOT / "nilemed" / "selections"


def run(*args, command="files", script=ROOT / "validator" / "validate.py"):
    result = subprocess.run([sys.executable, script, command, *args],
                            capture_output=True, text=True)
    assert result.stderr == ""
    return result.returncode, result.stdout


def problems(output):
    """{(file, where, rule)} from lines such as: REJECTED  roles.csv  line 3  P2  reason"""
    return {tuple(line.split("  ")[1:4]) for line in output.splitlines()
            if not line.startswith("ACCEPTED")}


def test_clean_set_is_accepted_and_unchanged():
    before = {p: p.read_bytes() for p in CLEAN.iterdir()}
    code, output = run(CLEAN)
    assert code == 0, output
    assert output == "ACCEPTED  4 zones, 7 machines, 5 departments, 5 firewall rules\n"
    assert before == {p: p.read_bytes() for p in CLEAN.iterdir()}


# Each row breaks one thing in a copy of clean/: file, old text, new text, where, rule.
# SECRET marks a wrong value, so we can check that it is never printed.
CASES = [
    ("roles.csv", "department,", "", "line 1", "F4"),
    ("roles.csv", "can_access", "can_access,SECRET", "line 1", "F4"),
    ("roles.csv", "finance_share\nUSER-002", "finance_share,SECRET\nUSER-002", "line 2", "F4"),
    ("network.yaml", ", ip: 10.10.10.21", "", "machine 2 ip", "F4"),
    ("network.yaml", "admin_password: REMOVED", "SECRET: x", "machine 7", "F4"),
    ("roles.csv", ",Finance,Manager,", ",Finance,SECRET,", "line 2", "F5"),
    ("firewall.csv", "445,tcp,allow", "445,tcp,SECRET", "line 2", "F5"),
    ("firewall.csv", ",445,", ",70000,", "line 2", "F5"),
    ("firewall.csv", ",445,", ",0,", "line 2", "F5"),
    ("firewall.csv", "203.0.113.1,", "203.0.113.999,", "line 5", "F5"),
    ("network.yaml", "debian_13", "SECRET", "machine 6 os", "F5"),
    ("network.yaml", "name: dmz", "name: SECRET", "zone 3 name", "F5"),
    ("network.yaml", "ip: 10.10.10.21", "ip: 10.10", "machine 2 ip", "F5"),
    ("network.yaml", "depends_on: [SERVER-03]", "depends_on: SERVER-03", "machine 6 depends_on", "F5"),
    ("roles.csv", "USER-002", "SECRET", "line 3", "P1"),
    ("roles.csv", "FIN-STF-01", "SECRET", "line 3", "P1"),
    ("firewall.csv", "SERVER-02", "SECRET", "line 5", "P1"),
    ("network.yaml", "name: PC-02", "name: SECRET", "machine 3 name", "P1"),
    ("network.yaml", "assigned_user: SAL-STF-01", "assigned_user: SECRET", "machine 3 assigned_user", "P1"),
    ("network.yaml", "depends_on: [SERVER-03]", "depends_on: [SECRET]", "machine 6 depends_on", "P1"),
    ("roles.csv", "user002@example.invalid", "user002@SECRET.com", "line 3", "P2"),
    ("roles.csv", "user002@example.invalid", "SECRET@example.invalid", "line 3", "P2"),
    ("firewall.csv", "203.0.113.1,", "8.8.8.8,", "line 5", "P3"),
    ("firewall.csv", "203.0.113.1,", "198.51.100.25,", "line 5", "P3"),
    ("network.yaml", "ip: 10.10.10.21", "ip: 8.8.8.8", "machine 2 ip", "P3"),
    ("network.yaml", "10.10.30.0/24", "8.8.8.0/24", "zone 3 subnet", "P3"),
    ("network.yaml", "admin_password: REMOVED", "admin_password: SECRET", "machine 7 admin_password", "P4"),
    ("network.yaml", "company.local", "SECRET.local", "domain", "P5"),
    ("firewall.csv", "445,tcp,allow,", "445,tcp,allow,SECRET", "line 2", "P5"),
    ("firewall.csv", "1,users,", "1,guests,", "line 2", "C1"),
    ("firewall.csv", "SERVER-02", "SERVER-99", "line 5", "C1"),
    ("network.yaml", "zone: dmz", "zone: SECRET", "machine 6 zone", "C2"),
    ("network.yaml", "ip: 10.10.20.11", "ip: 10.10.30.12", "machine 4 ip", "C2"),
    ("network.yaml", "assigned_user: SAL-STF-01", "assigned_user: SAL-STF-99", "machine 3 assigned_user", "C3"),
    ("network.yaml", "depends_on: [SERVER-03]", "depends_on: [SERVER-99]", "machine 6 depends_on", "C3"),
    ("roles.csv", "USER-002", "USER-001", "line 3", "C4"),
    ("roles.csv", "FIN-STF-01", "FIN-MGR-01", "line 3", "C4"),
    ("firewall.csv", "2,dmz", "1,dmz", "line 3", "C4"),
    ("network.yaml", "name: PC-02", "name: PC-01", "machine 3 name", "C4"),
    ("network.yaml", "ip: 10.10.10.22", "ip: 10.10.10.21", "machine 3 ip", "C4"),
]


@pytest.mark.parametrize("file, old, new, where, rule", CASES)
def test_one_mistake_gives_one_rule(tmp_path, file, old, new, where, rule):
    shutil.copytree(CLEAN, tmp_path, dirs_exist_ok=True)
    text = (tmp_path / file).read_text(encoding="utf-8")
    assert old in text
    (tmp_path / file).write_text(text.replace(old, new, 1), encoding="utf-8")
    code, output = run(tmp_path)
    assert code == 1
    assert problems(output) == {(file, where, rule)}
    assert "SECRET" not in output


@pytest.mark.parametrize("file, content, where, rule", [
    ("roles.csv", None, "file", "F1"),
    ("roles.csv", b"\xff\xfe\x00SECRET", "file", "F2"),
    ("roles.csv", b'full_name\n"SECRET', "file", "F2"),
    ("network.yaml", b"zones: [SECRET", "file", "F2"),
    ("network.yaml", b"[" * 100_000, "file", "F2"),
    ("roles.csv", b"x" * (1024 * 1024 + 1), "file", "F3"),
    ("roles.csv", b"", "line 1", "F4"),
    ("firewall.csv", b"rule_id,source,destination,port,protocol,action,comment\n", "line 1", "F4"),
    ("network.yaml", b"", "file", "F4"),
], ids=["missing", "not-text", "open-quote", "bad-yaml", "deep-yaml", "too-large",
        "empty-csv", "header-only", "empty-yaml"])
def test_unusable_file(tmp_path, file, content, where, rule):
    shutil.copytree(CLEAN, tmp_path, dirs_exist_ok=True)
    (tmp_path / file).unlink()
    if content is not None:
        (tmp_path / file).write_bytes(content)
    code, output = run(tmp_path)
    assert code == 1
    assert problems(output) == {(file, where, rule)}
    assert "SECRET" not in output


def test_raw_set_is_rejected_without_showing_a_real_value():
    code, output = run(RAW)
    assert code == 1
    assert {rule for _, _, rule in problems(output)} == {"P1", "P2", "P3", "P4", "P5"}

    def values(folder):
        text = "\n".join(p.read_text(encoding="utf-8") for p in folder.iterdir())
        return {v.strip() for v in re.split(r"[,;:{}\[\]\n]", text)}
    secrets = values(RAW) - values(CLEAN)
    assert {"Omar Hassan", "o.hassan", "NM-DC01", "Nile-Backup-26"} <= secrets
    assert [s for s in secrets if s in output] == []


# ---------- check 2: the selection ----------

# Copied from Mira's task document. Used only until her real file is on GitHub.
SAMPLE_TYPES = """\
windows_server_2022: {ram_gb: 4}
windows_11: {ram_gb: 4}
debian_12: {ram_gb: 2}
debian_13: {ram_gb: 2}
"""


@pytest.fixture
def script(tmp_path):
    """A copy of the validator next to a machine_types.yaml."""
    for folder in ("validator", "generator"):
        (tmp_path / "app" / folder).mkdir(parents=True)
    real = ROOT / "generator" / "machine_types.yaml"
    types = real.read_text(encoding="utf-8") if real.exists() else SAMPLE_TYPES
    (tmp_path / "app/generator/machine_types.yaml").write_text(types, encoding="utf-8")
    return shutil.copy(ROOT / "validator" / "validate.py", tmp_path / "app" / "validator")


@pytest.mark.parametrize("name, code, expected", [
    ("good.yaml", 0, set()),
    ("no-attack.yaml", 0, set()),
    ("unk*own.yaml", 1, {("machine 3", "S1")}),  # * because the file is now called unkown.yaml
    ("no-dc.yaml", 1, {("machines", "S2")}),
    ("too-big.yaml", 1, {("machines", "S3")}),
    ("isolated.yaml", 1, {("SERVER-05", "S4")}),
    ("missing-dependency.yaml", 0, {("SERVER-04", "S5")}),
    ("wrong-target.yaml", 0, {("target", "S6")}),
])
def test_maya_selections(script, name, code, expected):
    [path] = SELECTIONS.glob(name)
    before = path.read_bytes()
    actual, output = run(CLEAN, path, command="selection", script=script)
    assert (actual, problems(output)) == (code, {(path.name, *e) for e in expected}), output
    assert path.read_bytes() == before
    if name == "good.yaml":
        assert output == "ACCEPTED  good.yaml  3 machines, 10 GB\n"


@pytest.mark.parametrize("text, code, expected", [
    ("machines: [SERVER-01, PC-01, SERVER-02, SERVER-03]", 0, set()),  # exactly 12 GB
    ("machines: [SERVER-01]", 1, {("SERVER-01", "S4")}),
    ("machines: [SERVER-01, PC-01, SECRET]", 1, {("machine 3", "S1")}),
    ("machines: [SERVER-01, PC-01]\ntarget: SECRET", 0, {("target", "S6")}),
    ("machines: [SERVER-01, SERVER-01]", 1, {("machines", "C4")}),
    ("machines: SECRET", 1, {("machines", "F5")}),
    ("machines: [[SECRET]]", 1, {("machines", "F5")}),
    ("machines: [SERVER-01, PC-01]\nSECRET: x", 1, {("file", "F4")}),
    ("machines: [SECRET", 1, {("file", "F2")}),
    ("", 1, {("file", "F4")}),
])
def test_other_selections(script, tmp_path, text, code, expected):
    path = tmp_path / "pick.yaml"
    path.write_text(text, encoding="utf-8")
    actual, output = run(CLEAN, path, command="selection", script=script)
    assert (actual, problems(output)) == (code, {("pick.yaml", *e) for e in expected}), output
    assert "SECRET" not in output


# SERVER-05 is alone in its zone, so only these firewall rules can connect it to SERVER-01.
@pytest.mark.parametrize("rules, code", [
    (["users,backup,22,tcp,allow"], 0),
    (["backup,users,22,tcp,allow"], 0),                                     # other direction
    (["any,SERVER-05,22,tcp,allow"], 0),
    (["any,any,any,any,deny", "users,backup,22,tcp,allow"], 1),             # denied earlier
    (["users,backup,22,tcp,deny", "users,backup,443,tcp,allow"], 0),        # only one port denied
    (["users,backup,any,tcp,deny", "users,backup,443,tcp,allow"], 1),
    (["users,backup,any,tcp,deny", "users,backup,53,udp,allow"], 0),
    (["servers,backup,22,tcp,allow"], 1),                                   # about other machines
    (["internet,backup,22,tcp,allow"], 1),
])
def test_s4_reads_the_firewall(script, tmp_path, rules, code):
    folder = tmp_path / "clean"
    shutil.copytree(CLEAN, folder)
    lines = ["rule_id,source,destination,port,protocol,action,comment"]
    lines += [f"{i},{rule}," for i, rule in enumerate(rules, start=1)]
    (folder / "firewall.csv").write_text("\n".join(lines), encoding="utf-8")
    path = tmp_path / "pick.yaml"
    path.write_text("machines: [SERVER-01, PC-01, SERVER-05]", encoding="utf-8")
    actual, output = run(folder, path, command="selection", script=script)
    assert actual == code, output
    assert problems(output) == ({("pick.yaml", "SERVER-05", "S4")} if code else set())


def test_selection_rejects_bad_files_and_missing_memory_file(script):
    code, output = run(RAW, SELECTIONS / "good.yaml", command="selection", script=script)
    assert code == 1 and "ACCEPTED" not in output
    (Path(script).parent.parent / "generator" / "machine_types.yaml").unlink()
    code, output = run(CLEAN, SELECTIONS / "good.yaml", command="selection", script=script)
    assert (code, problems(output)) == (1, {("machine_types.yaml", "file", "F1")})


# Maya's broken folders: every row of expected.csv becomes a test automatically.
EXPECTED = BROKEN / "expected.csv"
ROWS = list(csv.DictReader(EXPECTED.open(encoding="utf-8-sig"))) if EXPECTED.exists() else []


@pytest.mark.parametrize("row", ROWS, ids=lambda row: row["folder"])
def test_broken_folder(row):
    where = row["line_or_field"]
    if where.isdigit():
        where = f"line {where}"
    code, output = run(BROKEN / row["folder"])
    assert code == 1
    assert problems(output) == {(row["file"], where, row["rule"])}
