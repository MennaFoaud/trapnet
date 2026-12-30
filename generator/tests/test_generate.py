"""Run from the trapnet folder: python -m pytest generator"""
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[2]
CLEAN = ROOT / "nilemed/clean"
GOOD = ROOT / "nilemed/selections/good.yaml"
MM = Path(__file__).with_name("mm-range.yml")
SAME_MACHINE = {"SERVER-01": "DC01", "PC-01": "PC01", "SERVER-02": "SRV01"}


def generate(clean, selection, output):
    command = [sys.executable, ROOT / "generator/generate.py", clean, selection, output]
    return subprocess.run(command, capture_output=True, text=True)


def select(tmp_path, *names):
    path = tmp_path / "selection.yaml"
    path.write_text(yaml.safe_dump({"machines": list(names)}))
    return path


def by_hostname(path):
    return {vm["hostname"]: vm for vm in yaml.safe_load(path.read_bytes())["ludus"]}


def without_names(vm):
    vm = {key: value for key, value in vm.items() if key not in ("vm_name", "hostname")}
    if "domain" in vm:
        vm["domain"] = {"role": vm["domain"]["role"]}
    return vm


def test_good_selection_matches_mm_except_names_and_domain(tmp_path):
    output = tmp_path / "range.yml"
    assert generate(CLEAN, GOOD, output).returncode == 0
    ours, mm = by_hostname(output), by_hostname(MM)

    assert set(ours) == set(SAME_MACHINE)  # three machines in, three out
    for name, mm_name in SAME_MACHINE.items():
        assert without_names(ours[name]) == without_names(mm[mm_name])
        assert ours[name]["vm_name"] == "{{ range_id }}-" + name
    assert ours["SERVER-01"]["domain"]["fqdn"] == "company.local"
    assert ours["PC-01"]["domain"]["fqdn"] == "company.local"


def test_two_runs_give_identical_files(tmp_path):
    generate(CLEAN, GOOD, tmp_path / "first.yml")
    generate(CLEAN, GOOD, tmp_path / "second.yml")
    assert (tmp_path / "first.yml").read_bytes() == (tmp_path / "second.yml").read_bytes()


def test_server_04_is_debian_13_in_vlan_30(tmp_path):
    output = tmp_path / "range.yml"
    generate(CLEAN, select(tmp_path, "SERVER-04"), output)
    vm = by_hostname(output)["SERVER-04"]
    assert vm["template"] == "debian-13-x64-server-template"
    assert vm["vlan"] == 30


@pytest.mark.parametrize(
    "names, message",
    [(["PC-99"], "PC-99 is not in network.yaml"), (["PC-01", "PC-01"], "selected twice")],
)
def test_bad_selection_writes_no_file(tmp_path, names, message):
    output = tmp_path / "range.yml"
    result = generate(CLEAN, select(tmp_path, *names), output)
    assert result.returncode == 1
    assert message in result.stderr
    assert not output.exists()


def test_unknown_operating_system_writes_no_file(tmp_path):
    network = (CLEAN / "network.yaml").read_text().replace("windows_11", "windows_95")
    (tmp_path / "network.yaml").write_text(network)
    output = tmp_path / "range.yml"
    result = generate(tmp_path, GOOD, output)
    assert result.returncode == 1
    assert "no lab image" in result.stderr
    assert not output.exists()
