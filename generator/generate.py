"""Turn the client's selected machines into a Ludus range file.

Run from the trapnet folder, after both validator checks pass (needs: pip install pyyaml):
python generator/generate.py out/clean nilemed/selections/good.yaml out/range.yml
"""
import argparse
import sys
from pathlib import Path

import yaml

MACHINE_TYPES = Path(__file__).with_name("machine_types.yaml")


def load(path):
    return yaml.safe_load(Path(path).read_bytes())


def build_range(network, selection, machine_types):
    machines = {machine["name"]: machine for machine in network["machines"]}
    # Zone order decides the lab network: first zone 10, second 20, third 30...
    vlans = {zone["name"]: 10 * n for n, zone in enumerate(network["zones"], start=1)}

    selected = selection["machines"]
    if len(set(selected)) != len(selected):
        raise ValueError("a machine is selected twice")

    entries = []
    for name in selected:
        if name not in machines:
            raise ValueError(f"{name} is not in network.yaml")
        machine = machines[name]
        os_name = machine["os"]
        if os_name not in machine_types:
            raise ValueError(f"{name}: no lab image for operating system {os_name}")

        image = machine_types[os_name]
        entry = {
            "vm_name": "{{ range_id }}-" + name,  # Ludus fills in range_id itself
            "hostname": name,
            "template": image["template"],
            "vlan": vlans[machine["zone"]],
            "ip_last_octet": int(machine["ip"].split(".")[-1]),
            "ram_gb": image["ram_gb"],
            "cpus": image["cpus"],
        }
        if os_name.startswith("windows"):
            is_dc = machine["type"] == "domain_controller"
            entry["windows"] = {"sysprep": True}
            entry["domain"] = {
                "fqdn": network["domain"],
                "role": "primary-dc" if is_dc else "member",
            }
        else:
            entry["linux"] = True
        entries.append(entry)
    return {"ludus": entries}


def main():
    parser = argparse.ArgumentParser(description="Write a Ludus range file")
    parser.add_argument("clean_dir", type=Path, help="folder with the anonymised files")
    parser.add_argument("selection", type=Path, help="the client's machine selection")
    parser.add_argument("output", type=Path, help="the range file to write")
    args = parser.parse_args()

    try:
        result = build_range(
            load(args.clean_dir / "network.yaml"), load(args.selection), load(MACHINE_TYPES)
        )
    except (ValueError, FileNotFoundError) as error:
        sys.exit(f"ERROR: {error}. No range file was written.")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    text = yaml.safe_dump(result, sort_keys=False)
    args.output.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {len(result['ludus'])} machines to {args.output}")


if __name__ == "__main__":
    main()
