import argparse
import csv
import json
import sys
from ipaddress import ip_address, ip_network
from pathlib import Path

import yaml

ROLE_FIELDS = ["full_name", "username", "email", "department", "role", "groups", "can_access"]
RULE_FIELDS = ["rule_id", "source", "destination", "port", "protocol", "action", "comment"]
MACHINE_FIELDS = ["name", "type", "os", "zone", "ip", "assigned_user", "depends_on", "admin_password"]
ROLE_CODES = {"Manager": "MGR", "Staff": "STF"}
KINDS = ["names", "usernames", "emails", "machines", "domains", "subnets", "ips", "public_ips"]
# Not is_private: it also returns True for test ranges such as 198.51.100.0/24.
PRIVATE = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def stop(message):
    sys.exit(f"{message} Nothing was written.")


def check_fields(rows, allowed, where):
    """An unknown field could hold a real name, so stop instead of copying it."""
    for row in rows:
        extra = [field for field in row if field not in allowed]
        if extra:
            stop(f"{where}: unknown field {extra}.")


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f)) #turns each row into a dict, with keys from the header


def read_files(folder):
    for name in ("roles.csv", "firewall.csv", "network.yaml"):
        if not (folder / name).is_file():
            stop(f"Missing file: {folder / name}.")
    roles = read_csv(folder / "roles.csv")
    firewall = read_csv(folder / "firewall.csv")
    network = yaml.safe_load((folder / "network.yaml").read_text(encoding="utf-8"))
    check_fields(roles, ROLE_FIELDS, "roles.csv")
    check_fields(firewall, RULE_FIELDS, "firewall.csv")
    check_fields([network], ["domain", "zones", "machines"], "network.yaml")
    check_fields(network["zones"], ["name", "subnet"], "network.yaml zones")
    check_fields(network["machines"], MACHINE_FIELDS, "network.yaml machines")
    return roles, firewall, network


def add_label(table, real, prefix):
    """Give a new value the next free number; a known value keeps its old label."""
    if real not in table:
        taken = sum(label.startswith(prefix + "-") for label in table.values())
        table[real] = f"{prefix}-{taken + 1:02}"
    return table[real]


def look_up(table, real, where):
    if real not in table:
        stop(f"{where}: '{real}' is not in the other files.")
    return table[real]

#takes one real IP address and returns its replacement & in the mapping too 
def new_ip(real, mapping, where):
    #Is it really an IP address
    try:
        address = ip_address(real)
    except ValueError:
        stop(f"{where}: '{real}' is not a known machine, zone or IP address.")
    #is it inside one of the clinet's zones 
    for subnet, label in mapping["subnets"].items():
        if address in ip_network(subnet):
            last_number = real.split(".")[-1]
            mapping["ips"][real] = label.replace("0/24", last_number)
            return mapping["ips"][real]
    #is it a private IP address? If so, stop because we don't want to leak any private addresses.
    if any(address in network for network in PRIVATE):
        stop(f"{where}: '{real}' is not inside any zone.")
    #otherwise its public 
    table = mapping["public_ips"]
    return table.setdefault(real, f"203.0.113.{len(table) + 1}")


def anonymise_roles(roles, mapping):
    usernames = mapping["usernames"]
    for person in roles:
        real = person["username"]
        prefix = person["department"][:3].upper() + "-" + ROLE_CODES[person["role"]]  #[:3].upper()takes the first three letters in capitals, so Finance becomes FIN
        label = add_label(usernames, real, prefix)
        number = list(usernames).index(real) + 1
        new_name = f"USER-{number:03}"
        new_email = f"user{number:03}@example.invalid"
        mapping["names"].setdefault(person["full_name"], new_name)
        mapping["emails"].setdefault(person["email"], new_email)
        person["full_name"] = new_name
        person["username"] = label
        person["email"] = new_email


def anonymise_network(network, mapping):
    where = "network.yaml"
    mapping["domains"][network["domain"]] = "company.local"
    network["domain"] = "company.local"
    subnets = mapping["subnets"]
    for zone in network["zones"]:
        real = zone["subnet"]
        if not real.endswith(".0/24"):
            stop(f"{where}: subnet '{real}' must end in .0/24.")
        zone["subnet"] = subnets.setdefault(real, f"10.10.{(len(subnets) + 1) * 10}.0/24")
    # Name every machine first, because depends_on can point to a later one.
    for machine in network["machines"]:
        prefix = "PC" if machine["type"] == "workstation" else "SERVER"
        machine["name"] = add_label(mapping["machines"], machine["name"], prefix)
    for machine in network["machines"]:
        machine["ip"] = new_ip(machine["ip"], mapping, where)
        if "assigned_user" in machine:
            machine["assigned_user"] = look_up(mapping["usernames"], machine["assigned_user"], where)
        if "depends_on" in machine:
            machine["depends_on"] = [look_up(mapping["machines"], m, where) for m in machine["depends_on"]]
        if "admin_password" in machine:
            machine["admin_password"] = "REMOVED"


def anonymise_firewall(firewall, zone_names, mapping):
    keep = {"any", "internet", *zone_names}
    for rule in firewall:
        rule["comment"] = ""
        for side in ("source", "destination"):
            real = rule[side]
            if real in keep:
                continue
            if real in mapping["machines"]:
                rule[side] = mapping["machines"][real]
            else:
                rule[side] = new_ip(real, mapping, f"firewall.csv rule {rule['rule_id']}")


def write_csv(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path, help="folder with the real files")
    parser.add_argument("out", type=Path, help="folder for the clean files")
    parser.add_argument("--map", type=Path, required=True, help="private mapping file")
    args = parser.parse_args()
    if args.out.resolve() == args.raw.resolve():
        stop("The output folder must not be the input folder.")
    if args.out.resolve() in args.map.resolve().parents:
        stop("The mapping file must not be inside the output folder.")

    roles, firewall, network = read_files(args.raw)
    comments = sum(bool(rule["comment"]) for rule in firewall)
    passwords = sum("admin_password" in machine for machine in network["machines"])
    mapping = {kind: {} for kind in KINDS}
    if args.map.is_file():
        mapping = json.loads(args.map.read_text(encoding="utf-8"))

    anonymise_roles(roles, mapping)
    anonymise_network(network, mapping)
    anonymise_firewall(firewall, [zone["name"] for zone in network["zones"]], mapping)

    # Write only now, so an error above never leaves half-finished output.
    args.map.parent.mkdir(parents=True, exist_ok=True)
    args.map.write_text(json.dumps(mapping, indent=2, ensure_ascii=False), encoding="utf-8")
    args.out.mkdir(parents=True, exist_ok=True)
    write_csv(args.out / "roles.csv", ROLE_FIELDS, roles)
    write_csv(args.out / "firewall.csv", RULE_FIELDS, firewall)
    (args.out / "network.yaml").write_text(yaml.safe_dump(network, sort_keys=False), encoding="utf-8")

    print("Different real values in the mapping:")
    for kind, table in mapping.items():
        print(f"  {kind}: {len(table)}")
    print(f"Passwords removed: {passwords}")
    print(f"Comments emptied: {comments}")
    print(f"Upload only {args.out}. Never upload {args.map}.")


if __name__ == "__main__":
    main()