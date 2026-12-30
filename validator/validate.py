"""TrapNet validator: accepts or rejects anonymised files. It never changes a file.

    python validator/validate.py files out/clean
    python validator/validate.py selection out/clean nilemed/selections/good.yaml

Exit code 0 means accepted, 1 means rejected.
Messages never contain a value from a file, because it could be a real name or password.
"""
import argparse
import csv
import re
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import yaml

MAX_BYTES = 1024 * 1024  # F3: 1 MB
MAX_MEMORY_GB = 12  # S3
# Mira's file. Her generator reads the same numbers.
MACHINE_TYPES = Path(__file__).parent.parent / "generator" / "machine_types.yaml"

ROLE_COLUMNS = ["full_name", "username", "email", "department", "role", "groups", "can_access"]
FIREWALL_COLUMNS = ["rule_id", "source", "destination", "port", "protocol", "action", "comment"]
MACHINE_FIELDS = {"name", "type", "os", "zone", "ip"}
MACHINE_OPTIONAL = {"assigned_user", "depends_on", "admin_password"}

# F5: the only values allowed in these columns and fields.
ALLOWED = {
    "department": {"Finance", "HR", "IT", "Sales", "Warehouse"},
    "role": {"Manager", "Staff"},
    "protocol": {"tcp", "udp", "any"},
    "action": {"allow", "deny"},
    "os": {"windows_server_2022", "windows_11", "debian_12", "debian_13"},
    "type": {"domain_controller", "workstation", "file_server", "database_server",
             "web_server", "backup_server"},
}
ZONES = {"users", "servers", "dmz", "backup"}

# P1 and P2: what an anonymised value looks like.
PERSON = re.compile(r"USER-[0-9]{3,}")
USERNAME = re.compile(r"(FIN|HR|IT|SAL|WAR)-(MGR|STF)-[0-9]{2,}")
MACHINE = re.compile(r"(SERVER|PC)-[0-9]{2,}")
EMAIL = re.compile(r"user[0-9]{3,}@example\.invalid")

# P3: private ranges plus the example range. Python's is_private accepts too many others.
SAFE_NETWORKS = [IPv4Network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "203.0.113.0/24")]


def report(level, file, where, rule, reason):
    """The only place that prints a problem. Never pass it a value from a file."""
    print(f"{level}  {file}  {where}  {rule}  {reason}")


class Rejections:
    def __init__(self):
        self.count = 0

    def add(self, file, where, rule, reason):
        self.count += 1
        report("REJECTED", file, where, rule, reason)


# ---------- F rules: can we read it, and does it have the agreed shape? ----------

def read_text(path, out):
    """F1, F3 and the text half of F2. Returns None if the file cannot be used."""
    if not path.is_file():
        out.add(path.name, "file", "F1", "required file is missing")
    elif path.stat().st_size > MAX_BYTES:
        out.add(path.name, "file", "F3", "file is larger than 1 MB")
    else:
        try:
            return path.read_text(encoding="utf-8-sig")  # -sig: Excel adds a hidden mark
        except UnicodeDecodeError:
            out.add(path.name, "file", "F2", "file is not readable text")
    return None


def load_csv(path, columns, out):
    """Return [(line number, row as a dict)], or None if F1 to F4 failed."""
    text = read_text(path, out)
    if text is None:
        return None
    try:
        reader = csv.reader(text.splitlines(keepends=True), strict=True)
        lines = [(reader.line_num, cells) for cells in reader if cells]
    except csv.Error:
        out.add(path.name, "file", "F2", "file cannot be read as CSV")
        return None

    before = out.count
    header = lines[0][1] if lines else []
    missing = [c for c in columns if c not in header]
    if missing:
        out.add(path.name, "line 1", "F4", "missing column: " + ", ".join(missing))
    if len(header) > len(columns) - len(missing):
        out.add(path.name, "line 1", "F4", "unknown or repeated column")
    if out.count > before:
        return None
    if len(lines) == 1:
        out.add(path.name, "line 1", "F4", "file has a header but no rows")
        return None

    for number, cells in lines[1:]:
        if len(cells) != len(header):
            out.add(path.name, f"line {number}", "F4", "wrong number of columns")
    if out.count > before:
        return None
    return [(number, dict(zip(header, cells))) for number, cells in lines[1:]]


def load_yaml(path, out):
    """Return what the file contains, or None if F1 to F3 failed."""
    text = read_text(path, out)
    if text is None:
        return None
    try:
        return yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        out.add(path.name, "file", "F2", "file cannot be read as YAML")
        return None


def load_network(path, out):
    """Return network.yaml as a dict, or None if F1 to F4 failed."""
    before = out.count
    data = load_yaml(path, out)
    if out.count > before:
        return None
    check_fields(path.name, "", data, {"domain", "zones", "machines"}, set(), out)
    if out.count > before:
        return None
    for key in ("zones", "machines"):
        if not isinstance(data[key], list) or not data[key]:
            out.add(path.name, key, "F4", "must be a list with at least one entry")
    if out.count > before:
        return None
    for where, zone in numbered("zone", data["zones"]):
        check_fields(path.name, where, zone, {"name", "subnet"}, set(), out)
    for where, machine in numbered("machine", data["machines"]):
        check_fields(path.name, where, machine, MACHINE_FIELDS, MACHINE_OPTIONAL, out)
    return None if out.count > before else data


def numbered(kind, items):
    """Name entries by position ("machine 3"), because their own name could be real."""
    return [(f"{kind} {i}", item) for i, item in enumerate(items, start=1)]


def check_fields(file, where, item, required, optional, out):
    if not isinstance(item, dict):
        out.add(file, where or "file", "F4", "must contain named fields")
        return
    for field in sorted(required - item.keys()):
        out.add(file, f"{where} {field}".strip(), "F4", "required field is missing")
    if item.keys() - required - optional:
        out.add(file, where or "file", "F4", "unknown field")


def valid(kind, text):
    """True if text is a well-formed IPv4Address or IPv4Network."""
    try:
        return isinstance(text, str) and bool(kind(text))
    except ValueError:
        return False


def check_values(roles, firewall, network, out):
    """F5"""
    def allowed(file, where, item, fields):
        for field in fields:
            if not isinstance(item[field], str) or item[field] not in ALLOWED[field]:
                spot = where if file.endswith(".csv") else f"{where} {field}"
                out.add(file, spot, "F5", f"{field} is not an allowed value")

    for line, row in roles or []:
        allowed("roles.csv", f"line {line}", row, ["department", "role"])

    for line, row in firewall or []:
        where = f"line {line}"
        allowed("firewall.csv", where, row, ["protocol", "action"])
        if not re.fullmatch("[0-9]{1,9}", row["rule_id"]):
            out.add("firewall.csv", where, "F5", "rule_id is not a number")
        port = row["port"]
        if port != "any" and not (re.fullmatch("[0-9]{1,5}", port) and 1 <= int(port) <= 65535):
            out.add("firewall.csv", where, "F5", "port is not 1 to 65535 or any")
        for side in ("source", "destination"):
            looks_like_ip = re.fullmatch(r"[0-9./]*", row[side])
            if looks_like_ip and not valid(IPv4Address, row[side]):
                out.add("firewall.csv", where, "F5", f"{side} is empty or not a valid IP")

    if network:
        file = "network.yaml"
        for where, zone in numbered("zone", network["zones"]):
            if not isinstance(zone["name"], str) or zone["name"] not in ZONES:
                out.add(file, f"{where} name", "F5", "zone name is not an allowed value")
            if not valid(IPv4Network, zone["subnet"]):
                out.add(file, f"{where} subnet", "F5", "not a valid subnet")
        for where, machine in numbered("machine", network["machines"]):
            allowed(file, where, machine, ["type", "os"])
            if not isinstance(machine["zone"], str):
                out.add(file, f"{where} zone", "F5", "zone is not text")
            if not valid(IPv4Address, machine["ip"]):
                out.add(file, f"{where} ip", "F5", "not a valid IP")
            if not isinstance(machine.get("depends_on", []), list):
                out.add(file, f"{where} depends_on", "F5", "must be a list of machines")


# ---------- P rules: is anything real still inside? ----------

def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def is_public(kind, value):
    """P3. A malformed address returns False here, because F5 already reported it."""
    return valid(kind, value) and not any(
        IPv4Network(value).subnet_of(safe) for safe in SAFE_NETWORKS)


def check_privacy(roles, firewall, network, out):
    for line, row in roles or []:
        where = f"line {line}"
        if not matches(PERSON, row["full_name"]):
            out.add("roles.csv", where, "P1", "full_name is not a placeholder")
        if not matches(USERNAME, row["username"]):
            out.add("roles.csv", where, "P1", "username is not a placeholder")
        if not matches(EMAIL, row["email"]):
            out.add("roles.csv", where, "P2", "email is not an anonymised address")

    for line, row in firewall or []:
        where = f"line {line}"
        for side in ("source", "destination"):
            value = row[side]
            if is_public(IPv4Address, value):
                out.add("firewall.csv", where, "P3", f"{side} is a real public IP")
            # A plain lowercase word can be a zone. C1 checks that the zone exists.
            elif not (matches(MACHINE, value) or re.fullmatch(r"[a-z]+|[0-9./]*", value)):
                out.add("firewall.csv", where, "P1", f"{side} is not a placeholder")
        if row["comment"]:
            out.add("firewall.csv", where, "P5", "comment is not empty")

    if network:
        file = "network.yaml"
        if network["domain"] != "company.local":
            out.add(file, "domain", "P5", "domain is not the placeholder domain")
        for where, zone in numbered("zone", network["zones"]):
            if is_public(IPv4Network, zone["subnet"]):
                out.add(file, f"{where} subnet", "P3", "subnet is a real public range")
        for where, machine in numbered("machine", network["machines"]):
            if not matches(MACHINE, machine["name"]):
                out.add(file, f"{where} name", "P1", "machine name is not a placeholder")
            if is_public(IPv4Address, machine["ip"]):
                out.add(file, f"{where} ip", "P3", "ip is a real public IP")
            if "assigned_user" in machine and not matches(USERNAME, machine["assigned_user"]):
                out.add(file, f"{where} assigned_user", "P1", "username is not a placeholder")
            needs = machine.get("depends_on", [])
            if isinstance(needs, list) and not all(matches(MACHINE, n) for n in needs):
                out.add(file, f"{where} depends_on", "P1", "machine name is not a placeholder")
            if machine.get("admin_password", "REMOVED") != "REMOVED":
                out.add(file, f"{where} admin_password", "P4", "password was not removed")


# ---------- C rules: do the three files agree with each other? ----------

def check_consistency(roles, firewall, network, out):
    subnets = {zone["name"]: IPv4Network(zone["subnet"]) for zone in network["zones"]}
    names = {machine["name"] for machine in network["machines"]}
    usernames = {row["username"] for _, row in roles}
    file = "network.yaml"

    for line, row in firewall:
        for side in ("source", "destination"):
            known = row[side] in subnets.keys() | names | {"any", "internet"}
            if not known and not valid(IPv4Address, row[side]):
                out.add("firewall.csv", f"line {line}", "C1", f"{side} is not in network.yaml")

    for where, machine in numbered("machine", network["machines"]):
        if machine["zone"] not in subnets:
            out.add(file, f"{where} zone", "C2", "zone does not exist")
        elif IPv4Address(machine["ip"]) not in subnets[machine["zone"]]:
            out.add(file, f"{where} ip", "C2", "ip is outside the subnet of its zone")
        if "assigned_user" in machine and machine["assigned_user"] not in usernames:
            out.add(file, f"{where} assigned_user", "C3", "user is not in roles.csv")
        if not set(machine.get("depends_on", [])) <= names:
            out.add(file, f"{where} depends_on", "C3", "machine does not exist")

    def unique(file, column, entries):
        seen = set()
        for where, value in entries:
            if value in seen:
                out.add(file, where, "C4", f"{column} appears twice")
            seen.add(value)

    for column in ("full_name", "username"):
        unique("roles.csv", column, [(f"line {n}", row[column]) for n, row in roles])
    unique("firewall.csv", "rule_id", [(f"line {n}", int(row["rule_id"])) for n, row in firewall])
    for kind, field in (("zone", "name"), ("machine", "name"), ("machine", "ip")):
        unique(file, f"{kind} {field}",
               [(f"{where} {field}", item[field]) for where, item in numbered(kind, network[kind + "s"])])


# ---------- S rules: does the client's choice of machines make sense? ----------

def allowed_by_firewall(firewall, a, b):
    """True if any port is open from machine a to machine b. Rules are read top to bottom."""
    def names(machine):
        return {"any", machine["zone"], machine["name"], machine["ip"]}

    blocked = set()  # protocols whose ports are all denied by an earlier rule
    for _, rule in firewall:
        if rule["source"] in names(a) and rule["destination"] in names(b):
            protocols = {"tcp", "udp"} if rule["protocol"] == "any" else {rule["protocol"]}
            if rule["action"] == "allow" and protocols - blocked:
                return True
            if rule["action"] == "deny" and rule["port"] == "any":
                blocked |= protocols
    return False


def connected(firewall, a, b):
    return (a["zone"] == b["zone"] or allowed_by_firewall(firewall, a, b)
            or allowed_by_firewall(firewall, b, a))


def load_selection(path, out):
    before = out.count
    data = load_yaml(path, out)
    if out.count > before:
        return None
    check_fields(path.name, "", data, {"machines"}, {"attack_start", "target"}, out)
    if out.count > before:
        return None
    picked = data["machines"]
    if not isinstance(picked, list) or not picked or not all(isinstance(m, str) for m in picked):
        out.add(path.name, "machines", "F5", "must be a list of machine names")
    elif len(set(picked)) < len(picked):
        out.add(path.name, "machines", "C4", "a machine appears twice")
    return None if out.count > before else data


def total_memory(machines, out):
    """S3. Returns None if Mira's file cannot be used."""
    before = out.count
    types = load_yaml(MACHINE_TYPES, out)
    if out.count > before:
        return None
    try:
        return sum(types[machine["os"]]["ram_gb"] for machine in machines)
    except (KeyError, TypeError):
        out.add(MACHINE_TYPES.name, "file", "F4", "no usable ram_gb for a selected operating system")
        return None


def check_choice(file, selection, firewall, network, out):
    """S1 to S6. Returns the memory needed in GB."""
    inventory = {machine["name"]: machine for machine in network["machines"]}
    picked = selection["machines"]
    for where, name in numbered("machine", picked):
        if name not in inventory:
            out.add(file, where, "S1", "machine is not in network.yaml")
    # Names below come from network.yaml, which passed P1, so they are safe to print.
    machines = [inventory[name] for name in picked if name in inventory]

    if not any(m["type"] == "domain_controller" for m in machines):
        out.add(file, "machines", "S2", "no domain controller is selected")
    memory = total_memory(machines, out)
    if memory is not None and memory > MAX_MEMORY_GB:
        out.add(file, "machines", "S3", f"needs {memory} GB, but the limit is {MAX_MEMORY_GB} GB")
    for m in machines:
        if not any(connected(firewall, m, other) for other in machines if other is not m):
            out.add(file, m["name"], "S4", "no connection to any other selected machine")
        if not set(m.get("depends_on", [])) <= set(picked):
            report("WARNING", file, m["name"], "S5", "a machine it depends on is not selected")
    for field in ("attack_start", "target"):
        if selection.get(field) is not None and selection[field] not in picked:
            report("WARNING", file, field, "S6", "is not one of the selected machines")
    return memory


# ---------- the two commands ----------

def read_files(folder, out):
    """Check 1. Returns the contents of the three files."""
    roles = load_csv(folder / "roles.csv", ROLE_COLUMNS, out)
    firewall = load_csv(folder / "firewall.csv", FIREWALL_COLUMNS, out)
    network = load_network(folder / "network.yaml", out)
    check_values(roles, firewall, network, out)
    check_privacy(roles, firewall, network, out)
    # One bad value would also fail the C rules, so compare the files only once each is fine.
    if not out.count:
        check_consistency(roles, firewall, network, out)
    return roles, firewall, network


def check_files(folder):
    out = Rejections()
    roles, firewall, network = read_files(folder, out)
    if out.count:
        return 1
    departments = {row["department"] for _, row in roles}
    print(f"ACCEPTED  {len(network['zones'])} zones, {len(network['machines'])} machines, "
          f"{len(departments)} departments, {len(firewall)} firewall rules")
    return 0


def check_selection(folder, path):
    out = Rejections()
    # Check 1 runs again here, so the S rules never read files that were not accepted.
    _, firewall, network = read_files(folder, out)
    if out.count:
        return 1
    selection = load_selection(path, out)
    if out.count:
        return 1
    memory = check_choice(path.name, selection, firewall, network, out)
    if out.count:
        return 1
    print(f"ACCEPTED  {path.name}  {len(selection['machines'])} machines, {memory} GB")
    return 0


def main():
    parser = argparse.ArgumentParser(description="TrapNet validator")
    commands = parser.add_subparsers(dest="command", required=True)
    files = commands.add_parser("files", help="check 1: the three anonymised files")
    files.add_argument("folder", type=Path)
    selection = commands.add_parser("selection", help="check 2: the chosen machines")
    selection.add_argument("folder", type=Path)
    selection.add_argument("selection", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "files":
            return check_files(args.folder)
        return check_selection(args.folder, args.selection)
    except Exception as error:  # a normal crash report could print a real value
        print(f"REJECTED  the validator itself failed ({type(error).__name__})")
        return 1


if __name__ == "__main__":
    sys.exit(main())
