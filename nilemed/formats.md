# NileMed file formats

Tell Maya and the whole team before changing anything here.

## Files

| File | Columns or fields |
| --- | --- |
| `roles.csv` | full_name, username, email, department, role, groups, can_access |
| `firewall.csv` | rule_id, source, destination, port, protocol, action, comment |
| `network.yaml` | domain, zones (name, subnet), machines (name, type, os, zone, ip) |
| selection files | machines; optional: attack_start, target |

Optional for a machine: assigned_user, depends_on, admin_password.

## Agreed on 29 December 2026

- `role` is Manager or Staff.
- Zones, in this order: users, servers, dmz, backup.
- The anonymiser empties every firewall comment.
- The chosen machines may use at most 12 GB of memory together.
- A chosen machine that cannot connect to any other is blocked.
- If attack_start or target is missing, it is chosen later, with no warning.

## Used in our files, to be confirmed by the team

- A password or key is replaced with `REMOVED`.
- A public IP is replaced with one from `203.0.113.0/24`.
- The Ludus router is the firewall for now. OPNsense comes after finals.
- Events use format 1.0: the field is `timestamp`, there is no `risk_score`, and `session_id` may be empty at first.