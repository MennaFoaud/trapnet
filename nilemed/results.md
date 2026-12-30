# Full chain results

Run by Maya on 31 December 2026, on Windows with Python 3.11.9, using commit `5ded180`.

The chain: `raw/` files → anonymiser (Zeina) → file check and selection check (Menna) → generator (Mira) → range file.

## The four chain tests

| Test | Expected | Result |
| --- | --- | --- |
| 1. The good set goes all the way | `out/range.yml` is made | **Passed.** Both checks accepted it, and 3 machines were written |
| 2. A broken file (`broken/C2`) | Stops at the file check, no range file | **Passed.** Rejected with rule C2, no file made |
| 3. A bad selection (`isolated.yaml`) | Stops at the selection check, no range file | **Passed.** Rejected with rule S4, no file made |
| 4. The good set again | An identical range file | **Passed.** Both files have the same SHA-256 hash |

## What the programs printed

Good set:

```text
Different real values in the mapping:
  names: 20
  usernames: 20
  emails: 20
  machines: 7
  domains: 1
  subnets: 4
  ips: 7
  public_ips: 1
Passwords removed: 1
Comments emptied: 5

ACCEPTED  4 zones, 7 machines, 5 departments, 5 firewall rules
ACCEPTED  good.yaml  3 machines, 10 GB
Wrote 3 machines to out\range.yml
```

Broken file and bad selection:

```text
REJECTED  network.yaml  machine 5 ip  C2  ip is outside the subnet of its zone
REJECTED  isolated.yaml  SERVER-05  S4  no connection to any other selected machine
```

## Automatic tests

`python -m pytest anonymiser validator generator`: **113 passed**.

They also cover all 14 folders in `broken/`, all 8 files in `selections/`, and whether the anonymiser's output matches `clean/`.

## Limits

- The generator does not check anything itself. It must run only after both validator checks accept.
- The range file was not deployed. Building the lab from it comes after finals.
- `generator/tests/mm-range.yml` is still a copy from the setup guide, not the lab's real range file.
