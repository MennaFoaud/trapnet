# How the NileMed files work

NileMed is our **pretend client**. These files describe its network, so we can test TrapNet without a real company.

The exact columns and rules are in [formats.md](formats.md).

## The folders

| Folder | What it is | Who tests with it |
| --- | --- | --- |
| `raw/` | The client's files, with NileMed's names (all invented) | Zeina |
| `clean/` | The same files, with the names replaced by labels | Menna, Mira |
| `selections/` | Which machines the client wants us to copy | Menna, Mira |
| `broken/` | Copies of `clean/` with one mistake each | Menna |

`employees.csv`, `honeytokens.csv`, `plant/` and `decoy01/` are Zeina's fake content. They are explained in [README.md](README.md) and are used later, after the lab copy is built.

## The three files in raw and clean

| File | The question it answers |
| --- | --- |
| `roles.csv` | Who works there, and what may they open? |
| `network.yaml` | Which zones and computers exist? |
| `firewall.csv` | Who may talk to whom? |

They are linked:

- `assigned_user` in `network.yaml` is a `username` in `roles.csv`.
- `source` and `destination` in `firewall.csv` can be a zone or a machine from `network.yaml`.

## How raw becomes clean

Line 14 of `raw/roles.csv` is the same person as line 14 of `clean/roles.csv`. Only the names and addresses change. Jobs, zones, ports and groups stay the same.

| In raw | In clean |
| --- | --- |
| Omar Hassan | USER-001 |
| o.hassan | FIN-MGR-01 (Finance, Manager, number 1) |
| Ziad Halim | USER-013 |
| z.halim | SAL-STF-01 (Sales, Staff, number 1) |
| nilemed.local | company.local |
| 10.5.10.11 | 10.10.10.11 |
| 198.51.100.25 (outside supplier) | 203.0.113.1 |
| The backup password | REMOVED |
| Firewall comments | Empty |

### Machines

| In raw | In clean | What it is | Zone | Memory |
| --- | --- | --- | --- | --- |
| NM-DC01 | SERVER-01 | Login server (domain controller) | users | 4 GB |
| NM-FS01 | SERVER-02 | File server | servers | 2 GB |
| NM-DB01 | SERVER-03 | Database | servers | 2 GB |
| NM-WEB01 | SERVER-04 | Public website | dmz | 2 GB |
| NM-BKP01 | SERVER-05 | Backup server | backup | 2 GB |
| NM-PC-FIN01 | PC-01 | Omar's PC | users | 4 GB |
| NM-PC-SAL01 | PC-02 | Ziad's PC | users | 4 GB |

### One example: who uses PC-02?

1. `clean/network.yaml` says `PC-02` has `assigned_user: SAL-STF-01`.
2. `clean/roles.csv` says `SAL-STF-01` is `USER-013`.
3. The same line in `raw/roles.csv` says that is Ziad Halim.

With a real client we could never do step 3, because we would not have the raw files.

## The selections

The lab cannot copy all seven machines, so the client picks some. Each file is one possible choice, written with the clean labels.

```yaml
machines: [SERVER-01, PC-01, SERVER-02]   # copy these three
attack_start: PC-01                       # the attacker is already inside this one
target: SERVER-02                         # and is trying to reach this one
```

They test the validator's **second check**: does the client's choice make sense?

**Blocked** means the client must fix it. **Warning** means the client can still continue.

| File | What the client did | Expected result |
| --- | --- | --- |
| `good.yaml` | A correct choice, 10 GB | Accepted |
| `no-attack.yaml` | Gave no start or target, which is allowed | Accepted, no warning |
| `unknown.yaml` | Picked PC-99, which does not exist | Blocked, S1 |
| `no-dc.yaml` | Forgot the login server | Blocked, S2 |
| `too-big.yaml` | Needs 14 GB, but the limit is 12 | Blocked, S3 |
| `isolated.yaml` | Picked the backup server, which cannot connect to the others | Blocked, S4 |
| `missing-dependency.yaml` | Picked the website without its database | Accepted, warning S5 |
| `wrong-target.yaml` | Aimed at a machine it did not pick | Accepted, warning S6 |

## The broken files

These test the validator's **first check**: are the files themselves correct?

Each folder is a copy of `clean/` with **one mistake on purpose**, and is named after the rule that should catch it. Folder `P1` tests rule P1.

**F: the file itself is wrong**

| Folder | The mistake |
| --- | --- |
| F1 | `firewall.csv` is missing |
| F2 | A `}` is missing, so the file cannot be read |
| F3 | The file is larger than 1 MB |
| F4 | A column has the wrong name |
| F5 | Port 70000, but ports stop at 65535 |

**P: something private was left in**

| Folder | The mistake |
| --- | --- |
| P1 | A name that was not replaced |
| P2 | An email that was not replaced |
| P3 | The supplier's public address |
| P4 | A password |
| P5 | The company's own domain |

**C: the files do not agree with each other**

| Folder | The mistake |
| --- | --- |
| C1 | A firewall rule names SERVER-99, which does not exist |
| C2 | A machine's address is outside its zone |
| C3 | A PC belongs to a user who does not exist |
| C4 | Two firewall rules have the same number |

`broken/expected.csv` is the answer list: which file is wrong, where, and which rule should catch it. The place is written like this:

| It says | It means |
| --- | --- |
| `5` | Line 5 of a CSV file, counting the title as line 1 |
| `machine 5 ip` | The `ip` of the 5th machine in `network.yaml`, counting from the top |
| `domain` | The `domain` field in `network.yaml` |
| `file` | The whole file is the problem |

"machine 5" is not SERVER-05. It is the 5th in the list, SERVER-03. The validator counts instead of showing the name, because the name could be a real one.

## How to run the validator

Run these inside the `trapnet` folder. The first line is needed only once.

```
python -m pip install -r validator/requirements.txt
python validator/validate.py files nilemed/clean
python validator/validate.py files nilemed/broken/C2
python -m pytest validator
```

| Command | What you should see |
| --- | --- |
| The clean files | `ACCEPTED` |
| The broken folder C2 | `REJECTED  network.yaml  machine 5 ip  C2 ...` This is the correct result |
| All the tests | Every test passes |

To check a selection, the validator also needs Mira's `generator/machine_types.yaml`, which says how much memory each machine uses:

```
python validator/validate.py selection nilemed/clean nilemed/selections/good.yaml
```

## How everything runs together

1. The client gives us `raw/`.
2. Zeina's anonymiser hides the names and writes `out/clean/`.
3. Menna's validator checks those files, then checks the selection.
4. Mira's generator turns them into `out/range.yml`, the plan for building the lab.

**Why is there a `clean/` folder made by hand?** So Menna and Mira can test before the anonymiser is finished, and so we can check the anonymiser's result. When the programs are connected, they use `out/clean/`, not `nilemed/clean/`.

## Rule

Never copy this page to a lab machine.
