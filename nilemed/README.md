# NileMed fake content

Invented staff, files and bait for the TrapNet lab. NileMed Supplies does not exist.

| Item | What it is | Goes on the lab machines? |
| --- | --- | --- |
| `employees.csv` | 20 invented employees | Used to create the accounts |
| `honeytokens.csv` | The list of all bait, with a unique ID for each | **Never** |
| `decoy01/` | Description and logins of the first decoy | Only `userdb.txt` |
| `plant/` | The files an attacker will find, sorted by machine | Yes |

## Rules

1. **Never copy this README, `honeytokens.csv` or `description.md` to a lab machine.** They tell the attacker what is bait.
2. **Nobody on the team opens or uses bait during a test,** and the user simulator must skip it. Otherwise the alarm means nothing.
3. **One bait, one unique name.** Windows logs the user name of a failed login but not the password, so the user name is what tells us which bait was used.
4. **Bait admin accounts have no real power.** A login attempt is logged even when the account does not exist, so do not create the `adm_` accounts.
5. **Keep this repository private.** Never add a real password, key or `.conf` file.

## Where files go in the first small network

The first network has only dc01, pc01, srv01 and decoy01. The column `first_lab_host` in `honeytokens.csv` says where each bait goes for now. Files for `fs01` and `ws-it01` go on pc01. `later` means the machine does not exist yet.

## Set the dates when you plant a file

Git does not keep file dates, so a downloaded file looks brand new. Give it an older date after copying it. In PowerShell:

```powershell
$f = Get-Item "C:\Finance\salaries_2026.xlsx"
$f.CreationTime = "2026-01-11 10:20"; $f.LastWriteTime = "2026-12-20 14:05"
```

On Linux: `touch -d "2026-10-04 11:30" /srv/it/server_access.txt`

## Still to create

- `svc_backup` in Active Directory: an ordinary user with a service name (SPN) and a weak password. No admin rights, and nothing may use it.
- `full_backup_2026-12-20.tar.gz` for bkp01.
- The saved browser login on ws-fin01.
