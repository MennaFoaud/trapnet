# First decoy: decoy01

This is the answer to step 8.1 of the lab setup guide.

> **In one paragraph:** decoy01 pretends to be `ssh01`, the jump server that NileMed's remote IT staff log in to over SSH. It accepts a few weak passwords. Everything in it is invented, and the Cowrie tool records every login attempt, password and typed command. It must never reach our laptops, the home network or the internet.

| Question | Answer |
| --- | --- |
| Role | Jump server: a computer staff log in to first, and from there reach the other servers |
| Name the attacker sees | `ssh01` |
| Owner in the story | Jana Salem, Systems Administrator |
| Weakness | Weak passwords, listed in `userdb.txt` |
| How an attacker finds it | A network scan, or the note `server_access.txt` on srv01 |
| What is fake | Every account, file and name |
| What it records | Each login attempt, password and typed command |
| What it must never reach | Our laptops, the home network, the internet |

## Set it up in Stage 8 (after step 8.3)

1. Copy `userdb.txt` into Cowrie's `etc` folder. Each line is `user:x:password`, and only these logins will work.
2. In `cowrie.cfg` in the same folder, set the name the attacker sees:

   ```ini
   [honeypot]
   hostname = ssh01
   ```

3. Restart Cowrie.

## Check it

- `ssh -p 2222 nmops@<decoy01 address>` with the password from `userdb.txt` logs in, and the prompt says `ssh01`.
- Any login that is not in the file is refused.
- Both attempts appear in Cowrie's log.
