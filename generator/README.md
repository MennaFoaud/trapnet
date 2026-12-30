# TrapNet generator

This program turns the machines a client selected into a **Ludus range file**. Ludus is the tool that builds our lab network, and the range file is the text file that tells it which machines to build.

Without the generator, we would write that file by hand for every client.

## Where it fits

```text
raw files → anonymiser (Zeina) → file check and selection check (Menna) → generator (Mira) → range file
```

**Run Menna's two checks first.** The generator does not judge whether a selection is sensible. For example, it accepts `isolated.yaml` and `too-big.yaml`, which her validator blocks.

The generator only writes a file. It does not build or change anything in the lab.

## Run it

You need Python 3.10 or newer. Run everything from the main `trapnet` folder.

First time only:

```powershell
python -m pip install pyyaml pytest
```

Try it with Maya's clean files:

```powershell
python generator/generate.py nilemed/clean nilemed/selections/good.yaml out/range.yml
```

You should see `Wrote 3 machines`, and the result is in `out/range.yml`.

The three parts after `generate.py` are:

1. the folder with the clean files (in the full chain, this is `out/clean`)
2. the client's selection
3. the file to write. If it already exists, it is replaced

## Files in this folder

| File | What it is |
| --- | --- |
| `generate.py` | The program |
| `machine_types.yaml` | The image, memory and processors for each operating system. Menna's memory check reads it too, so tell her before changing it |
| `tests/test_generate.py` | The automatic tests |
| `tests/mm-range.yml` | The range file of our working lab, `MM`, which the tests compare against. Until Mira replaces it with the real one, it is a copy from the setup guide |

## How it decides each setting

| Setting in the range file | Where it comes from |
| --- | --- |
| `vm_name`, `hostname` | The machine's placeholder name |
| `template`, `ram_gb`, `cpus` | The machine's `os`, looked up in `machine_types.yaml` |
| `vlan` (the separate lab network it joins) | The zone's position in `network.yaml`: users 10, servers 20, dmz 30, backup 40 |
| `ip_last_octet` | The last number of the machine's IP |
| `domain` | Windows only. The domain controller is `primary-dc`, and other Windows machines are `member` |
| `windows` or `linux` | The machine's `os` |

**Do not change the order of the zones in `network.yaml`.** The network numbers depend on it.

### Example

`SERVER-02` in `network.yaml`:

```yaml
- {name: SERVER-02, type: file_server, os: debian_12, zone: servers, ip: 10.10.20.11, depends_on: [SERVER-01]}
```

becomes this in the range file:

```yaml
- vm_name: '{{ range_id }}-SERVER-02'
  hostname: SERVER-02
  template: debian-12-x64-server-template
  vlan: 20
  ip_last_octet: 11
  ram_gb: 2
  cpus: 2
  linux: true
```

Leave `{{ range_id }}` as it is. Ludus replaces it with the range's name, such as `MM`.

## If you see an error

The program stops and does not write a file. An older `out/range.yml` stays there, so do not mistake it for a new one.

| Message contains | What to do |
| --- | --- |
| `is not in network.yaml` | The selection names a machine that does not exist. Check the spelling |
| `no lab image for operating system` | Use one of the four systems in `machine_types.yaml` |
| `a machine is selected twice` | Remove the repeated name from the selection |
| `No such file or directory` | Check the path, and that you are in the main `trapnet` folder |
| `No module named 'yaml'` | Run the install command above |

## Test it

```powershell
python -m pytest generator
```

It should end with `6 passed`. The tests check that:

- the three machines from `good.yaml` match `MM`, except for names and domain
- two runs give identical files
- `SERVER-04` gets Debian 13 and VLAN 30
- an unknown machine, a repeated machine or an unknown operating system gives an error and no file

## Not included yet

- Deploying the range file. Do not deploy it before finals.
- Turning the client's firewall rules into Ludus network rules.
- Creating the users and groups. The Ansible role will do that.
