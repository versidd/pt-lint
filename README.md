# pt-lint

pt-lint checks Cisco configs from Packet Tracer (or real gear) and tells you what is wrong before you lose an hour testing pings.

You give it the `show running-config` of each device. It reads them all together, figures out how the devices are connected and points out the usual mistakes: a VLAN missing on one side of a trunk, a DHCP pool with the wrong gateway, an ACL line that can never match, an OSPF network in the wrong area, and so on. For each problem it also prints the commands to fix it.

<img width="1864" height="1874" alt="terminal-report" src="https://github.com/user-attachments/assets/4751edf6-e670-4aee-8846-460dc34e18d6" />


The reports are written in French.

## What it checks

There are 59 rules, grouped like this:

- devices and interfaces (duplicate hostnames, interfaces left in shutdown)
- IP addressing (duplicate IPs, overlapping subnets)
- default gateways and static routes
- DHCP (pools, excluded addresses, `ip helper-address`)
- ACLs and wildcards (shadowed lines, ACL applied but not defined, bad wildcards)
- NAT and PAT
- routing (OSPF, EIGRP, RIP)
- switching (trunks, native VLAN, allowed VLANs, DTP, EtherChannel, router-on-a-stick)
- security (SSH, Telnet, passwords)

Run `pt-lint --list-rules` to see all of them.

## Install

You need Python 3.9 or newer. There are no other dependencies.

```
pip install git+https://github.com/versidd/pt-lint
```

You can also clone the repo and run it without installing anything:

```
git clone https://github.com/versidd/pt-lint
cd pt-lint
python -m ptlint exemples/lab-erreurs
```

## Get your configs out of Packet Tracer

1. Open the CLI of a device and type `show running-config`.
2. Copy the whole output into a text file named after the device, for example `R1.txt`.
3. Do the same for every router and switch, and put all the files in one folder.

<img width="532" height="540" alt="packet-tracer-export" src="https://github.com/user-attachments/assets/9e02d9a4-1a85-41a1-8852-cd1018ea8ccd" />


If you also paste the output of `show cdp neighbors` (and `show vlan brief` for switches) at the end of each file, pt-lint knows exactly which port is plugged into which. That makes the trunk and EtherChannel checks more precise. The `--More--` prompts are removed automatically, so you can copy the text as it is.

## Usage

Check a whole folder:

```
pt-lint configs/
```

Or only some files:

```
pt-lint R1.txt R2.txt SW1.txt
```

When everything is fine, you get a short summary:

<img width="1661" height="615" alt="clean-lab" src="https://github.com/user-attachments/assets/c68af6a9-ae3f-43a0-9605-015b5dd83ac2" />


### Markdown report

```
pt-lint configs/ -f markdown -o report.md
```

The Markdown report has a table of all the problems, an addressing table and a topology diagram (Mermaid). GitHub displays the diagram directly when you open the file.

<img width="1764" height="1765" alt="markdown-report" src="https://github.com/user-attachments/assets/90405c4e-8cc7-4eea-9054-0a2284792756" />


There is an example in [exemples/rapport-lab-erreurs.md](exemples/rapport-lab-erreurs.md).

### Other options

| Option | What it does |
| --- | --- |
| `-f text`, `-f markdown`, `-f json` | output format (text by default) |
| `-o FILE` | write the report to a file |
| `--ignore SEC003,DHCP008` | skip some rules (`--ignore SEC` skips the whole family) |
| `--min-severity erreur` | only show problems of this level or higher (`info`, `attention`, `erreur`) |
| `--no-color` | no colors in the terminal |
| `--list-rules` | list every rule |

The exit code is 0 when there is no error, 1 when there is at least one, and 2 if the command itself is wrong. So you can use it in a script or a CI job.

## Try it on the examples

The `exemples` folder has the same small lab twice (two routers, two switches):

<img width="640" height="385" alt="example-lab" src="https://github.com/user-attachments/assets/2f3b322b-9392-4876-a7a1-53e8878c40ca" />


- `exemples/lab-erreurs` has mistakes on purpose
- `exemples/lab-corrige` is the fixed version

```
pt-lint exemples/lab-erreurs
pt-lint exemples/lab-corrige
```

## Limits

pt-lint only reads text. It doesn't connect to the devices and it doesn't simulate the network, so it can miss problems that only show up at runtime (a cable in the wrong port without CDP output, for example). It is meant to catch the common lab mistakes quickly, not to replace testing.

## Run the tests

```
python -m unittest discover -s tests
```
