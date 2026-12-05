<a href="https://cyber-defence.io"><picture><source media="(prefers-color-scheme: dark)" srcset="images/logo-dark.svg"><img src="images/logo-light.svg" alt="UK Cyber Defence" align="right" width="100" height="100"></picture></a>

# Wazuh Zeek Node — UK Cyber Defence [![UK Cyber Defence][brand-shield]][site-url]
> A Zeek network sensor that turns mirrored traffic into Wazuh alerts, on a server or in Docker.

[![CI][ci-shield]][ci-url]
[![Stars][stars-shield]][stars-url]
[![Forks][forks-shield]][forks-url]
[![Licence][license-shield]][license-url]
[![Last commit][commit-shield]][commit-url]
[![Zeek 9.0 LTS][zeek-shield]][zeek-url]
[![Wazuh 4.14][wazuh-shield]][wazuh-url]
[![Ubuntu 26.04 LTS][ubuntu-shield]][ubuntu-url]
[![Docker][docker-shield]][docker-url]
[![Community][matrix-shield]][matrix-url]
[![Visit us][site-shield]][site-url]

<p align="center">
  <a href="https://cyber-defence.io"><strong>UK Cyber Defence »</strong></a>
  <br />
  <a href="https://docs.zeek.org/">Zeek Docs</a> · <a href="https://documentation.wazuh.com/4.14/">Wazuh Docs</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh">Wazuh Rules</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode">Raspberry Pi Edition</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh-zeek-node/issues">Report an issue</a>
</p>

A network sensor that watches traffic with [Zeek](https://zeek.org/) and reports what it finds to UK Cyber Defence's Wazuh managers. It runs on Ubuntu 26.04 LTS, either installed directly on a server or as two Docker containers, and pairs with the Zeek rules in the public ruleset, [UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh) (`rules/132700-zeek.xml` and `rules/150000-zeek_sensor.xml`).

The node captures from a SPAN port or network TAP with Zeek 9.0 (the current long-term support release) using AF_PACKET workers. Zeek writes its logs as JSON and keeps them on the sensor, compressed, for a configurable period. A Wazuh agent on the node forwards the logs the rules need to the managers, where the rules turn them into alerts. Every record carries the sensor's name (`_sensor`), the client short code (`_client`) and the name of its log (`_path`), so it can be traced back once it reaches Graylog and Pulse.

## Contents

- [How it works](#how-it-works)
- [Requirements and sizing](#requirements-and-sizing)
- [Configuration](#configuration)
- [Installing on bare metal](#installing-on-bare-metal)
- [Running in Docker](#running-in-docker)
- [What is sent to Wazuh](#what-is-sent-to-wazuh)
- [Detections](#detections)
- [Threat intelligence](#threat-intelligence)
- [Operating the node](#operating-the-node)
- [Security](#security)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Repository layout](#repository-layout)
- [Licence](#licence)

## How it works

```
   SPAN port / TAP                         Zeek node (Ubuntu 26.04 LTS)
  ─────────────────►  capture NIC  ──►  Zeek 9.0: logger, manager, proxy,
                       (no IP)           AF_PACKET workers
                                             │  JSON logs, /opt/zeek/logs
                                             ▼
                                         Wazuh agent  ── TLS 1514/tcp ──►  HAProxy ──► Wazuh managers
                                         (selected logs)                                 │ rules 132700-132732,
                                                                                         │ 150000-150119
                                                                                         ▼
                                                                                   Graylog ──► Pulse
```

Zeek runs as an unprivileged `zeek` user that holds only the two capabilities packet capture needs. The node adds a small set of Zeek scripts of its own (`zeek/site/ukcd/`):

| Script | What it does |
|---|---|
| `log-extensions.zeek` | Adds `_path`, `_sensor` and `_client` to every record. |
| `wazuh-logs.zeek` | Writes two extra, filtered logs for Wazuh: `conn_wazuh.log` holds only connections worth an alert, each with a `ukcd_reason` (`inbound_admin_service`, `outbound_risky_service`, `large_upload`, `long_connection`, `cleartext_service`, and `rejected` if enabled); `files_wazuh.log` holds only executables, scripts, installers and disk images. The full `conn.log` and `files.log` stay on the sensor. |
| `scan.zeek` | Port and address scan detection (`UKCD::Port_Scan`, `UKCD::Address_Scan`), which Zeek no longer ships. |
| `dns-tunnelling.zeek` | Raises `UKCD::DNS_Tunnelling` when one client looks up many distinct names below one domain. |
| `intel.zeek` | Loads the UK Cyber Defence indicator lists and logs each sighting once an hour per host pair. |

The rest of the site policy (`zeek/site/ukcd-local.zeek`) loads Zeek's own detections: SSH and FTP password guessing, SQL injection, certificate validation and expiry, weak TLS, Heartbleed, vulnerable software, internal names resolving externally, Windows shell signatures, Community ID, VLAN and MAC logging, capture-loss and statistics. It deliberately does not load `detect-MHR`, which would send the hash of every file seen to a third party.

The node's own settings (sensor name, client, monitored networks, DNS zones, intel files, a random digest salt) are generated into `/opt/zeek/etc/zeek-node/node-config.zeek` by `zeek-node-configure` from a single configuration file or the container environment, so the same scripts serve both deployments.

## Requirements and sizing

The node needs Ubuntu 26.04 LTS on amd64 or arm64, a management interface with a route to the Wazuh managers (1514/tcp, and 1515/tcp for enrolment), and one or more capture interfaces connected to a SPAN port or TAP. A capture interface should carry no IP address. For the daily intelligence refresh the node also needs HTTPS access to `raw.githubusercontent.com`.

Zeek's cost grows with traffic. As a starting point, plan one CPU core for each 250 Mbit/s of sustained traffic plus two cores for the logger, manager, proxy and agent, 4 GB of memory plus 1 GB per worker, and around 10 GB of disk per day per 100 Mbit/s of average traffic for the retained logs. `ZEEK_WORKERS_PER_INTERFACE=auto` uses all cores but two. The `capture_loss.log` alerts (rule 150115) show when a sensor is too small.

The Wazuh agent can send at most 1,000 events per second. With the default set of logs the busiest is `dns.log`. A network of a few hundred users stays well within 500 events per second; on a larger network raise `WAZUH_EPS`, drop `dns` from `WAZUH_LOGS`, or run more than one sensor.

## Configuration

Both deployments read the same keys: on bare metal from `/etc/zeek-node/zeek-node.conf`, in Docker from `.env`. [`config/zeek-node.conf.example`](config/zeek-node.conf.example) documents each one. The file is parsed, not executed: unknown keys are refused, values are validated, and an empty value means the default.

| Key | Default | Meaning |
|---|---|---|
| `ZEEK_INTERFACES` | (required) | Capture interface(s), comma-separated. |
| `ZEEK_WORKERS_PER_INTERFACE` | `auto` | AF_PACKET workers per interface. |
| `ZEEK_LOCAL_NETS` | RFC 1918 and `fc00::/7` | The client's internal networks. Zeek uses them to tell inbound from outbound, so the rules depend on them being right. |
| `ZEEK_LOCAL_ZONES` | | Internal DNS zones, for the external-name detection. |
| `ZEEK_SENSOR_NAME` | host name | Sensor and agent name. |
| `ZEEK_CLIENT` | | Client short code as stored in Pulse; added to every record and used for the default agent group `Linux_<code>`. |
| `ZEEK_LOG_RETENTION_DAYS` | `30` | Days of compressed log archives kept on the sensor. |
| `ZEEK_CAPTURE_FILTER` | | Optional BPF filter for all capture. |
| `ZEEK_AF_PACKET_BUFFER_MB` | `128` | AF_PACKET ring per worker. |
| `ZEEK_NIC_TUNING` | `yes` | Turn off NIC offloads and enable promiscuous mode on the capture interfaces. |
| `ZEEK_SHIP_REJECTED` | `no` | Also send every refused connection attempt, for the Wazuh blog rules 132703 and 132704. The node's scan detection reports scans either way. |
| `ZEEK_SCAN_IGNORE` | | Sources never reported as scanners, such as authorised vulnerability scanners. |
| `ZEEK_INTEL_SYNC` | `yes` | Refresh the intel files daily. |
| `ZEEK_INTEL_BASE_URL` | the public ruleset's `lists/` | Where the indicator lists come from. |
| `WAZUH_MANAGER` | `xdr.hedsec.cyber-defence.io` | The managers, through the HAProxy load balancers. |
| `WAZUH_MANAGER_PORT` | `1514` | |
| `WAZUH_REGISTRATION_SERVER` | `WAZUH_MANAGER` | Enrolment service. |
| `WAZUH_REGISTRATION_PORT` | `1515` | |
| `WAZUH_REGISTRATION_PASSWORD_FILE` | `/etc/zeek-node/wazuh-registration.pass` | Enrolment password (bare metal; Docker uses a secret). |
| `WAZUH_MANAGER_CA_FILE` | | CA certificate of the enrolment service; when set, the agent will not enrol with a manager it cannot verify. |
| `WAZUH_AGENT_NAME` | `ZEEK_SENSOR_NAME` | |
| `WAZUH_AGENT_GROUPS` | `Linux_<ZEEK_CLIENT>` | Agent groups; each must exist on the manager. |
| `WAZUH_LOGS` | see [below](#what-is-sent-to-wazuh) | Zeek logs forwarded to Wazuh. |
| `WAZUH_EPS` | `500` | Events per second the agent may send (at most 1,000). |
| `WAZUH_HOST_MONITORING` | `yes` (bare metal), `no` (Docker) | File integrity monitoring, SCA, rootcheck, inventory and journald for the sensor host itself. |

## Installing on bare metal

On a fresh Ubuntu 26.04 LTS server, as root:

```bash
git clone https://github.com/UK-Cyber-Defence/wazuh-zeek-node.git
cd wazuh-zeek-node
sudo ./install.sh                     # first run installs the example configuration and stops
sudo vi /etc/zeek-node/zeek-node.conf # set at least ZEEK_INTERFACES, ZEEK_LOCAL_NETS, ZEEK_CLIENT
sudo install -m 0600 /dev/null /etc/zeek-node/wazuh-registration.pass
sudo vi /etc/zeek-node/wazuh-registration.pass
sudo ./install.sh --firewall 10.20.0.0/24   # the management network; omit --firewall to leave the firewall alone
```

The installer adds the Zeek (openSUSE Build Service) and Wazuh apt repositories, each with a signing key whose fingerprint is pinned in the script, installs `zeek-9.0-core`, `zeekctl-9.0` and `wazuh-agent` at a pinned version (held, and pinned so nothing else is taken from the Wazuh repository), creates the `zeek` user, installs the scripts in `/opt/zeek-node` and the systemd units, validates the configuration, starts Zeek and then the agent, and reports whether the agent has connected. `--firewall CIDR` enables UFW with all inbound traffic refused except SSH from that network. Re-running the script upgrades the node's own files and re-applies the configuration; it never touches the configuration file or the password.

| Unit | Role |
|---|---|
| `zeek-nic-tune.service` | Brings the capture interfaces up in promiscuous mode with ARP off and offloads disabled. |
| `zeek.service` | Generates the configuration as root, then deploys and runs Zeek as `zeek` with `CAP_NET_RAW` and `CAP_NET_ADMIN` only, under systemd sandboxing. |
| `zeek-health.timer` | Every 5 minutes: `zeekctl cron` housekeeping and the health check; a node that has stopped restarts Zeek through `zeek-recover.service` (at most three times an hour). |
| `zeek-intel-sync.timer` | Daily intelligence refresh. |
| `wazuh-agent.service` | The stock unit, ordered after Zeek by a drop-in. |

After changing the configuration, `sudo systemctl restart zeek wazuh-agent`. To check the agent configuration without applying it, `sudo /opt/zeek-node/bin/wazuh-agent-configure --check`. `sudo ./uninstall.sh` removes the node's units and scripts and keeps Zeek, the agent, the configuration and the logs; `--purge` removes those too.

## Running in Docker

```bash
git clone https://github.com/UK-Cyber-Defence/wazuh-zeek-node.git
cd wazuh-zeek-node
cp config/zeek-node.conf.example .env          # set at least ZEEK_INTERFACES, ZEEK_LOCAL_NETS, ZEEK_CLIENT
install -m 0600 /dev/null secrets/wazuh-registration.pass
vi secrets/wazuh-registration.pass
docker compose build
docker compose up -d
docker compose ps                              # both containers should become healthy
```

The `zeek` container uses the host's network so it can see the capture interfaces. It starts as root with eight capabilities only long enough to write the configuration, tune the interfaces and hand its volumes to the `zeek` user, then drops to that user for good, keeping `CAP_NET_RAW` and `CAP_NET_ADMIN` as ambient capabilities and nothing else in its bounding set. Its root filesystem is read-only and `no-new-privileges` is set. The `wazuh-agent` container mounts Zeek's log volumes read-only, keeps its agent key in a volume so a recreated container keeps its identity rather than enrolling again, and starts only once Zeek is healthy. Both images are built from `ubuntu:26.04`; the Zeek and Wazuh repository keys are fetched during the build and checked against pinned fingerprints.

Inside the container a supervisor replaces systemd: it runs `zeekctl cron` and the health check every 5 minutes (which also restarts a crashed node) and refreshes the intelligence daily. Configuration changes take effect with `docker compose up -d --force-recreate`. Behind a TLS-inspecting proxy, give the build its CA bundle as a secret, which is not kept in the images:

```bash
docker build --secret id=build_ca,src=/path/to/ca.pem -f docker/zeek/Dockerfile -t ukcd/zeek-node-zeek:9.0 .
```

## What is sent to Wazuh

`WAZUH_LOGS` lists the Zeek logs the agent forwards. The default carries everything the rules use at a volume a manager handles comfortably:

| Log | Volume | Used for |
|---|---|---|
| `notice` | low | Zeek's and the node's detections (scans, guessing, tunnelling, TLS, Heartbleed, capture loss). |
| `intel` | low | Indicator sightings. |
| `conn_wazuh` | low | Exposed admin services, risky egress, large uploads, long connections, cleartext services. |
| `files_wazuh` | low | Executable, script and installer transfers. |
| `dns` | high | DGA, tunnelling, long names, the blog's DNS spoofing rules. |
| `http`, `ssl` | medium | Log4Shell, payloads by IP address, PowerShell, path traversal, basic authentication, DNS over HTTPS. |
| `ssh`, `ftp`, `snmp`, `rdp`, `software`, `smb_mapping` | low | Service logins, default SNMP communities, legacy RDP, admin shares, new software. |
| `capture_loss`, `reporter` | low | Sensor health. |

`kerberos`, `ntlm`, `dce_rpc` and `smb_files` add Kerberoasting, NTLM spraying, DCSync and remote service and task creation detections; they are busy on Windows networks, so add them where a sensor watches domain controllers, and fill in the `zeek-domain-controllers` list on the managers first. `conn`, `files`, `x509`, `dhcp`, `weird`, `known_hosts` and `known_services` can be added for investigation but no rule alerts on them. The sensor's own health line (`/opt/zeek/logs/zeek_health.log`) is always sent.

The agent reads each file from its start: `zeek-node-touch-logs` creates every listed log before the agent starts, because the agent would skip the beginning of a file that appeared later.

## Detections

The rules are in the ruleset repository and are described in its README under *Zeek Network Sensor Rules*. In brief, the sensor raises alerts for internet hosts reaching internal administrative services (150000), internal hosts using SMB, RDP and similar towards the internet (150001), large uploads and long-lived external connections (150002, 150003), cleartext services and logins (150004, 150085, 150025), DGA and DNS tunnelling (150011, 150015, 150012, 150065), Log4Shell (150020, 150021), payload downloads (150022, 150041, 150043), PowerShell web requests (150023), DNS over HTTPS (150030), lateral tool transfer over SMB (150042, 150097), port and address scans (150051, 150052), password guessing (150053, 150056, 150082, 150106), Kerberoasting (150101), DCSync (150110), remote service and task creation (150111, 150112), threat intelligence matches (150075 to 150079) and sensor health (150115 to 150119).

Two seed lists in the ruleset hold each environment's exceptions: `zeek-approved-inbound-hosts` (hosts such as an SSH bastion that may be reached from the internet) and `zeek-domain-controllers`. Declare them on every manager node with the ruleset's `tools/declare-lists.sh` before deploying the rules.

## Threat intelligence

`zeek-node-intel-sync` downloads the Hive lists (`hive-attacker-ips`, `hive-3xk-ranges`, `hive-payload-hosts`, `hive-malware-sha256`) and the malicious-ioc lists (`malicious-ip`, `malicious-domains`, `malware-hashes`) from the ruleset repository, validates every entry, and writes them as Zeek intel files in `/var/lib/zeek-node/intel/`. Zeek re-reads a file when it changes and then matches the indicators against every connection, DNS lookup, HTTP host, TLS server name and file hash it sees. Indicators expire three days after they were last refreshed, so an entry removed from a list drops out of the sensor. A failed download leaves the existing file in place and is retried an hour later.

The download uses HTTPS (TLS 1.2 or later, certificate verified) and honours `HTTPS_PROXY` and `SSL_CERT_FILE`. On a sensor without internet access, set `ZEEK_INTEL_SYNC=no` and load a copy of the ruleset's `lists/` directory by hand:

```bash
sudo -u zeek /opt/zeek-node/bin/zeek-node-intel-sync --source /path/to/wazuh/lists
```

The lists to convert are named in [`lib/intel-lists.conf`](lib/intel-lists.conf).

## Operating the node

| Task | Bare metal | Docker |
|---|---|---|
| Zeek status | `sudo -u zeek /opt/zeek/bin/zeekctl status` | `docker compose exec -u zeek zeek /opt/zeek/bin/zeekctl status` |
| Latest health result | `tail -1 /opt/zeek/logs/zeek_health.log` | `docker compose exec zeek /opt/zeek-node/bin/zeek-node-health --status` |
| Agent connection | `grep status= /var/ossec/var/run/wazuh-agentd.state` | `docker compose exec wazuh-agent grep status= /var/ossec/var/run/wazuh-agentd.state` |
| Live logs | `/opt/zeek/logs/current/` | the `zeek-logs` volume |
| Archived logs | `/opt/zeek/logs/YYYY-MM-DD/` | the `zeek-logs` volume |
| Refresh intel now | `sudo systemctl start zeek-intel-sync` | `docker compose exec -u zeek zeek /opt/zeek-node/bin/zeek-node-intel-sync` |
| Apply configuration | `sudo systemctl restart zeek wazuh-agent` | `docker compose up -d --force-recreate` |

The health check reports `ok`, `degraded` (log disk over 90% full) or `down` (a Zeek node not running); the managers alert on the last two (150118, 150119). Zeek patch releases in the 9.0 series arrive with `apt upgrade` on bare metal and with `docker compose build --pull` in Docker. The Wazuh agent version is pinned and held: raise it with `--wazuh-version` (or the `WAZUH_AGENT_VERSION` build argument) only after the managers have been upgraded, because an agent must never be newer than its manager.

## Security

The node is built to be safe to place on a sensitive network segment. Zeek never runs as root: it has only the capabilities needed to capture, and on bare metal its unit is sandboxed (read-only system, private `/tmp`, no new privileges, restricted address families and kernel interfaces). All Zeek ports (cluster communication, metrics and WebSocket) listen on the loopback interface only, and the capture interfaces are brought up with ARP off. The Wazuh agent refuses remote commands and has active response disabled, so nothing on the sensor can be run from a manager. Package repositories are trusted only through pinned key fingerprints, and only the agent package may come from the Wazuh repository. The configuration is parsed rather than executed and refused if anyone but root can write it; the enrolment password is readable by root alone and is never written to the configuration or logs; the digest salt is random per sensor. Zeek's notice e-mails are disabled. Optionally, the installer locks the host down with UFW.

Two things are left to the operator: keep the capture interfaces free of IP addresses, and keep management access (SSH) restricted to the management network, which `--firewall` does on bare metal.

## Testing

`tests/run-tests.sh` tests the whole chain on one Linux host with Docker, `tcpreplay`, `iproute2` and `python3-scapy`: it builds both images, starts a throwaway Wazuh 4.14.11 manager, deploys a checkout of the ruleset to it with the ruleset's own `declare-lists.sh` and `deploy.sh`, runs the node on a veth pair, seeds the intel files from the ruleset's lists, replays a synthetic capture built by `tests/gen-test-pcap.py`, and checks that each expected rule raised an alert:

```bash
sudo tests/run-tests.sh /path/to/UK-Cyber-Defence/wazuh
```

The GitHub workflow runs the same test, with `shellcheck` and Python checks, on every push and weekly.

## Troubleshooting

If nothing reaches Wazuh, check in order that Zeek sees traffic (`capture_loss.log` should show `acks` above zero and `conn.log` should grow), that the agent is connected, and that the managers have the Zeek rules deployed. `CaptureLoss::Too_Little_Traffic` (rule 150069) usually means the SPAN port or TAP is not delivering packets. If the agent will not enrol, check the password, that the group in `WAZUH_AGENT_GROUPS` exists on the manager, and that no other agent already has the same name. The agent's log reports a missing Zeek log once at start-up, which is normal for logs Zeek has not written yet. On bare metal, `journalctl -u zeek -u zeek-health -u zeek-intel-sync` shows the node's own messages; in Docker, `docker compose logs`.

## Repository layout

| Path | Contents |
|---|---|
| `install.sh`, `uninstall.sh` | Bare-metal installer and remover. |
| `compose.yaml`, `docker/` | Docker Compose file and the two images. |
| `bin/` | `zeek-node-configure` (Zeek configuration), `wazuh-agent-configure` (agent configuration), `zeek-node-nic-tune`, `zeek-node-health`, `zeek-node-intel-sync`, `zeek-node-touch-logs`, and the container entrypoints. |
| `lib/` | Shared shell functions, configuration parsing and validation; the intel list table. |
| `zeek/site/` | Site policy and the UK Cyber Defence Zeek scripts. |
| `systemd/` | Units, the agent drop-in and the logrotate file. |
| `config/` | Example configuration. |
| `tests/` | End-to-end test and test capture generator. |

## Licence

MIT, copyright 2026 UK Cyber Defence Ltd; see [LICENSE](LICENSE). Zeek is distributed under the BSD licence and the Wazuh agent under the GNU GPL version 2; neither is included in this repository, and both are installed from their projects' own repositories.

## Author

**Peter Bassill** — [UK Cyber Defence](https://cyber-defence.io) ([peter@cyber-defence.io](mailto:peter@cyber-defence.io))

<!-- Badges -->
[brand-shield]: https://img.shields.io/badge/UK%20Cyber%20Defence-Detect%20%C2%B7%20Defend%20%C2%B7%20Disrupt-39b7c4
[site-shield]: https://img.shields.io/badge/Visit%20us-cyber--defence.io-39b7c4
[site-url]: https://cyber-defence.io
[stars-shield]: https://img.shields.io/github/stars/UK-Cyber-Defence/wazuh-zeek-node
[stars-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-node/stargazers
[forks-shield]: https://img.shields.io/github/forks/UK-Cyber-Defence/wazuh-zeek-node
[forks-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-node/network/members
[license-shield]: https://img.shields.io/github/license/UK-Cyber-Defence/wazuh-zeek-node
[license-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-node/blob/main/LICENSE
[commit-shield]: https://img.shields.io/github/last-commit/UK-Cyber-Defence/wazuh-zeek-node
[commit-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-node/commits/main
[wazuh-shield]: https://img.shields.io/badge/Wazuh-4.14-3595F9
[wazuh-url]: https://documentation.wazuh.com/4.14/
[matrix-shield]: https://img.shields.io/badge/Community-%23community%3Acomms.cyber--defence.io-000000?logo=matrix&logoColor=white
[matrix-url]: https://matrix.to/#/#community:comms.cyber-defence.io
[ci-shield]: https://github.com/UK-Cyber-Defence/wazuh-zeek-node/actions/workflows/ci.yml/badge.svg?branch=main
[ci-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-node/actions/workflows/ci.yml
[zeek-shield]: https://img.shields.io/badge/Zeek-9.0%20LTS-00447C
[zeek-url]: https://zeek.org/
[ubuntu-shield]: https://img.shields.io/badge/Ubuntu-26.04%20LTS-E95420?logo=ubuntu&logoColor=white
[ubuntu-url]: https://ubuntu.com/server
[docker-shield]: https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white
[docker-url]: https://github.com/UK-Cyber-Defence/wazuh-zeek-node#running-in-docker
