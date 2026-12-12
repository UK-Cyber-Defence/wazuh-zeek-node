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

A network sensor that watches traffic with [Zeek](https://zeek.org/) and reports what it finds to Wazuh managers: your own, or UK Cyber Defence's for clients of its SOC. It runs on Ubuntu 26.04 LTS, either installed directly on a server or as two Docker containers, and pairs with the Zeek rules in the public ruleset, [UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh) (`rules/132700-zeek.xml`, `rules/150000-zeek_sensor.xml` and, for industrial control systems, `rules/150200-zeek_ics.xml`).

The node captures from a SPAN port or network TAP with Zeek 9.0 (the current long-term support release) using AF_PACKET workers. Zeek writes its logs as JSON and keeps them on the sensor, compressed, for a configurable period. A Wazuh agent on the node forwards the logs the rules need to the managers, where the rules turn them into alerts. Every record carries the sensor's name (`_sensor`), the client short code (`_client`) and the name of its log (`_path`), so it can be traced back once it reaches Graylog and Pulse.

## Contents

- [Deploying with your own Wazuh](#deploying-with-your-own-wazuh)
- [UK Cyber Defence deployments](#uk-cyber-defence-deployments)
- [How it works](#how-it-works)
- [Requirements and sizing](#requirements-and-sizing)
- [Configuration](#configuration)
- [Installing on bare metal](#installing-on-bare-metal)
- [Running in Docker](#running-in-docker)
- [What is sent to Wazuh](#what-is-sent-to-wazuh)
- [Detections](#detections)
- [Industrial control systems](#industrial-control-systems)
- [Threat intelligence](#threat-intelligence)
- [Operating the node](#operating-the-node)
- [Security](#security)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Repository layout](#repository-layout)
- [Licence](#licence)

## Deploying with your own Wazuh

The node is open source and works with any Wazuh 4.14 deployment. Nothing in it contacts UK Cyber Defence unless you configure it to. Three things are needed on the manager, and a handful of settings on the node.

**On the manager**

1. **The rules.** Three files from the public ruleset, [UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh): `rules/132700-zeek.xml`, `rules/150000-zeek_sensor.xml` and `rules/150200-zeek_ics.xml`. They stand alone: 179 rules, numbered 132700 to 132733 and 150000 to 150256, which use Wazuh's built-in JSON decoder and no lists. Check that your own rules do not use those numbers, then copy the files in and restart the manager. On a cluster, do this on the master, which copies custom rules to the workers.

   ```bash
   git clone https://github.com/UK-Cyber-Defence/wazuh.git
   sudo install -o wazuh -g wazuh -m 0660 wazuh/rules/132700-zeek.xml wazuh/rules/150000-zeek_sensor.xml \
       wazuh/rules/150200-zeek_ics.xml /var/ossec/etc/rules/
   sudo systemctl restart wazuh-manager
   ```

   The ruleset's own README describes deploying the whole ruleset with its `deploy.sh`, which is another way to the same result.

2. **Enrolment by password.** The node's agent enrols with a password. In the `<auth>` section of the manager's `/var/ossec/etc/ossec.conf` set `<use_password>yes</use_password>`, put the password in `/var/ossec/etc/authd.pass` (owner `root:wazuh`, mode `0640`), and restart the manager. This is the arrangement the end-to-end test uses.

3. **The agent group.** With `ZEEK_CLIENT` empty the agent joins the group `default`, which always exists. If you set `ZEEK_CLIENT=CUST`, the agent asks for the group `Linux_CUST`, and enrolment fails unless that group exists: create it with `sudo /var/ossec/bin/agent_groups -a -g Linux_CUST -q`, or name groups of your own in `WAZUH_AGENT_GROUPS`.

The manager must be the same version as the agent or newer. The installer installs agent 4.14.11; `--wazuh-version` installs another 4.x release to match an older manager.

**On the node**

| Setting | What to put |
|---|---|
| `ZEEK_INTERFACES` | The capture interface or interfaces. |
| `ZEEK_LOCAL_NETS` | Your internal networks. The rules depend on this being right. |
| `WAZUH_MANAGER` | Your manager, or the load balancer in front of your managers. Required; there is no default. |
| `WAZUH_REGISTRATION_SERVER` | Only if enrolment is served from a different address. |
| `WAZUH_MANAGER_CA_FILE` | Recommended: the CA certificate of your manager, so that the agent will not hand the enrolment password to anything else. |
| `WAZUH_AGENT_GROUPS` | Only if the default described above does not suit. |
| `ZEEK_CLIENT` | Optional: a short label for the site, added to every record as `_client`. |
| `ZEEK_DOMAIN_CONTROLLERS` and the other site roles | Before the node goes live, or replication between domain controllers alerts as DCSync. |

Then install as described below. Alerts arrive on your manager under the rule numbers above; every record carries the sensor's name in `_sensor`.

**What contacts whom**

- The agent talks to the manager you name, and to nothing else.
- Once a day the node downloads threat intelligence lists from the public ruleset on GitHub (`raw.githubusercontent.com`). `ZEEK_INTEL_SYNC=no` turns that off, and `ZEEK_INTEL_BASE_URL` points it at lists of your own in the same format.
- Reporting to Pulse, UK Cyber Defence's portal, is off. It starts only if the node is enrolled with a code issued from Pulse, which is for UK Cyber Defence's own deployments.

## UK Cyber Defence deployments

A node deployed for a client of UK Cyber Defence's SOC is configured the same way, with these values:

- `WAZUH_MANAGER=xdr.hedsec.cyber-defence.io`.
- `ZEEK_CLIENT` is the client's short code as stored in Pulse (for example `CUST`). It is added to every record and decides the agent group.
- The agent group `Linux_<code>` must exist on the managers, or enrolment fails. On the Wazuh master node: `sudo /var/ossec/bin/agent_groups -a -g Linux_CUST -q`.
- The enrolment password comes from the SOC. Do not put it in email or tickets; copy it straight into the password file.
- The node is then enrolled with Pulse, with a single-use code issued from Pulse, so that it appears on the client's dashboard (see "Reporting to Pulse").

## How it works

```
   SPAN port / TAP                         Zeek node (Ubuntu 26.04 LTS)
  ─────────────────►  capture NIC  ──►  Zeek 9.0: logger, manager, proxy,
                       (no IP)           AF_PACKET workers
                                             │  JSON logs, /opt/zeek/logs
                                             ▼
                                         Wazuh agent  ── TLS 1514/tcp ──►  HAProxy ──► Wazuh managers
                                         (selected logs)                                 │ rules 132700-132733,
                                                                                         │ 150000-150142, 150200-150256
                                                                                         ▼
                                                                                   Graylog ──► Pulse
```

Zeek runs as an unprivileged `zeek` user that holds only the two capabilities packet capture needs. The node adds a small set of Zeek scripts of its own (`zeek/site/ukcd/`):

| Script | What it does |
|---|---|
| `log-extensions.zeek` | Adds `_path`, `_sensor` and `_client` to every record. |
| `wazuh-logs.zeek` | Writes filtered logs for Wazuh. `conn_wazuh.log` holds only connections worth an alert, each with a `ukcd_reason` (`inbound_admin_service` for administrative and industrial services reached from the internet, `outbound_risky_service` for those used towards it, `outbound_tunnel_service` for SSH on another port, SOCKS or IRC to the internet, `large_upload`, `long_connection`, `cleartext_service`, and `rejected` if enabled); `files_wazuh.log` holds only executables, scripts, installers and disk images; `kerberos_wazuh.log`, `ntlm_wazuh.log`, `dce_rpc_wazuh.log` and `smb_files_wazuh.log` hold only the Kerberos, NTLM, RPC and administrative-share records the Windows rules use. The full logs stay on the sensor. |
| `services.zeek` | Raises `UKCD::Remote_Access_Tool`, `UKCD::Tunnel_Service` and `UKCD::File_Sharing_Service` when a host looks up or connects to one of about 90 domains of remote access tools, tunnelling services and anonymous file-sharing sites, once per host and service per day. |
| `protocols.zeek` | Raises `UKCD::LDAP_Cleartext_Bind` (an LDAP password sent without TLS), `UKCD::SMBv1_In_Use` (a server that accepts SMB version 1) and, when `ZEEK_DHCP_SERVERS` is set, `UKCD::Unknown_DHCP_Server`. |
| `mining.sig` | Signatures for cryptocurrency miners signing in to a pool (Stratum and XMRig). |
| `first-seen.zeek` | Remembers, in an SQLite database that survives restarts, what it has seen on industrial networks, and raises `UKCD::New_OT_Device`, `UKCD::New_ICS_Peer` and `UKCD::New_ICS_Operation` for what is new. See [First sightings](#first-sightings). |
| `scan.zeek` | Port and address scan detection (`UKCD::Port_Scan`, `UKCD::Address_Scan`), which Zeek no longer ships. |
| `dns-tunnelling.zeek` | Raises `UKCD::DNS_Tunnelling` when one client looks up many distinct names below one domain. |
| `intel.zeek` | Loads the UK Cyber Defence indicator lists and logs each sighting once an hour per host pair. |
| `ics.zeek` | Writes `ics_wazuh.log`: one normalised record for each industrial control system operation that changes a process or a controller, gives away reconnaissance, or fails. See [Industrial control systems](#industrial-control-systems). |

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
| `ZEEK_CLIENT` | | A short code for the site or organisation; added to every record as `_client` and used for the default agent group `Linux_<code>`. Optional with your own Wazuh. A UK Cyber Defence deployment uses the client's short code from Pulse. |
| `ZEEK_LOG_RETENTION_DAYS` | `30` | Days of compressed log archives kept on the sensor. |
| `ZEEK_CAPTURE_FILTER` | | Optional BPF filter for all capture. |
| `ZEEK_AF_PACKET_BUFFER_MB` | `128` | AF_PACKET ring per worker. |
| `ZEEK_NIC_TUNING` | `yes` | Turn off NIC offloads and enable promiscuous mode on the capture interfaces. |
| `ZEEK_SHIP_REJECTED` | `no` | Also send every refused connection attempt, for the Wazuh blog rules 132703 and 132704. The node's scan detection reports scans either way. |
| `ZEEK_SCAN_IGNORE` | | Sources never reported as scanners, such as authorised vulnerability scanners. |
| `ZEEK_ALLOWED_SERVICE_DOMAINS` | | Domains of remote access tools, tunnelling services and file-sharing sites the client uses legitimately (for example `teamviewer.com`); never reported. |
| `ZEEK_DHCP_SERVERS` | | The network's DHCP servers. When set, any other host answering DHCP is reported. |
| `ZEEK_DOMAIN_CONTROLLERS` | | Site role: the domain controllers, as addresses or CIDR networks. Replication between listed controllers is not reported; a print spooler notification sent to one is (PrinterBug). Written on `dce_rpc_wazuh` records as `orig_dc` and `resp_dc`. |
| `ZEEK_ICS_MASTERS` | | Site role: SCADA servers, HMIs and historians that operate the process routinely. |
| `ZEEK_ICS_ENGINEERING` | | Site role: engineering workstations that program and configure controllers. |
| `ZEEK_APPROVED_INBOUND_HOSTS` | | Site role: internal hosts meant to be reached from the internet on an administrative port (a bastion or VPN concentrator). Written on `conn_wazuh` records as `resp_approved`. |
| `ZEEK_FIRST_SEEN` | `yes` | Report first sightings on industrial networks (see [First sightings](#first-sightings)). |
| `ZEEK_FIRST_SEEN_LEARN_DAYS` | `7` | Days after the first-seen database is created during which the node learns silently. `0` reports from the start. |
| `ZEEK_FIRST_SEEN_FORGET_DAYS` | `180` | A sighting not repeated for about this many days is forgotten, and reported if it returns. `0` never forgets. |
| `ZEEK_OT_NETS` | | Plant networks in which every new device is reported. Leave empty on office networks. |
| `ZEEK_INTEL_SYNC` | `yes` | Refresh the intel files daily. |
| `ZEEK_INTEL_BASE_URL` | the public ruleset's `lists/` | Where the indicator lists come from. |
| `ZEEK_ICS` | `no` | Load the CISA ICSNPP parsers for industrial protocols beyond Zeek's own Modbus, DNP3 and MQTT. |
| `ZEEK_ICS_REPEAT_MINUTES` | `10` | Minutes for which an identical ICS operation is reported only once. |
| `WAZUH_MANAGER` | | Required. The Wazuh manager the agent reports to, or the load balancer in front of the managers. There is no default. |
| `WAZUH_MANAGER_PORT` | `1514` | |
| `WAZUH_REGISTRATION_SERVER` | `WAZUH_MANAGER` | Enrolment service. |
| `WAZUH_REGISTRATION_PORT` | `1515` | |
| `WAZUH_REGISTRATION_PASSWORD_FILE` | `/etc/zeek-node/wazuh-registration.pass` | Enrolment password (bare metal; Docker uses a secret). |
| `WAZUH_MANAGER_CA_FILE` | | CA certificate of the enrolment service; when set, the agent will not enrol with a manager it cannot verify. |
| `WAZUH_AGENT_NAME` | `ZEEK_SENSOR_NAME` | |
| `WAZUH_AGENT_GROUPS` | `Linux_<ZEEK_CLIENT>`, or `default` without `ZEEK_CLIENT` | Agent groups; each must exist on the manager. |
| `WAZUH_LOGS` | `default` | Zeek logs forwarded to Wazuh; see [below](#what-is-sent-to-wazuh). |
| `WAZUH_EPS` | `500` | Events per second the agent may send (at most 1,000). |
| `WAZUH_HOST_MONITORING` | `yes` (bare metal), `no` (Docker) | File integrity monitoring, SCA, rootcheck, inventory and journald for the sensor host itself. |
| `OS_AUTO_UPDATES` | `yes` | Bare metal only. Install the operating system's security updates automatically every day. Zeek and the agent are never changed this way. Apply a change with `zeek-node-os-updates`. |
| `OS_AUTO_REBOOT` | `no` | Bare metal only. `no` never restarts the sensor; the health record reports that a restart is needed. A time (`HH:MM`, the sensor's local time) restarts it at that time when an update needs it. Apply a change with `zeek-node-os-updates`. |

## Installing on bare metal

On a fresh Ubuntu 26.04 LTS server, as root:

```bash
git clone https://github.com/UK-Cyber-Defence/wazuh-zeek-node.git
cd wazuh-zeek-node
sudo ./install.sh                     # first run installs the example configuration and stops
sudo vi /etc/zeek-node/zeek-node.conf # set at least ZEEK_INTERFACES, ZEEK_LOCAL_NETS, WAZUH_MANAGER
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
cp config/zeek-node.conf.example .env          # set at least ZEEK_INTERFACES, ZEEK_LOCAL_NETS, WAZUH_MANAGER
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

`WAZUH_LOGS` lists the Zeek logs the agent forwards. The word `default` stands for the standard set below, which carries everything the rules use at a volume a manager handles comfortably and grows as the node gains detections, so a node whose `WAZUH_LOGS` contains `default` ships each new log when it is upgraded. Name a log to add it and put `-` before one to drop it, for example `WAZUH_LOGS=default modbus -software`. The standard set:

| Log | Volume | Used for |
|---|---|---|
| `notice` | low | Zeek's and the node's detections (scans, guessing, tunnelling, TLS, Heartbleed, capture loss). |
| `intel` | low | Indicator sightings. |
| `conn_wazuh` | low | Exposed admin and industrial services, risky egress, tunnels, large uploads, long connections, cleartext services. |
| `files_wazuh` | low | Executable, script and installer transfers, executables disguised as documents. |
| `ics_wazuh` | low | Industrial control system writes, commands, stops and starts, program transfers, configuration changes, sign-ins, reconnaissance and errors. Empty on a network without ICS traffic. |
| `kerberos_wazuh`, `ntlm_wazuh`, `dce_rpc_wazuh`, `smb_files_wazuh` | low | Kerberoasting, Kerberos and NTLM password spraying, account guessing, DCSync, registry hive dumps, remote service, task and WMI execution, coerced authentication, PrintNightmare, Zerologon, tools written to administrative shares. |
| `dns` | high | DGA, tunnelling, long names, the blog's DNS spoofing rules. |
| `http`, `ssl` | medium | Log4Shell, payloads by IP address, PowerShell, path traversal, basic authentication, DNS over HTTPS. |
| `ssh`, `ftp`, `snmp`, `rdp`, `software`, `smb_mapping` | low | Service logins, default SNMP communities, legacy RDP, admin shares, new software. |
| `capture_loss`, `reporter` | low | Sensor health. |

The full `kerberos`, `ntlm`, `dce_rpc` and `smb_files` logs are busy on Windows networks; the `_wazuh` copies carry only what the rules use, and the rules match either. Set `ZEEK_DOMAIN_CONTROLLERS` before deploying, or replication between domain controllers alerts as DCSync. `conn`, `files`, `x509`, `modbus`, `dnp3`, `mqtt_connect`, `ldap`, `dhcp`, `weird`, `known_hosts` and `known_services` can be added for investigation but no rule alerts on them.

Earlier releases wrote the whole default list into the configuration file. A `WAZUH_LOGS` that still holds one of those lists exactly is read as `default`. A list written by hand without `default` is used as it stands, and `wazuh-agent-configure` names the default logs it leaves out each time it runs. The sensor's own health line (`/opt/zeek/logs/zeek_health.log`) is always sent.

When the agent restarts or reloads, as it does whenever the managers change its group's shared configuration, its log collector resumes each log from where it stopped and reads the backlog faster than the reloading agent takes it. The node raises the collector's queue from 1,024 lines to 65,536 (`logcollector.queue_size` in `local_internal_options.conf`), so a restart's backlog is queued rather than dropped.

The agent reads each file from its start: `zeek-node-touch-logs` creates every listed log before the agent starts, because the agent would skip the beginning of a file that appeared later.

## Detections

The rules are in the ruleset repository and are described in its README under *Zeek Network Sensor Rules*. In brief, the sensor raises alerts for internet hosts reaching internal administrative services (150000), internal hosts using SMB, RDP and similar towards the internet (150001), large uploads and long-lived external connections (150002, 150003), cleartext services and logins (150004, 150085, 150025), DGA and DNS tunnelling (150011, 150015, 150012, 150065), Log4Shell (150020, 150021), payload downloads (150022, 150041, 150043), PowerShell web requests (150023), DNS over HTTPS (150030), lateral tool transfer over SMB (150042, 150097), port and address scans (150051, 150052), password guessing (150053, 150056, 150082, 150106), Kerberoasting (150121), DCSync (150110), remote service and task creation (150111, 150112), threat intelligence matches (150075 to 150079) and sensor health (150115 to 150119).

The node also reports remote access tools (150071), tunnelling services (150072), file-sharing sites (150073), cryptocurrency mining (150074), SSH tunnels, SOCKS and IRC to the internet (150005), web attack tools such as sqlmap and Nikto (150026, and 150027 from an internal host), certutil downloads (150028), executables disguised as documents (150044), RDP password guessing (150094), LDAP passwords in clear (150136), SMB version 1 (150137), rogue DHCP servers (150138), registry hive dumps (150113), WMI execution (150114), Kerberos password spraying and account guessing (150123, 150125), coerced authentication (150130 to 150132), PrintNightmare (150133) and Zerologon (150135).

Some rules grade an event by what the hosts involved are at the site. The sensor holds those site roles in four settings and writes them on each record, so the rules need no list on the manager: `ZEEK_APPROVED_INBOUND_HOSTS` (hosts such as an SSH bastion that may be reached from the internet), `ZEEK_DOMAIN_CONTROLLERS`, and for industrial networks `ZEEK_ICS_MASTERS` and `ZEEK_ICS_ENGINEERING` (below). They are kept on the sensor because clients that share managers would share a manager's lists, and two sites often use the same private addresses.

## Industrial control systems

ICS protocols are chatty: a SCADA master polls every outstation every few seconds, and almost all of that is routine reading. The node keeps the full protocol logs on the sensor and writes one filtered log for Wazuh, `ics_wazuh.log`, in which every protocol is reduced to the same fields:

| Field | Meaning |
|---|---|
| `ics_protocol` | `modbus`, `dnp3`, `mqtt`, `bacnet`, `enip`, `s7comm`, `s7comm_plus`, `opcua`, `profinet_io_cm`, `ge_srtp`, `omron_fins`, `roc_plus`, `hart_ip`, `bsap`, `genisys` or `synchrophasor`. |
| `ics_category` | `discovery` (identification and enumeration), `write` (a change to process data), `operate` (a command to a field output), `state_change` (stop, start, restart, reset, or a device told to stop communicating), `program` (logic, block, file or firmware transfer), `config` (configuration and clock changes), `auth` (passwords and sign-ins), `auth_failure`, `diagnostic`, `exception` (error responses) or `device_event` (a condition the device reports itself, such as a DNP3 outstation's restart). |
| `ics_operation` | The protocol's own name for the operation, such as `WRITE_MULTIPLE_REGISTERS`, `PLC Stop` or `reinitialize_device`. |
| `ics_detail` | What was addressed or changed: register addresses and values, the DNP3 output and command, the BACnet object and value, the S7 block, the OPC UA node and user name. Never a password. |
| `ics_unit`, `ics_status` | The unit or station addressed, and the result when it is not a plain success. |
| `ics_src`, `ics_dst`, `ics_direction` | The host that issued the operation, the device it went to, and whether that was `internal`, `inbound` (from the internet), `outbound` or `external`. |
| `ics_repeats` | How many identical records were held back since the last one. |

Each distinct operation (the same requester, device, protocol, operation, unit and result) is written once every `ZEEK_ICS_REPEAT_MINUTES` minutes, with the number of repeats on the next record; refused sign-ins repeat every ten seconds instead, so password guessing still arrives as a series. Each Zeek worker keeps its own count, so with several workers a repeat can be reported once per worker.

Zeek's own Modbus, DNP3 and MQTT analysers always feed the log. With `ZEEK_ICS=yes` the node also loads the [CISA ICSNPP](https://github.com/cisagov/ICSNPP) parsers, written by Idaho National Laboratory and published under the BSD 3-Clause licence, which add BACnet, EtherNet/IP and CIP, S7comm and S7comm-plus, OPC UA, PROFINET IO, GE SRTP, Omron FINS, Emerson ROC Plus, HART-IP, BSAP, GENISYS and IEEE C37.118 synchrophasors, and more Modbus and DNP3 detail. Without them, Zeek's own events still give Modbus writes their addresses and values, Modbus diagnostics their sub-function (so forcing a device into listen-only mode is a `state_change`), and DNP3 output commands their index and command. Each parser is pinned to a reviewed commit in [`lib/ics-packages.conf`](lib/ics-packages.conf) and installed by `zeek-node-ics-install`, which builds exactly those commits with `zkg`, checks that Zeek loads them and records what it built; nothing is upgraded automatically. The Docker image compiles them in a build stage of its own, so neither the compilers nor the sources reach the image; `docker compose build --build-arg ICS_PARSERS=no` leaves them out. On bare metal, `install.sh` installs the Zeek development packages and builds the parsers when the configuration says `ZEEK_ICS=yes`, which needs HTTPS access to `github.com`. If `ZEEK_ICS=yes` but the parsers are missing or at another commit, Zeek is not started.

Some of these parsers log credentials in their own full logs on the sensor (OPC UA user-name tokens, the BACnet device-control password, the ROC Plus login). `ics_wazuh.log` never carries them: it records only that a password was supplied, the user or operator name, and whether the OPC UA channel had no security, so a cleartext sign-in can be reported without the secret leaving the sensor.

The rules in `rules/150200-zeek_ics.xml` grade each operation by who issued it. Two of the sensor's settings describe the plant: `ZEEK_ICS_MASTERS` for SCADA servers, HMIs and other hosts that write to and operate the process all day, and `ZEEK_ICS_ENGINEERING` for the engineering workstations that program, start, stop and configure controllers. Each record carries the issuing host's role as `ics_src_role` (`master`, `engineering`, `both` or `none`). A write from a master is counted but not stored; the same write from any other host is an alert, a stop or a program download from anything but an engineering workstation is a high-severity alert, and any ICS operation from the internet is level 12. Until the two settings are filled in, every write, command and change is treated as coming from an unapproved host, so fill them in before forwarding `ics_wazuh` from a busy plant.

### First sightings

A plant network changes rarely: the same masters poll the same controllers with the same functions for years, so something seen for the first time deserves a look, and is often the only sign of an intruder using legitimate protocol functions. `first-seen.zeek` records what it sees in an SQLite database, `/var/lib/zeek-node/state/first-seen.sqlite` (the `zeek-state` volume in Docker), so restarts, upgrades and reboots do not make everything new again. It reports:

| Notice | Rule | When |
|---|---|---|
| `UKCD::New_OT_Device` | 150139 | A host in `ZEEK_OT_NETS` sends or answers traffic for the first time. |
| `UKCD::New_ICS_Peer` | 150140 | Two hosts talk over an industrial service (an industrial port, or Modbus or DNP3 on any port) for the first time. |
| `UKCD::New_ICS_Operation` | 150141, 150142 | A host sends a device a write, control, state, program or configuration operation it has not sent that device before; level 10 for a first stop, restart or program transfer. |

For `ZEEK_FIRST_SEEN_LEARN_DAYS` (seven) after the database is created, sightings are recorded silently while the node learns the plant's normal traffic. Install the node at least that long before relying on these alerts. A sighting that is not repeated for about `ZEEK_FIRST_SEEN_FORGET_DAYS` (180) is forgotten, so a device or an operation that returns after a long absence is reported again. Each sighting is looked up, with a read, at most once an hour per Zeek process; the database is written when something is new and about once a month to renew what is still being seen. Cluster workers share it, and SQLite decides which of them saw a thing first, so each is reported once.

The database is managed with `zeek-node-first-seen`, while Zeek runs:

```sh
/opt/zeek-node/bin/zeek-node-first-seen status                                   # when learning ends, what is known
/opt/zeek-node/bin/zeek-node-first-seen list                                     # every entry, in the form approve and forget take
/opt/zeek-node/bin/zeek-node-first-seen approve device 10.20.30.77               # a new HMI, before it is plugged in
/opt/zeek-node/bin/zeek-node-first-seen approve peer 502/tcp 10.20.30.77 10.20.30.10
/opt/zeek-node/bin/zeek-node-first-seen approve op modbus 10.20.30.77 10.20.30.10 WRITE_SINGLE_REGISTER
/opt/zeek-node/bin/zeek-node-first-seen forget --host 10.20.30.77                # report everything about this host again
/opt/zeek-node/bin/zeek-node-first-seen relearn                                  # learn silently again from now, keeping what is known
```

`approve` records a planned change before it happens, so that it is not reported; `forget` removes entries, so that they are reported if seen again; `relearn` restarts the learning period after a larger change to the plant. Zeek looks at the database again within the hour, so none of these needs a restart. The protocol and operation names are those in `ics_wazuh.log` (`ics_protocol`, `ics_operation`), and `list` prints every entry in the form the other commands take. With Docker, run it in the Zeek container: `docker compose exec zeek /opt/zeek-node/bin/zeek-node-first-seen status`. On bare metal, run it with `sudo`.

Industrial ports (Modbus, S7, DNP3, EtherNet/IP, BACnet, IEC 60870-5-104, OPC UA, Niagara Fox, CODESYS, Omron FINS, GE SRTP, PROFINET, HART-IP, MELSEC and others) are also checked at connection level, so an internet host reaching one, or an internal host using one towards the internet, raises 150000 or 150001 whether or not Zeek parses the protocol. With `ZEEK_ICS=yes` the parsers also report what was done on the protocols they decode.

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

**Reporting to Pulse.** A sensor can report itself to the Pulse portal, where it then appears on the client's dashboard with its health, packet loss, versions and last contact. In Pulse, staff add the sensor to the client with the same name as `ZEEK_SENSOR_NAME`, and Pulse issues a one-time enrolment code. On the sensor:

```bash
sudo /opt/zeek-node/bin/zeek-node-sync enrol --url https://pulse.cyber-defence.io
```

and type the code at the prompt (or give `install.sh` `--pulse-url` and `--pulse-code-file`, which deletes the file once the code is used). Enrolment makes a signing key that never leaves the sensor and registers its public half with Pulse. From then on a timer sends one HTTPS request to Pulse about every five minutes, signed with that key. The sensor only calls out: nothing listens, and the only new requirement is outbound HTTPS from the management interface to Pulse.

The report holds the sensor's health record, the versions of the sensor, Zeek and the agent, the capture interfaces and measured packet loss, and whether the agent is connected. At enrolment the sensor also sends the present values of the settings listed in `lib/managed-settings.conf`, so that Pulse shows the sensor as it is. It never sends traffic, logs, the Wazuh enrolment password or its own key. This release reports only: settings are still changed on the sensor, not from Pulse. Reporting is for bare-metal installations; the Docker deployment does not report to Pulse yet.

The Pulse module that receives these reports is being built to the same specification; until it is in service there is nothing to enrol with, and a sensor that is not enrolled sends nothing. If Pulse cannot be reached, or revokes the sensor, the sensor carries on monitoring exactly as before; only what Pulse shows is affected. `sudo /opt/zeek-node/bin/zeek-node-sync status` says whether the sensor is enrolled and how the last report went.

**Releases.** Each release is a tag on `main` named after the version (`1.0.0-beta.3`, for example) and a GitHub Release, and `CHANGELOG.md` says what changed in it and what needs doing when updating. Install a release, not whatever `main` holds that day: after cloning, run `git checkout <version>` with the latest version from the [releases page](https://github.com/UK-Cyber-Defence/wazuh-zeek-node/releases). The version a sensor runs is in `/opt/zeek-node/VERSION` and in the `version` field of every health record, so it can be read on the managers. To update a sensor, read the new release's notes and then:

```bash
git fetch --tags && git checkout <version>
sudo ./install.sh                                   # bare metal
docker compose build --pull && docker compose up -d  # Docker
```

While the version carries a `-beta` suffix, settings may still change between releases. Security problems are reported as `SECURITY.md` describes.

**Operating system updates.** A sensor installed on the host keeps its operating system patched by itself. With `OS_AUTO_UPDATES=yes`, which is the default, the installer sets up `unattended-upgrades` to run every day and install what Ubuntu's own configuration of it allows, which is Ubuntu's security updates. Zeek and the Wazuh agent are excluded by name, so an automatic update never changes either. The sensor does not restart itself: when an update needs a restart, a new kernel for example, the `reboot_required` field of the health record says `yes` until someone restarts it. To have it restart by itself, set `OS_AUTO_REBOOT` to a time (`03:30`, in the sensor's local time); it sees nothing while it restarts. After changing either setting, apply it with `sudo /opt/zeek-node/bin/zeek-node-os-updates`. A sensor with no route to Ubuntu's package servers cannot update itself: set `OS_AUTO_UPDATES=no` and patch it another way. None of this applies to the Docker deployment, where the host's operating system is patched by whoever runs the host and the images are rebuilt with `docker compose build --pull`.

The health check reports `ok`, `degraded` (log disk over 90% full, or `OS_AUTO_UPDATES=yes` on a sensor where automatic updates are not set up) or `down` (a Zeek node not running); the managers alert on the last two (150118, 150119). Zeek patch releases in the 9.0 series are installed by hand, with `sudo apt update && sudo apt full-upgrade -y && sudo systemctl restart zeek` on bare metal and with `docker compose build --pull` in Docker. The Wazuh agent version is pinned and held: raise it with `--wazuh-version` (or the `WAZUH_AGENT_VERSION` build argument) only after the managers have been upgraded, because an agent must never be newer than its manager.

## Security

The node is built to be safe to place on a sensitive network segment. Zeek never runs as root: it has only the capabilities needed to capture, and on bare metal its unit is sandboxed (read-only system, private `/tmp`, no new privileges, restricted address families and kernel interfaces). All Zeek ports (cluster communication, metrics and WebSocket) listen on the loopback interface only, and the capture interfaces are brought up with ARP off. The Wazuh agent refuses remote commands and has active response disabled, so nothing on the sensor can be run from a manager. Package repositories are trusted only through pinned key fingerprints, and only the agent package may come from the Wazuh repository. The configuration is parsed rather than executed and refused if anyone but root can write it; the enrolment password is readable by root alone and is never written to the configuration or logs; the digest salt is random per sensor. Zeek's notice e-mails are disabled. Optionally, the installer locks the host down with UFW.

Zeek's own ports, the one `zeekctl` controls it through and those its processes use between themselves, are bound to the loopback address, so Zeek accepts no connection from the network. The end-to-end test fails if one of them listens anywhere else.

**Reports to Pulse.** They are sent by an account, `zeek-sync`, that can read Zeek's records and the sensor's settings and change nothing. Each request is signed with an Ed25519 key readable by that account alone, over the method, path, time, a random nonce and the body, so a request cannot be altered or replayed, and Pulse holds only the public key. The sensor verifies Pulse's certificate, follows no redirect, and treats every answer as data: nothing received from Pulse is executed, and this release accepts no configuration from it.

On bare metal the operating system's security updates are installed automatically unless `OS_AUTO_UPDATES=no`. Three things are left to the operator: keep the capture interfaces free of IP addresses, keep management access (SSH) restricted to the management network, which `--firewall` does on bare metal, and restart the sensor when its health record says an update needs it, unless `OS_AUTO_REBOOT` gives a time.

## Testing

`tests/run-tests.sh` tests the whole chain on one Linux host with Docker, `tcpreplay`, `iproute2` and `python3-scapy`: it builds both images, starts a throwaway Wazuh 4.14.11 manager, deploys a checkout of the ruleset to it with the ruleset's own `declare-lists.sh` and `deploy.sh`, runs the node on a veth pair, seeds the intel files from the ruleset's lists, replays a synthetic capture built by `tests/gen-test-pcap.py`, and checks that each expected rule raised an alert:

```bash
sudo tests/run-tests.sh /path/to/UK-Cyber-Defence/wazuh
```

The capture includes Modbus writes, a DNP3 direct-operate command and a Modbus exception, which Zeek's own analysers decode, so the ICS rules are tested without the ICSNPP parsers. The workflow's `ics-parsers` job builds the image with every pinned parser, which fails unless each is at its pinned commit and Zeek loads it; `tests/run-tests.sh` does the same unless run with `ICS_PARSERS=no`. How each parser's records map to `ics_wazuh.log` was checked against the sample captures the ICSNPP projects publish.

The same script tests the installation on a host when run with `DEPLOY=bare`:

```bash
sudo env DEPLOY=bare tests/run-tests.sh /path/to/UK-Cyber-Defence/wazuh
```

It runs `install.sh` in a clean Ubuntu 26.04 container as it would be run on a server: the first run, which installs the example configuration and stops, and then the installation proper, enrolling the sensor with a stand-in for Pulse (`tests/pulse-mock.py`). Zeek and the agent are then started as their units would start them, the same capture is replayed and the same alerts are expected. It also checks what the installer left behind (file ownership, the held agent, the units it enabled, automatic updates, the sensor's key and its report to Pulse) and finally runs `uninstall.sh` and checks what that removes and keeps. A container has no systemd, so the units themselves, the timers and `--firewall` are not exercised, and the sensor is installed with `ZEEK_ICS=no`, because on a host `ZEEK_ICS=yes` compiles the parsers.

`tests/os-updates-tests.sh` tests automatic operating system updates in a clean Ubuntu container: the configuration `unattended-upgrades` ends up with for each setting, and what the health record then says. It does not exercise the daily run itself, which needs systemd.

The GitHub workflow runs both deployments' tests, with `shellcheck` and Python checks, on every push and weekly.

## Troubleshooting

If nothing reaches Wazuh, check in order that Zeek sees traffic (`capture_loss.log` should show `acks` above zero and `conn.log` should grow), that the agent is connected, and that the managers have the Zeek rules deployed. `CaptureLoss::Too_Little_Traffic` (rule 150069) usually means the SPAN port or TAP is not delivering packets. If the agent will not enrol, check the password, that the group in `WAZUH_AGENT_GROUPS` exists on the manager, and that no other agent already has the same name. The agent's log reports a missing Zeek log once at start-up, which is normal for logs Zeek has not written yet. On bare metal, `journalctl -u zeek -u zeek-health -u zeek-intel-sync` shows the node's own messages; in Docker, `docker compose logs`.

## Repository layout

| Path | Contents |
|---|---|
| `install.sh`, `uninstall.sh` | Bare-metal installer and remover. |
| `compose.yaml`, `docker/` | Docker Compose file and the two images. |
| `bin/` | `zeek-node-configure` (Zeek configuration), `wazuh-agent-configure` (agent configuration), `zeek-node-nic-tune`, `zeek-node-health`, `zeek-node-intel-sync`, `zeek-node-touch-logs`, `zeek-node-ics-install` (ICS parsers), `zeek-node-os-updates` (automatic operating system updates, bare metal), and the container entrypoints. |
| `lib/` | Shared shell functions, configuration parsing and validation; the intel list table; the pinned ICS parsers. |
| `zeek/site/` | Site policy and the UK Cyber Defence Zeek scripts. |
| `systemd/` | Units, the agent drop-in and the logrotate file. |
| `config/` | Example configuration. |
| `tests/` | The end-to-end test of both deployments and its capture generator; the tests of the Pulse agent and of automatic updates; a stand-in for Pulse. |

## Licence

MIT, copyright 2026 UK Cyber Defence Ltd; see [LICENSE](LICENSE). Zeek is distributed under the BSD licence, the CISA ICSNPP parsers under the BSD 3-Clause licence (copyright Battelle Energy Alliance, LLC) and the Wazuh agent under the GNU GPL version 2; none is included in this repository, and each is installed from its project's own repository.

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
