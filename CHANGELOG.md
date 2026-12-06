# Changelog

Every release of the Zeek node is described here. Versions follow [Semantic Versioning](https://semver.org/): while the version carries a `-beta` suffix the sensor is not yet recommended for general deployment, and settings may still change between releases. Each release is a tag `v<version>` on `main`; the version a sensor runs is in `/opt/zeek-node/VERSION` and in every health record.

## [1.0.0-beta.2] - 2026-12-06

The first numbered release, following the tag `Beta-1`. It gathers everything built since and adds versioning and site roles.

### Needs action when updating

- **Site roles moved from the Wazuh managers to the sensor.** Four new settings say what hosts are at the site: `ZEEK_DOMAIN_CONTROLLERS`, `ZEEK_ICS_MASTERS`, `ZEEK_ICS_ENGINEERING` and `ZEEK_APPROVED_INBOUND_HOSTS`. Copy the site's entries from the managers' `zeek-domain-controllers`, `zeek-ics-masters`, `zeek-ics-engineering` and `zeek-approved-inbound-hosts` lists into them. The rules in the ruleset repository now read the roles from the records and no longer use those lists: deploy the updated ruleset together with this release.
- Set `ZEEK_DOMAIN_CONTROLLERS` before the sensor goes live on a Windows network, or replication between domain controllers is reported as DCSync.

### Added

- A version number: the `VERSION` file, `"version"` in the health record, and the installer's log line saying what it replaced.
- Site roles (`zeek/site/ukcd/site-roles.zeek`): `ics_src_role` on `ics_wazuh` records, `orig_dc` and `resp_dc` on `dce_rpc_wazuh` records, and `resp_approved` on inbound administrative connections in `conn_wazuh`. They are held on the sensor because clients that share Wazuh managers would share a manager's lists, and two sites often use the same private addresses.
- ICS protocol parsers (`ZEEK_ICS=yes`): the fourteen CISA ICSNPP parsers, built on the sensor by `zeek-node-ics-install` on bare metal, or into the image in Docker.
- Industrial control system reporting from Zeek's own Modbus, DNP3 and MQTT analysers (`ics_wazuh.log`).
- First sightings on plant networks (`ZEEK_OT_NETS`), with the `zeek-node-first-seen` command.
- Detections for remote access and tunnelling services, cryptocurrency mining, rogue DHCP servers, cleartext LDAP binds, SMB version 1, and filtered Kerberos, NTLM, DCE/RPC and SMB file logs for the Windows rules.
- A release workflow, a security policy (`SECURITY.md`) and this changelog.

### Changed

- `WAZUH_LOGS=default` follows the standard set of logs as it grows; a configuration that still lists an earlier default is read as `default`.
- The agent's log collector queue is 65,536 lines, so records are not lost while the agent reloads.

### Known limitations

- Performance figures in the README are planning figures and have not been measured on hardware.
- The end-to-end test in CI runs the Docker deployment; the bare-metal installer is checked by `shellcheck` only.
- The test capture exercises Modbus and DNP3 only among the ICS parsers' protocols, and no NTLM traffic.
