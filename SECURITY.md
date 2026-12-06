# Security policy

## Supported versions

Security fixes are made to the latest release and to `main`. Earlier releases are not patched: update the sensor to the latest release.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: on this repository choose **Security**, then **Report a vulnerability**. If you cannot use GitHub, write to [peter@cyber-defence.io](mailto:peter@cyber-defence.io) with "Zeek sensor security" in the subject.

Say what you found, which version or commit, and how to reproduce it. We will acknowledge your report, tell you what we intend to do, and credit you in the changelog when the fix is released, unless you ask us not to.

## Scope

In scope are the sensor's own scripts, units and Zeek scripts in this repository, its installer, the ICS parser bundles published on this repository's releases and the workflow that builds them. Zeek, the Wazuh agent and the CISA ICSNPP parsers are other projects' software: report problems in them to those projects, and tell us if the way this sensor uses them makes a problem worse.
