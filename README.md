# Enterprise network security

A two-site VMware lab publishes a DMZ web service while keeping management reachable only from designated sources. Guest, employee, branch and remote-access clients cross different pfSense policies. Each validation starts on the source side of the boundary.

![HQ and branch networks, trust zones and VPN paths](architecture/topology.svg)

**Validation:** 20/20 acceptance tests passed. The Python policy validator passed 26/26 unit tests. The register preserves the test IDs, observed flows, timestamps and evidence paths. [Acceptance results](validation/acceptance.csv)

| Security question | Implementation and observed result |
|---|---|
| Can guests use the network without reaching protected services? | Guest HTTPS returned 200. Capture frames and an em4 pass matched the actual ephemeral port. Probes to protected destinations matched logged blocks. [Segmentation evidence](evidence/segmentation.md) |
| What does an external request actually reach? | HQ forwards selected WAN HTTPS to Apache. ModSecurity with OWASP CRS rejected the tested method with 403. Allowed requests reached Nginx on loopback. Suricata passively detected the TLS hostname. [DMZ evidence](evidence/wan-dmz.md) |
| How narrowly do the tunnels grant access? | IKEv2 selectors carried the tested branch echo flow. OpenVPN assigned 10.10.40.2 and permitted DMZ HTTPS. HQ logged the block when that client requested the firewall WebGUI. [Site-to-site](evidence/site-ipsec.md) / [Remote access](evidence/remote-access.md) |
| Where does address translation occur? | Inbound translation changed the destination before filtering. In a separate outbound test, the listener observed the HQ WAN address and translated source port. [Translation flows](firewall-nat/flows.md) |

## Policy and troubleshooting

Review the [trust boundaries](architecture/trust-boundaries.md), [IP plan](architecture/ip-plan.csv), [policy matrix](policies/firewall-policy.csv) and [effective HQ rule excerpts](configs/sanitized/hq-policy-excerpt.txt). The [Apache](dmz/apache-lab.conf), [Nginx](dmz/nginx-origin.conf) and [Suricata](suricata/local.rules) examples show where application and network inspection occur. Inline IPS blocking and VPN certificate revocation were outside the verified results.

A deny rule initially matched the wrong source port. Correcting it and repeating the probe after the old state expired produced a timeout with a matching firewall log. Removing the test rule restored connectivity. [Three configuration investigations](incident-rca/cases.md)

## Run the offline demo

The Python CLI compares policy expectations with source observations and firewall evidence. A timeout alone yields an inconclusive result. Run the synthetic cases and the unit suite from the repository root with Python 3.10 or later.

```sh
python -B -m automation.policy_validator automation/samples/policies.json --observations automation/samples/observations.json --deny-evidence automation/samples/deny-evidence.json
python -B -m unittest discover -s automation/tests
```

The sample deliberately includes a failed policy and exits 1. Use the [seven-minute walkthrough](demo/walkthrough.md) to compare its verdicts with the retained live evidence.
