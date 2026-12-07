# Seven-minute network walkthrough

| Time | Display | What the evidence establishes |
|---|---|---|
| 0:00–1:00 | [Topology](../architecture/topology.svg) and [IP plan](../architecture/ip-plan.csv) | Identify the five HQ interfaces, remote pool and Branch LAN. The host can administer through VMnet12. |
| 1:00–2:00 | [WAN HTTPS](../evidence/wan-dmz.md) | Follow an external flow through port forwarding, Apache/CRS and the loopback origin. Compare success and blocked method. |
| 2:00–2:50 | [Guest packets](../evidence/segmentation.md) | Compare the firewall ingress interface and actual client source port with the capture. |
| 2:50–3:45 | [Remote access](../evidence/remote-access.md) | Show the assigned address, certificate-verified DMZ response and blocked Dashboard tuple. |
| 3:45–4:35 | [Branch](../evidence/site-ipsec.md) | Compare traffic selectors with the tested host-to-host flow. |
| 4:35–5:20 | [DMZ sensor](../evidence/dmz-live.md) | The sensor can see the TLS hostname on the server NIC. Apache can evaluate the decrypted method. Inline IPS was not demonstrated. |
| 5:20–6:10 | [Validator](../automation/README.md) | Run the documented sample replay and distinguish a corroborated deny from an inconclusive timeout. Samples are synthetic. |
| 6:10–7:00 | [Firewall RCA](../evidence/firewall-rca.md) and [register](../validation/acceptance.csv) | Explain the old state, the fresh probe and restoration. Show all 20 recorded outcomes. |

Recorded evidence can be demonstrated with all guests off. For live playback start HQ first, then only the endpoints that provide the selected flow. Check host free disk and RAM before switching groups. Use guest shutdown and stop HQ last.
