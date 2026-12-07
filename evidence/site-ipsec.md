# HQ and Branch site-to-site VPN

On 7 December 2026 the two firewalls negotiated policy-based IKEv2 over VMnet8. HQ used 10.0.3.143 and Branch used 10.0.3.144. The installed CHILD_SA paired HQ LAN 10.10.10.0/24 with Branch LAN 10.20.10.0/24. Both peers used a random lab PSK. IKE negotiated AES-CBC-256, HMAC-SHA-256, PRF-HMAC-SHA-256 and ECP-256. ESP negotiated AES-CBC-256 with HMAC-SHA-256. The configuration requests group 19 for child rekey; a rekey was outside this observation.

| Test | Source and firewall evidence | Corroboration |
|---|---|---|
| T13 | The Branch client sent three ICMP echo requests with 119 data bytes from 10.20.10.10 through 10.20.10.1 to 10.10.10.10. All three replies arrived. | HQ captured three requests and three replies on its LAN. Sequence 3 returned at 07:49:28 on the HQ capture clock. HQ ESP counters advanced from zero to three packets in each direction. The LAN endpoint's ICMP requests received and replies sent both rose from 2 to 5. |
| T14 | The same client attempted TCP from port 43414 to 192.168.57.20:443. The connect timed out. Branch logged the SYN and retransmission as inbound blocks on em1 at 07:43:37–38, tracker 1796628795. | The client's route used the Branch gateway. The installed selectors excluded the management subnet. Enforcement for this attempt occurred at Branch LAN ingress. |

The firewalls allow the selected echo flow on Branch LAN and HQ IPsec. Branch logs and blocks HTTPS from this client to the HQ management subnet. The control-plane check used `swanctl --list-sas`; the data-plane check used client ping, a tuple-limited HQ LAN capture and endpoint counters. Endpoint clocks differed, so the correlation uses direction, packet count, packet size and the TCP source port.
