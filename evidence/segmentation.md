# EV-SEG-01 · Source-specific segmentation
After applying the scoped LAN policies on HQ, two client tests used fixed TCP source ports. The source port and interface tie each result to a logged firewall decision.

| Guest time (UTC) | Flow | Result |
|---|---|---|
| 2026-12-06 17:46:36 | LAN 10.10.10.10:41004 → HQ MGMT 192.168.57.2:443 | nc timed out; filterlog em1, block,in, tracker 1000000103. |
| 2026-12-06 17:46:39 | DMZ 10.10.20.10:41006 → LAN 10.10.10.10:22 | nc timed out; filterlog em2, block,in, tracker 1000000103. |

P01-T06 used a live LAN host with SSH. The management host had a separate authorized path to that service. During the same test sequence a certificate-verified HTTPS GET from LAN to the DMZ returned the expected origin response. These observations apply to the recorded flows.

## Guest test setup, 7 December 2026

On HQ, the active PF rules allow the guest endpoint 10.10.50.10 to query its gateway 10.10.50.1 over UDP or TCP 53. Logged rule 1796617537 permits TCP 443 from that endpoint to the address table for archive.ubuntu.com and security.ubuntu.com. Verify guest DNS and certificate-validated HTTPS from the endpoint and correlate the chosen destination with the client capture.

Before testing denies, HQ received two ICMP replies from LAN 10.10.10.10 and opened TCP 443 to DMZ 10.10.20.10. LAN TCP 22 returned a refusal at preflight. Use the reachable LAN ICMP target for T03 and retain the matching em4 deny record.

| Test | Guest observation | HQ filterlog (UTC, 7 December) |
|---|---|---|
| T03 | ICMP echo to the live LAN host received no reply. | 04:33:46, em4 inbound block, 10.10.50.10 to 10.10.10.10, tracker 1000000103. |
| T04 | TCP connect to the DMZ web service failed. | 04:33:50, same block tracker, 10.10.50.10:46004 to 10.10.20.10:443. |
| T05 observations | Guest DNS returned 91.189.90.12 and the certificate-validated HTTPS request returned 200. The client capture contained two DNS packets. | 04:33:53, em4 inbound pass under tracker 1796617537 from guest port 34696 to 91.189.90.12:443. |

Guest test start was 05:13:45 on its own UTC clock. The guest capture summary counted zero packets on the requested source port 46005. The firewall recorded a different source port for the mirror connection. The original client capture was retrieved through VMware Guest Operations and its SHA-256 matched the source. Frames 7 and 8 contain the DNS query and answer. Frames 9 through 11 show SYN, SYN/ACK and ACK between 10.10.50.10:34696 and 91.189.90.12:443. Application data followed in both directions. These frames, the matching firewall pass and the client HTTP 200 verify T05.
