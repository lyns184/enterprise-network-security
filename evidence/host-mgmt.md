# EV-HOST-01 · Management network migration
Source: Windows VMware host, 2026-12-06 approximately 16:00 UTC. The operator applied VMnet12 in Virtual Network Editor. Read-back came from Get-NetIPAddress, Get-NetRoute and the VMware VMnetLib VMnetConfig record. Duplicated MACs in powered-off clone VMX files led to a disconnected first boot of LAN-CLIENT.
| Observation | Before | After |
|---|---|---|
| VMnet12 VMware subnet | 192.168.56.0/24 | 192.168.57.0/24 |
| Windows VMnet12 IPv4 | 169.254.30.135/16 | 192.168.57.1/24 Preferred |
| Host route for revised MGMT | absent | 192.168.57.0/24 on-link, VMnet12 |
| VirtualBox host-only IPv4 | 192.168.56.1/24 | 192.168.56.1/24 |
| Default route on VMnet12 | not recorded | none |


## Live WebGUI access

From 192.168.57.1 on VMnet12, a TLS public-key-pinned request to 192.168.57.2 returned HTTP 200. The pin came from the WebGUI certificate on HQ over authenticated management SSH. The active em3 rule permitted exactly this IPv4 source and destination on TCP/443, tracker 1796575326. A fresh browser profile rendered the sign-in form with both fields empty.

After boot a pinned SSH session verified pfSense 2.9.2-RELEASE, public-key authentication enabled, and password and keyboard-interactive authentication disabled. VMware NAT had zero inbound TCP/UDP mappings.
