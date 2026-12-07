# EV-DMZ-01 · One request through the DMZ
**2026-12-06, UTC.** LAN-CLIENT (10.10.10.10) used curl with the lab certificate and a DNS override for marker.dmz.lab.test. The request traversed HQ to Apache at 10.10.20.10:443. Nginx listened on 127.0.0.1:8080.

| Source | Observation |
|---|---|
| Client | GET /?case=ir02-20261206T172023Z returned HTTP 200 and DMZ origin. |
| HQ states | TCP 10.10.10.10:51300 → 10.10.20.10:443 on em1 and em2. |
| Apache access | 17:22:56, same case ID, source 10.10.10.10, status 200. |
| Nginx access | 17:22:56, same case ID, source 127.0.0.1, status 200. |
| Suricata EVE | 17:22:56.672840, ens37, same tuple, TLS 1.3, SID 1000001, action allowed. |
| Bounded capture | TCP SYN at 17:22:56.664576 from source port 51300; SYN/ACK at .664601. |
| P01-T15 marker | The captured client payload at 17:22:56.667874 contained marker.dmz.lab.test on TCP 51300 → 443. EVE recorded the same tuple 4.966 ms later with SID 1000001 and flow ID 1979729103037433. |
| CRS follow-up | 17:24:12, benign PROPFIND, client port 35100, rule 911100 and anomaly score 5; DetectionOnly returned HTTP 200. |
| P01-T18 audit verification | Apache audit transaction 11df1c7e at 17:24:12.980631 UTC recorded 10.10.10.10:35100 → 10.10.20.10:443, PROPFIND, CRS rules 911100 and 949110, engine DETECTION_ONLY and HTTP 200. |

P01-T02 and T17 have corroborated client and server evidence. Detecting the TLS SNI marker demonstrates host-local network visibility. The IDS did not inspect the encrypted URI. The WAF result comes from the Apache error log; full audit and PCAP remain private. A WAN DNAT request and SIEM ingestion are separate tests.
