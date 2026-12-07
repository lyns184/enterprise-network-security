# External HTTPS to the DMZ

On 7 December 2026, EXTERNAL-CLIENT used its VMnet8 DHCP address, 10.0.3.147, to reach HQ at 10.0.3.143. HQ translates TCP 443 from that specific source to Apache at 10.10.20.10:443. Its associated WAN filter rule permits the translated destination and logs the connection under tracker 1796622482. Before the change there were no configured port forwards.

| Test | Client and HQ evidence | Application evidence |
|---|---|---|
| WAN SSH deny (T08, T16) | Client connect failed. At 05:40:09 UTC, em0 logged an inbound block from 10.0.3.147:46108 to 10.0.3.143:22, tracker 1000000103. | The drop occurred before forwarding. The DMZ sensor was active on ens37. Its checked EVE records contained no alert matching that tuple. |
| WAN HTTPS (T07) | TLS verification succeeded for marker.dmz.lab.test. The client received HTTP 200 and the expected origin body. HQ logged the translated flow at 05:49:30 UTC from port 46207; PF state recorded both WAN and DMZ addresses. | Apache and the loopback Nginx origin logged the GET case ID at 05:46:56 on the DMZ clock. |
| WAF blocking | A second TLS-validated request from port 46218 used the harmless PROPFIND method and received HTTP 403. | Apache logged CRS rule 911100 at 05:46:56.044732 and rule 949110 at .045174. The origin log contained only the GET for this case. |

The shared case prefix was wan-20261207T054929Z. Correlation used case ID, ports, method and the NAT state because the client/HQ and DMZ clocks differed. The passive TLS sensor could observe the hostname. Apache terminated TLS and evaluated the HTTP method.

## Deployment and rollback

Verify the two DHCP leases, the certificate and the backend listener. On the DMZ, back up the active ModSecurity configuration with restricted permissions. Change the existing SecRuleEngine setting from DetectionOnly to On, run apache2ctl configtest and reload Apache. Check a certificate-validated GET (200) and PROPFIND (403) before opening the forward. The local audit transaction becc8433 included rules 911100, 949110 and 980130.

On HQ create one IPv4 TCP port forward on WAN from the external endpoint to the WAN address, port 443, targeting the DMZ address and the same port. Disable reflection and use a linked, logged WAN pass for the translated destination. Inspect pfctl -sn, pfctl -sr and pfctl -ss, then confirm management SSH from VMnet12. For rollback remove the associated NAT/filter pair, reload the firewall and check the live rules. Restore the prior ModSecurity file and validate Apache before reload if reverting blocking.
