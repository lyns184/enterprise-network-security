# Remote-access VPN and management SSH

HQ runs a UDP/IPv4 OpenVPN server at 10.0.3.143:1194. The WAN rule accepts this port from the lab external client at 10.0.3.147. The service uses a dedicated CA, a server certificate for `ra.portfolio.lab`, per-user client certificates and local user authentication with matching certificate and account names. The client generated its private key and CSR locally.

The server configuration assigns 10.10.40.0/24, enables TLS control-channel encryption and offers AES-256-GCM and AES-128-GCM for data. It pushes host routes to the DMZ web server and the management Dashboard so the two policy tests traverse the VPN. The OpenVPN interface permits pool traffic to 10.10.20.10:443 and logs a block to the management subnet on TCP/443.

On 7 December 2026 the initial service start failed because the generated `data-ciphers-fallback` directive had no value. Setting an explicit AES-256-GCM fallback and reloading the dedicated instance produced a live UDP listener. The server certificate issuer, generated routes, active firewall rules and listener were verified.

Management SSH on HQ also changed to public-key-only authentication. A fresh pinned session from the management workstation obtained UID 0. Effective daemon settings showed public-key authentication enabled, password authentication disabled and keyboard-interactive authentication disabled. The same checks passed after the automatic recovery window expired.

### External client validation, 7 December 2026

The external client reported exit code 0 at 09:28:17 UTC. A deliberately incorrect password with the enrolled certificate yielded AUTH_FAILED. HQ logged successful certificate verification followed by the authentication rejection. With the correct credential HQ accepted the same client, assigned 10.10.40.2 and negotiated AES-256-GCM. The client confirmed tun0 and a certificate-verified HTTP 200 with the expected origin marker on the DMZ route (source port 44411). A second request from port 44412 timed out. HQ logged an inbound TCP block on ovpns1 from 10.10.40.2:44412 to 192.168.57.20:443, tracker 1796631675. HQ recorded the session around 09:11 local log time. Correlation uses the tunnel address, flow tuple and session sequence because the clocks differ. The negative authentication case tests password rejection. Certificate revocation was not tested; HQ warned that a CRL was unavailable.

The separate WebGUI check at 11:12:06 UTC routed the firewall management address itself over tun0. The connection from 10.10.40.2:44413 to 192.168.57.2:443 timed out. HQ logged inbound blocks on ovpns1 at 11:12:09 and 11:12:11 under tracker 1796631675. The client exited 0. This complements the earlier Dashboard test at 192.168.57.20.
