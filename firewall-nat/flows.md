# Packet transformations

| Stage | Simulated inbound HTTPS | Outbound HTTPS |
|---|---|---|
| Before translation | External VM to 10.0.3.143:443 | LAN 10.10.10.10:43909 to test listener 10.0.3.2:443 |
| At HQ | em0 port forward changes destination to 10.10.20.10:443. The pass rule sees the translated destination. | em1 accepts the LAN flow. em0 egress rewrites the source to 10.0.3.143:7283. |
| At service | Apache terminates TLS and enforces CRS. Requests accepted by policy may reach Nginx on loopback port 8080. | Listener sees HQ WAN as its peer. The one-time response marker and certificate identify the intended service. |
| Return | HQ state reverses destination translation. An upstream drop never reaches Apache. | The existing state maps the response back to the LAN client. |

These are separate observed transactions. VMware NAT provides the simulated WAN. No home-router forwarding was needed. [Inbound](../evidence/wan-dmz.md) · [Outbound](../evidence/lan-egress.md)
