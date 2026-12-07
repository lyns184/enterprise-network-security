# Where access decisions occur

| From | First enforcement point | Allowed use and trust limit |
|---|---|---|
| Simulated external WAN | HQ em0 | Selected source to published HTTPS, VPN control traffic and negotiated site peer traffic. WAN traffic is untrusted. |
| Employee LAN | HQ em1 | Selected applications, DNS/time and narrowly scoped Windows telemetry. Administrative services are restricted. |
| Web DMZ | HQ em2 | Ubuntu agent data, approved update destinations and infrastructure services. New connections toward protected zones require explicit exceptions. |
| Management | HQ em3 or endpoint firewall for same-subnet traffic | One management host initiates administration. Wazuh enforces its own local listener restrictions. |
| Guest | HQ em4 | Approved outbound services. Blocked lateral attempts were tied to firewall and client evidence. |
| Remote pool and Branch | OpenVPN interface or IPsec decapsulation and selectors | Authenticated machines receive only selected service access. VPN authentication alone does not grant administrative access. |

Follow the exact source, destination and service in the [policy matrix](../policies/firewall-policy.csv).
