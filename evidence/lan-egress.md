# EV-LAN-01 · Routed egress after cold boot
On 2026-12-06 the Windows management host opened a pinned-key SSH session to LAN-CLIENT at 10.10.10.10 through HQ. Only VMnet10 was connected at boot. The guest reported ens33 (temporary NAT) NO-CARRIER and the following route on ens37:

```text
default via 10.10.10.1 dev ens37 proto static metric 50
10.10.10.0/24 dev ens37 proto kernel scope link src 10.10.10.10
```

DNS queries to 10.10.10.1 returned NOERROR via both TCP and UDP after regenerating the Unbound ACL. An HTTPS HEAD for the Ubuntu Jammy InRelease file returned HTTP 200 (server Date 17:10:34 UTC). HQ recorded the following matching LAN and WAN state tuple during repository access:

```text
em1 tcp 91.189.91.81:443 <- 10.10.10.10:42982
em0 tcp 10.0.3.143:8708 (10.10.10.10:42982) -> 91.189.91.81:443
```

This supports outbound NAT and routed DNS operation. P01-T09 specifically names a simulated WAN destination; this observation used an actual package mirror. The acceptance register retains the original test. No segmentation coverage is inferred from this request.

## Simulated WAN HTTPS test

On 7 December 2026 at 08:03:51 UTC, LAN-CLIENT fetched a one-time marker from a temporary HTTPS service bound to 10.0.3.2:443 on VMnet8. The client verified the test certificate and received HTTP 200 with the expected body. Its local tuple was 10.10.10.10:43909. The server observed 10.0.3.143:7283 as its peer.

During the request, HQ showed the original tuple on em1 and the translated tuple on em0. Both states were established. The test used an exact LAN source and destination pass on HQ and an inbound host rule restricted to the HQ WAN address, VMnet8 and the test program. Both test rules were removed after validation.
