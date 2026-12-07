# Source port mismatch on the management rule

A native HQ recovery snapshot preceded this exercise. The intended policy blocked a single test connection from the management workstation to the DMZ SSH service. The scoped rule initially matched source TCP 44222. A real connection from 192.168.57.1:44221 to 10.10.20.10:22 succeeded through the existing management allowance.

Changing the test rule to source TCP 44221 corrected the match. The original TCP state remained in TIME_WAIT beyond the first 40-second observation. Its remaining lifetime was 48 seconds at age 42 seconds. The test waited for expiration without flushing firewall states. A fresh connection using the same endpoints then timed out. On 7 December 2026 HQ logged inbound block tracker 1796636329 on em3 for that exact tuple. The management workstation observed the timeout at 09:37:52 UTC. The firewall clock showed 09:40:26.

Removing only the temporary rule restored successful connectivity at 09:37:54 UTC. The ordinary management rule remained in place. The test validates a TCP connection and rule rollback; it did not authenticate to SSH.
