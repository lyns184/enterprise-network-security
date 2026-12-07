# Security policy validator

Python 3.10 or later. The standard-library CLI evaluates one policy case per source attempt and reads evidence collected by the operator on the designated VM or management host.

## Run the sample

From the repository root, run these commands with Python 3.10 or later. On Windows, use `py -3.14` in place of `python` if the Python launcher is your entry point.

```console
python -B -m automation.policy_validator automation/samples/policies.json --observations automation/samples/observations.json --deny-evidence automation/samples/deny-evidence.json
python -B -m automation.policy_validator automation/samples/policies.json --observations automation/samples/observations.json --deny-evidence automation/samples/deny-evidence.json --format csv
python -B -m unittest discover -s automation/tests -v
```

The sample intentionally exits `1`. Its five rows exercise the report using synthetic input. The `synthetic/` references are illustrative labels.

| Case | Actual | Result | Sample condition |
| --- | --- | --- | --- |
| PJ1-T01 | NOT_RUN | INCONCLUSIVE | No management observation supplied |
| PJ1-T02 | ALLOW | PASS | LAN reachability recorded |
| PJ1-T03 | DENY | PASS | Guest timeout corroborated by a matching firewall deny |
| PJ1-T04 | TIMEOUT | INCONCLUSIVE | Guest timeout with no matching denial |
| PJ1-T06 | ALLOW | FAIL | DMZ reachability contradicts the expected denial |

Sample IDs correspond to T01, T02, T03, T04, and T06 in the [live acceptance matrix](../validation/acceptance.csv). VMnet12 uses `192.168.57.0/24` and its Windows host adapter was verified at `192.168.57.1/24`. The sample uses the [HQ pfSense address](../architecture/ip-plan.csv), `192.168.57.2`. The [host record](../evidence/host-mgmt.md) covers the VMnet12 prerequisite.

## Prepare inputs

Each UTF-8 JSON file accepts an object or an array of objects. Field names and values are case-sensitive. Use a unique policy ID and at most one observation per ID per invocation. Provide multiple reviewed deny entries if needed. For a retest, run with a new set of observation and evidence inputs. Unknown fields, duplicate JSON keys, and evidence IDs outside the policy set are input errors.

| File | Required fields |
| --- | --- |
| Policy | `id`, `source_vm`, `destination`, `protocol`, `port`, `expected`. Add `matching_log_ref` for `DENY`. An `ALLOW` row can also supply a reference to scope denial matching. |
| Observation | Copy the five flow fields from the policy and supply `source_ip`, `timestamp`, `outcome`, and `evidence_path`. Optional `error` records a short sanitized diagnostic. |
| Deny evidence | Copy the same five flow fields and supply `source_ip`, `timestamp`, `evidence_path`, `ref`, `kind`, and `action`. Use `FIREWALL_LOG` or `PACKET_PATH` for `kind` and `DENY` for `action`. |

- Use literal IPv4 or IPv6 addresses. Set `protocol` to `tcp`, `udp`, or `icmp`. Use integer ports from 1 to 65535 for TCP/UDP and `null` for ICMP.
- Record the tested source IP at the source VM. Use the actual VM or host identifier consistently. Use `ALLOW` or `DENY` for the expected action.
- Record the observation's attempt time and the corroborating event time in ISO 8601 with a UTC offset or `Z`.
- Use `REACHABLE` only for an affirmative observation such as a TCP handshake, a valid UDP reply, or an ICMP echo reply from the intended endpoint. Use `TIMEOUT`, `REFUSED`, `UNREACHABLE`, or `ERROR` for other outcomes. Use `ERROR` when collection failed before it established a usable attempt.
- Reference a sanitized artifact by relative path, with forward slashes and simple file names such as `local/guest-block.txt`. The operator reviews the artifact and enters the normalized evidence record. The CLI treats artifact paths as references.
- For denial, confirm the block with the firewall action or with a packet/path analysis that establishes where policy prevented the flow. Correlate the same attempt by case ID, source VM, source IP, protocol, destination, port, reference if configured, and a timestamp within 30 seconds. Synchronize clocks, collect one attempt per case, and normalize NAT endpoints to the source-visible flow after checking the translations. Omit ambiguous denial evidence.
- Use the [acceptance matrix](../validation/acceptance.csv) for service and application conclusions including NAT destination, VPN sessions, WAF audit results, and IDS alerts. This CLI reports flow policy outcomes.

## Interpret the report

`PASS` and `FAIL` require a conclusive `ALLOW` or `DENY`. A timeout, refusal, or unreachable result remains `INCONCLUSIVE` without a matching affirmative denial record. Wrong source, missing observations, collection errors, and conflicting evidence are also inconclusive.

JSON and CSV are written to stdout. Each row includes the evaluation timestamp in UTC, source, expected and actual outcome, result, evidence path, and error. The observation timestamp and the observation and denial references support review. CSV prefixes formula-like text with an apostrophe for spreadsheet use.

| Exit code | Meaning |
| --- | --- |
| 0 | All cases passed |
| 1 | At least one case failed |
| 2 | Input or CLI usage error. Diagnostics go to stderr. |
| 3 | At least one case was inconclusive and none failed |
