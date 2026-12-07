import csv
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from automation import policy_validator as validator

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "automation" / "samples"
FLOW = {
    "id": "PJ1-T03",
    "source_vm": "GUEST-CLIENT",
    "destination": "10.10.10.10",
    "protocol": "tcp",
    "port": 22,
}
POLICY = {**FLOW, "expected": "DENY", "matching_log_ref": "guest-block"}
ATTEMPT = {
    **FLOW,
    "source_ip": "10.10.50.10",
    "timestamp": "2026-12-06T02:00:00Z",
    "evidence_path": "local/guest-test.txt",
}
OBSERVATION = {**ATTEMPT, "outcome": "TIMEOUT"}
DENIAL = {
    **ATTEMPT,
    "timestamp": "2026-12-06T09:00:01+07:00",
    "evidence_path": "local/firewall-summary.txt",
    "action": "DENY",
    "kind": "FIREWALL_LOG",
    "ref": "guest-block",
}


class ParsingTests(unittest.TestCase):
    def test_single_blueprint_object_and_policy_array(self):
        self.assertEqual(validator.parse_policies(POLICY), validator.parse_policies([POLICY]))
        self.assertEqual(validator.parse_policies(POLICY)[FLOW["id"]].flow.port, 22)

    def test_valid_ports_and_canonical_ipv6(self):
        for port in (1, 65535):
            with self.subTest(port=port):
                flow = validator.parse_flow({**FLOW, "destination": "2001:0DB8:0::1", "port": port})
                self.assertEqual(flow.destination, "2001:db8::1")
                self.assertEqual(flow.port, port)

    def test_invalid_ip_addresses(self):
        for destination in ("10.10.10.999", "localhost", "10.10.10.0/24", "fe80::1%eth0", 42):
            with self.subTest(destination=destination), self.assertRaisesRegex(
                validator.InputError, "literal IPv4 or IPv6"
            ):
                validator.parse_policies({**POLICY, "destination": destination})

    def test_invalid_ports_including_boolean(self):
        for port in (0, -1, 65536, True, 22.0, "22", None):
            with self.subTest(port=port), self.assertRaisesRegex(validator.InputError, "port"):
                validator.parse_policies({**POLICY, "port": port})

    def test_udp_and_icmp_port_rules(self):
        self.assertEqual(validator.parse_flow({**FLOW, "protocol": "udp", "port": 53}).port, 53)
        self.assertIsNone(validator.parse_flow({**FLOW, "protocol": "icmp", "port": None}).port)
        with self.assertRaisesRegex(validator.InputError, "must be null"):
            validator.parse_flow({**FLOW, "protocol": "icmp"})

    def test_missing_values_and_deny_reference(self):
        for key in ("id", "source_vm", "destination", "protocol", "port", "expected", "matching_log_ref"):
            row = {name: value for name, value in POLICY.items() if name != key}
            with self.subTest(key=key), self.assertRaisesRegex(validator.InputError, key):
                validator.parse_policies(row)

    def test_unknown_fields_and_duplicate_policy_ids(self):
        with self.assertRaisesRegex(validator.InputError, "unknown fields"):
            validator.parse_policies({**POLICY, "unexpected": "example"})
        with self.assertRaisesRegex(validator.InputError, "duplicate policy id"):
            validator.parse_policies([POLICY, POLICY])
        with self.assertRaisesRegex(validator.InputError, "at least one policy"):
            validator.parse_policies([])

    def test_duplicate_json_fields_and_nonfinite_values(self):
        for value in ('{"id":"A","id":"B"}', '{"port":NaN}', '{"port":Infinity}'):
            with self.subTest(value=value), patch.object(Path, "read_text", return_value=value):
                with self.assertRaises(validator.InputError):
                    validator.read_json(Path("sample.json"))

    def test_observation_timestamp_requires_offset_and_valid_time(self):
        for timestamp in ("2026-12-06T02:00:00", "2026-12-06T02:00:00+00:60", "2026-02-30T00:00:00Z"):
            with self.subTest(timestamp=timestamp), self.assertRaisesRegex(validator.InputError, "timestamp"):
                validator.parse_observations({**OBSERVATION, "timestamp": timestamp})

    def test_rejects_external_and_traversing_evidence_references(self):
        for path in ("/tmp/log", "local/../log.txt", r"C:\logs\firewall.log", "https://example.org/a", ""):
            with self.subTest(path=path), self.assertRaisesRegex(validator.InputError, "evidence_path"):
                validator.parse_observations({**OBSERVATION, "evidence_path": path})

    def test_rejects_duplicate_observations_and_non_deny_evidence(self):
        with self.assertRaisesRegex(validator.InputError, "duplicate observation id"):
            validator.parse_observations([OBSERVATION, OBSERVATION])
        with self.assertRaisesRegex(validator.InputError, "action must be one of DENY"):
            validator.parse_denials({**DENIAL, "action": "ALLOW"})


class ClassificationTests(unittest.TestCase):
    def check(self, observation=OBSERVATION, denials=(), policy=POLICY):
        return validator.validate(
            validator.parse_policies(policy),
            validator.parse_observations([] if observation is None else observation),
            validator.parse_denials(list(denials)),
        )[0]

    def test_timeout_refusal_and_unreachable_are_inconclusive_without_deny(self):
        for outcome in ("TIMEOUT", "REFUSED", "UNREACHABLE"):
            with self.subTest(outcome=outcome):
                row = self.check({**OBSERVATION, "outcome": outcome})
                self.assertEqual((row.actual, row.result), (outcome, "INCONCLUSIVE"))
                self.assertEqual(row.error, "No matching deny evidence")

    def test_matching_firewall_and_packet_path_evidence(self):
        for kind in ("FIREWALL_LOG", "PACKET_PATH"):
            with self.subTest(kind=kind):
                row = self.check(denials=[{**DENIAL, "kind": kind}])
                self.assertEqual((row.actual, row.result), ("DENY", "PASS"))
                self.assertEqual(row.evidence_path, DENIAL["evidence_path"])
                self.assertEqual(row.observation_evidence_path, OBSERVATION["evidence_path"])
                self.assertEqual(row.observation, "TIMEOUT")
                self.assertEqual(row.observed_at, "2026-12-06T02:00:00+00:00")
                self.assertEqual(row.deny_evidence_kind, kind)

    def test_deny_evidence_must_match_rule_flow_source_ip_and_time(self):
        for change in (
            {"ref": "wrong-ref"}, {"port": 23}, {"protocol": "udp"}, {"source_vm": "LAN-CLIENT"},
            {"source_ip": "10.10.50.11"}, {"destination": "10.10.10.11"},
            {"timestamp": "2026-12-06T02:00:30.000001Z"},
        ):
            with self.subTest(change=change):
                row = self.check(denials=[{**DENIAL, **change}])
                self.assertEqual(row.result, "INCONCLUSIVE")
                self.assertIsNone(row.deny_evidence_path)

    def test_inclusive_time_window_and_nearest_evidence(self):
        boundary = {**DENIAL, "timestamp": "2026-12-06T01:59:30Z", "evidence_path": "local/older.txt"}
        self.assertEqual(self.check(denials=[boundary]).result, "PASS")
        self.assertEqual(self.check(denials=[boundary, DENIAL]).evidence_path, DENIAL["evidence_path"])

    def test_missing_wrong_source_and_error_remain_inconclusive_with_denial(self):
        for observation, actual in (
            (None, "NOT_RUN"),
            ({**OBSERVATION, "source_vm": "LAN-CLIENT"}, "MISMATCH"),
            ({**OBSERVATION, "outcome": "ERROR"}, "ERROR"),
        ):
            with self.subTest(actual=actual):
                row = self.check(observation=observation, denials=[DENIAL])
                self.assertEqual((row.actual, row.result), (actual, "INCONCLUSIVE"))
                self.assertIsNone(row.deny_evidence_path)

    def test_reachability_passes_allow_and_fails_deny(self):
        reachable = {**OBSERVATION, "outcome": "REACHABLE"}
        self.assertEqual(self.check(reachable, policy={**FLOW, "expected": "ALLOW"}).result, "PASS")
        self.assertEqual(self.check(reachable).result, "FAIL")

    def test_corroborated_deny_fails_allow(self):
        row = self.check(denials=[DENIAL], policy={**FLOW, "expected": "ALLOW"})
        self.assertEqual((row.actual, row.result), ("DENY", "FAIL"))

    def test_conflicting_evidence_is_inconclusive_and_retains_both_paths(self):
        row = self.check({**OBSERVATION, "outcome": "REACHABLE"}, [DENIAL])
        self.assertEqual((row.actual, row.result), ("CONFLICTING", "INCONCLUSIVE"))
        self.assertEqual(row.deny_evidence_path, DENIAL["evidence_path"])
        self.assertEqual(row.observation_evidence_path, OBSERVATION["evidence_path"])

    def test_unknown_policy_id_in_observations_and_denials(self):
        observations = validator.parse_observations({**OBSERVATION, "id": "OTHER"})
        denials = validator.parse_denials({**DENIAL, "id": "OTHER"})
        for inputs in ((observations, {}), ({}, denials)):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(validator.InputError, "unknown policy ids"):
                validator.validate(validator.parse_policies(POLICY), *inputs)

    def test_csv_quotes_formula_like_free_text(self):
        row = self.check({**OBSERVATION, "outcome": "REACHABLE", "error": " =1+1"})
        output = io.StringIO()
        validator.write_report([row], "csv", output)
        self.assertEqual(next(csv.DictReader(io.StringIO(output.getvalue())))["error"], "' =1+1")


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-m", "automation.policy_validator", *map(str, args)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_synthetic_samples_in_json_and_csv(self):
        args = [
            SAMPLES / "policies.json",
            "--observations", SAMPLES / "observations.json",
            "--deny-evidence", SAMPLES / "deny-evidence.json",
        ]
        actual = []
        for name in ("json", "csv"):
            with self.subTest(format=name):
                proc = self.run_cli(*args, "--format", name)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertEqual(proc.stderr, "")
                rows = json.loads(proc.stdout) if name == "json" else list(csv.DictReader(io.StringIO(proc.stdout)))
                actual.append([(row["id"], row["actual"], row["result"]) for row in rows])
                self.assertEqual(len({row["timestamp"] for row in rows}), 1)
        expected = [
            ("PJ1-T01", "NOT_RUN", "INCONCLUSIVE"),
            ("PJ1-T02", "ALLOW", "PASS"),
            ("PJ1-T03", "DENY", "PASS"),
            ("PJ1-T04", "TIMEOUT", "INCONCLUSIVE"),
            ("PJ1-T06", "ALLOW", "FAIL"),
        ]
        self.assertEqual(actual, [expected, expected])

    def test_all_passing_exit_status(self):
        policy = {**FLOW, "expected": "ALLOW"}
        observation = {**OBSERVATION, "outcome": "REACHABLE"}
        with patch.object(validator, "read_json", side_effect=[policy, observation]):
            with redirect_stdout(io.StringIO()) as output:
                code = validator.main(["policies.json", "--observations", "observations.json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())[0]["result"], "PASS")

    def test_inconclusive_exit_status(self):
        proc = self.run_cli(SAMPLES / "policies.json")
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertTrue(all(row["actual"] == "NOT_RUN" for row in json.loads(proc.stdout)))

    def test_invalid_input_exit_and_empty_stdout(self):
        proc = self.run_cli(SAMPLES / "observations.json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("missing fields", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_invalid_json_error_includes_file(self):
        with patch.object(Path, "read_text", return_value='{"id":'), redirect_stderr(io.StringIO()) as error:
            with self.assertRaises(SystemExit) as stopped:
                validator.main(["bad.json"])
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("bad.json", error.getvalue())


if __name__ == "__main__":
    unittest.main()
