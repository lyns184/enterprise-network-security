"""Validate policy outcomes from source-local observations and reviewed evidence."""

import argparse
import csv
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TextIO

TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
PATH_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:[0-5]\d)"
)
MATCH_WINDOW = timedelta(seconds=30)
FLOW_FIELDS = {"id", "source_vm", "destination", "protocol", "port"}
ATTEMPT_FIELDS = FLOW_FIELDS | {"source_ip", "timestamp", "evidence_path"}
OUTCOMES = {"REACHABLE", "TIMEOUT", "REFUSED", "UNREACHABLE", "ERROR"}


class InputError(ValueError):
    """A JSON document does not match the validator's input contract."""


@dataclass(frozen=True)
class Flow:
    id: str
    source_vm: str
    destination: str
    protocol: str
    port: int | None


@dataclass(frozen=True)
class Policy:
    flow: Flow
    expected: str
    matching_log_ref: str | None


@dataclass(frozen=True)
class Attempt:
    flow: Flow
    source_ip: str
    timestamp: datetime
    evidence_path: str


@dataclass(frozen=True)
class Observation:
    attempt: Attempt
    outcome: str
    error: str | None


@dataclass(frozen=True)
class DenyEvidence:
    attempt: Attempt
    ref: str
    kind: str


@dataclass(frozen=True)
class Result:
    id: str
    timestamp: str
    source: str
    destination: str
    protocol: str
    port: int | None
    expected: str
    actual: str
    result: str
    evidence_path: str | None
    observed_at: str | None
    source_ip: str | None
    observation: str | None
    observation_evidence_path: str | None
    deny_evidence_path: str | None
    deny_evidence_ref: str | None
    deny_evidence_kind: str | None
    error: str | None


def unique_object(pairs: list[tuple]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InputError(f"duplicate field {key!r}")
        obj[key] = value
    return obj


def invalid_constant(value: str) -> None:
    raise InputError(f"invalid JSON constant {value}")


def read_json(path: Path):
    try:
        return json.loads(
            path.read_text(encoding="utf-8-sig"),
            object_pairs_hook=unique_object,
            parse_constant=invalid_constant,
        )
    except (OSError, ValueError, RecursionError) as exc:
        raise InputError(f"{path}: {exc}") from exc


def records(document, name: str, required: set, optional=()):
    if isinstance(document, dict):
        document = [document]
    if not isinstance(document, list):
        raise InputError(f"{name} must be an object or an array of objects")

    for index, row in enumerate(document, start=1):
        label = f"{name} record {index}"
        try:
            if not isinstance(row, dict):
                raise InputError("must be an object")
            missing = required - row.keys()
            unknown = row.keys() - required - set(optional)
            if missing:
                raise InputError(f"missing fields: {', '.join(sorted(missing))}")
            if unknown:
                raise InputError(f"unknown fields: {', '.join(map(repr, sorted(unknown)))}")
            yield row, label
        except InputError as exc:
            raise InputError(f"{label}: {exc}") from exc


def token(value, field: str) -> str:
    if not isinstance(value, str) or not TOKEN.fullmatch(value):
        raise InputError(f"{field} must be a 1–128 character identifier")
    return value


def ip_literal(value, field: str) -> str:
    if isinstance(value, str) and "%" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    raise InputError(f"{field} must be a literal IPv4 or IPv6 address without a scope ID")


def choice(value, field: str, allowed: set) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise InputError(f"{field} must be one of {', '.join(sorted(allowed))}")
    return value


def parse_flow(row: dict) -> Flow:
    protocol = choice(row["protocol"], "protocol", {"tcp", "udp", "icmp"})
    port = row["port"]
    if protocol == "icmp":
        if port is not None:
            raise InputError("port must be null for icmp")
    elif type(port) is not int or not 1 <= port <= 65535:
        raise InputError("port must be an integer from 1 to 65535 for tcp or udp")
    return Flow(
        token(row["id"], "id"),
        token(row["source_vm"], "source_vm"),
        ip_literal(row["destination"], "destination"),
        protocol,
        port,
    )


def parse_timestamp(value) -> datetime:
    if isinstance(value, str) and TIMESTAMP.fullmatch(value):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
        except (ValueError, OverflowError):
            pass
    raise InputError("timestamp must be an ISO 8601 date and time with Z or a UTC offset")


def evidence_path(value) -> str:
    if not isinstance(value, str) or not all(
        PATH_PART.fullmatch(part) and not part.endswith(".") for part in value.split("/")
    ):
        raise InputError("evidence_path must be a relative artifact reference with '/' separators")
    return value


def parse_attempt(row: dict) -> Attempt:
    return Attempt(
        parse_flow(row),
        ip_literal(row["source_ip"], "source_ip"),
        parse_timestamp(row["timestamp"]),
        evidence_path(row["evidence_path"]),
    )


def parse_policies(document) -> dict[str, Policy]:
    policies = {}
    for row, label in records(document, "policy", FLOW_FIELDS | {"expected"}, {"matching_log_ref"}):
        try:
            flow = parse_flow(row)
            expected = choice(row["expected"], "expected", {"ALLOW", "DENY"})
            ref = None
            if expected == "DENY" or "matching_log_ref" in row:
                ref = token(row.get("matching_log_ref"), "matching_log_ref")
            if flow.id in policies:
                raise InputError(f"duplicate policy id {flow.id!r}")
            policies[flow.id] = Policy(flow, expected, ref)
        except InputError as exc:
            raise InputError(f"{label}: {exc}") from exc
    if not policies:
        raise InputError("at least one policy is required")
    return policies


def parse_observations(document) -> dict[str, Observation]:
    observations = {}
    for row, label in records(document, "observation", ATTEMPT_FIELDS | {"outcome"}, {"error"}):
        try:
            attempt = parse_attempt(row)
            outcome = choice(row["outcome"], "outcome", OUTCOMES)
            error = row.get("error")
            if error is not None and (
                not isinstance(error, str) or not error.strip()
                or not error.isprintable() or len(error) > 500
            ):
                raise InputError("error must be a printable string of 1–500 characters or null")
            if attempt.flow.id in observations:
                raise InputError(f"duplicate observation id {attempt.flow.id!r}")
            observations[attempt.flow.id] = Observation(attempt, outcome, error)
        except InputError as exc:
            raise InputError(f"{label}: {exc}") from exc
    return observations


def parse_denials(document) -> dict[str, list[DenyEvidence]]:
    denials = {}
    for row, label in records(document, "deny evidence", ATTEMPT_FIELDS | {"ref", "kind", "action"}):
        try:
            attempt = parse_attempt(row)
            ref = token(row["ref"], "ref")
            kind = choice(row["kind"], "kind", {"FIREWALL_LOG", "PACKET_PATH"})
            choice(row["action"], "action", {"DENY"})
            denials.setdefault(attempt.flow.id, []).append(DenyEvidence(attempt, ref, kind))
        except InputError as exc:
            raise InputError(f"{label}: {exc}") from exc
    return denials


def matching_denial(
    policy: Policy, attempt: Attempt, denials: list[DenyEvidence]
) -> DenyEvidence | None:
    matches = []
    for denial in denials:
        candidate = denial.attempt
        if candidate.flow != attempt.flow or candidate.source_ip != attempt.source_ip:
            continue
        if policy.matching_log_ref is not None and denial.ref != policy.matching_log_ref:
            continue
        offset = abs(candidate.timestamp - attempt.timestamp)
        if offset <= MATCH_WINDOW:
            matches.append((offset, denial))
    if not matches:
        return None
    return min(matches, key=lambda item: (
        item[0], item[1].attempt.timestamp, item[1].attempt.evidence_path,
        item[1].ref, item[1].kind,
    ))[1]


def assess(
    policy: Policy, observation: Observation | None, denials: list[DenyEvidence], now: datetime
) -> Result:
    flow = policy.flow
    attempt = None
    denial = None
    reported_outcome = None
    detail = None
    if observation is None:
        actual, reason = "NOT_RUN", "No source observation"
    elif observation.attempt.flow != flow:
        actual, reason = "MISMATCH", "Observation source or endpoint does not match the policy"
    else:
        attempt = observation.attempt
        reported_outcome = observation.outcome
        detail = observation.error
        if reported_outcome == "ERROR":
            actual, reason = "ERROR", "Source observation could not establish an attempt"
        else:
            denial = matching_denial(policy, attempt, denials)
            if reported_outcome == "REACHABLE" and denial is not None:
                actual, reason = "CONFLICTING", "Reachability and matching deny evidence conflict"
            elif reported_outcome == "REACHABLE":
                actual, reason = "ALLOW", None
            elif denial is not None:
                actual, reason = "DENY", None
            else:
                actual, reason = reported_outcome, "No matching deny evidence"

    result = "INCONCLUSIVE"
    if actual in {"ALLOW", "DENY"}:
        result = "PASS" if actual == policy.expected else "FAIL"
    observed_path = attempt.evidence_path if attempt else None
    deny_path = denial.attempt.evidence_path if denial else None
    errors = [message for message in (reason, detail) if message]
    return Result(
        id=flow.id,
        timestamp=now.isoformat(),
        source=flow.source_vm,
        destination=flow.destination,
        protocol=flow.protocol,
        port=flow.port,
        expected=policy.expected,
        actual=actual,
        result=result,
        evidence_path=deny_path or observed_path,
        observed_at=attempt.timestamp.isoformat() if attempt else None,
        source_ip=attempt.source_ip if attempt else None,
        observation=reported_outcome,
        observation_evidence_path=observed_path,
        deny_evidence_path=deny_path,
        deny_evidence_ref=denial.ref if denial else None,
        deny_evidence_kind=denial.kind if denial else None,
        error=" | ".join(errors) if errors else None,
    )


def validate(
    policies: dict[str, Policy],
    observations: dict[str, Observation],
    denials: dict[str, list[DenyEvidence]],
) -> list[Result]:
    unknown = (observations.keys() | denials.keys()) - policies.keys()
    if unknown:
        raise InputError(f"evidence refers to unknown policy ids: {', '.join(sorted(unknown))}")
    now = datetime.now(timezone.utc)
    return [
        assess(policy, observations.get(case_id), denials.get(case_id, []), now)
        for case_id, policy in policies.items()
    ]


def csv_cell(value):
    # Spreadsheet apps may interpret even a quoted CSV cell as a formula.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def write_report(results: list[Result], format_name: str, stream: TextIO) -> None:
    rows = [asdict(result) for result in results]
    if format_name == "json":
        json.dump(rows, stream, indent=2)
        stream.write("\n")
        return
    writer = csv.DictWriter(
        stream, fieldnames=[field.name for field in fields(Result)], lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows({key: csv_cell(value) for key, value in row.items()} for row in rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policies", type=Path, help="JSON policy case or array")
    parser.add_argument("--observations", type=Path, help="JSON source observation file")
    parser.add_argument("--deny-evidence", type=Path, help="JSON reviewed denial evidence file")
    parser.add_argument("--format", choices=("json", "csv"), default="json", help="stdout format")
    args = parser.parse_args(argv)
    try:
        policies = parse_policies(read_json(args.policies))
        observations = parse_observations(read_json(args.observations)) if args.observations else {}
        denials = parse_denials(read_json(args.deny_evidence)) if args.deny_evidence else {}
        results = validate(policies, observations, denials)
    except InputError as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")

    write_report(results, args.format, sys.stdout)
    statuses = {result.result for result in results}
    if "FAIL" in statuses:
        return 1
    if "INCONCLUSIVE" in statuses:
        return 3
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", newline="")
    sys.stderr.reconfigure(encoding="utf-8")
    sys.exit(main())
