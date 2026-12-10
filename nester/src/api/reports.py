import hashlib
import hmac
import ipaddress
import json
import logging
import uuid
from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, g, jsonify, render_template, request
from jsonschema.exceptions import ValidationError

from nester.src.services.report_repository import store_report
from nester.src.services.probe_repository import list_probes
from nester.src.services.probe_status import get_probe_status


logger = logging.getLogger(__name__)
reports_blueprint = Blueprint("reports", __name__)


def _reject_non_finite_json_value(value: str) -> None:
    raise ValueError(f"JSON constant {value} is not permitted.")


def _response(
    http_status: int,
    status: str,
    report_id: str | None,
    error: str | None = None,
):
    return (
        jsonify(status=status, report_id=report_id, error=error),
        http_status,
    )


def _log_rejection(probe_id: str | None, report_id: str | None, reason: str) -> None:
    logger.warning(
        "report_rejected probe_id=%s report_id=%s reason=%s",
        probe_id,
        report_id,
        reason,
    )


def _authenticated_probe(token: str) -> str | None:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    matched_probe: str | None = None
    for probe_id, configured_hash in current_app.config["TOKEN_HASHES"].items():
        if hmac.compare_digest(token_hash, configured_hash):
            matched_probe = probe_id
    return matched_probe


def _report_identifiers(report: Any) -> tuple[str | None, str | None]:
    if not isinstance(report, dict):
        return None, None
    report_id = report.get("report_id")
    probe = report.get("probe")
    probe_id = probe.get("probe_id") if isinstance(probe, dict) else None
    return (
        report_id if isinstance(report_id, str) else None,
        probe_id if isinstance(probe_id, str) else None,
    )


@reports_blueprint.get("/")
def dashboard():
    probes = list_probes(
        Path(current_app.config["DATABASE_PATH"]),
        list(current_app.config["TOKEN_HASHES"]),
    )
    for probe in probes:
        probe["status"] = get_probe_status(probe["last_contact"])
    return render_template(
        "probes.html",
        probes=probes,
        online_count=sum(probe["status"] == "connected" for probe in probes),
    )


@reports_blueprint.get("/api/v1/probes")
def get_probes():
    probes = list_probes(
        Path(current_app.config["DATABASE_PATH"]),
        list(current_app.config["TOKEN_HASHES"]),
    )
    for probe in probes:
        probe["status"] = get_probe_status(probe["last_contact"])
    return jsonify(probes=probes)


@reports_blueprint.post("/api/v1/reports")
def receive_report():
    authorization = request.headers.get("Authorization", "")
    scheme, separator, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not separator or not token.strip():
        _log_rejection(None, None, "missing_or_invalid_token")
        return _response(401, "rejected", None, "Token absent ou invalide.")

    probe_id = _authenticated_probe(token.strip())
    if probe_id is None:
        _log_rejection(None, None, "invalid_token")
        return _response(401, "rejected", None, "Token absent ou invalide.")
    g.authenticated_probe_id = probe_id

    raw_report = request.get_data(cache=False)
    if request.mimetype != "application/json":
        _log_rejection(probe_id, None, "invalid_content_type")
        return _response(400, "rejected", None, "Content-Type doit être application/json.")

    try:
        report = json.loads(
            raw_report.decode("utf-8"),
            parse_constant=_reject_non_finite_json_value,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        _log_rejection(probe_id, None, "invalid_json")
        return _response(400, "rejected", None, "Le corps ne contient pas un JSON UTF-8 valide.")

    report_id, report_probe_id = _report_identifiers(report)
    g.report_id = report_id
    if not isinstance(report, dict):
        _log_rejection(probe_id, report_id, "invalid_report")
        return _response(400, "rejected", report_id, "Le rapport doit être un objet JSON.")

    validator = current_app.config["REPORT_VALIDATOR"]
    try:
        validator.validate(report)
    except ValidationError as error:
        field = ".".join(str(part) for part in error.absolute_path) or "(racine)"
        _log_rejection(probe_id, report_id, f"schema_validation_failed:{field}")
        return _response(400, "rejected", report_id, "Le rapport ne respecte pas le schéma v1.0.")

    if uuid.UUID(report_id).version != 4:
        _log_rejection(probe_id, report_id, "report_id_not_uuid_v4")
        return _response(400, "rejected", report_id, "report_id doit être un UUID v4.")

    try:
        ipaddress.ip_network(report["scan"]["network"], strict=True)
    except ValueError:
        _log_rejection(probe_id, report_id, "invalid_scan_network")
        return _response(400, "rejected", report_id, "scan.network doit être un CIDR valide.")

    if report["scan"]["hosts_found"] != len(report["scan"]["hosts"]):
        _log_rejection(probe_id, report_id, "hosts_found_mismatch")
        return _response(
            400,
            "rejected",
            report_id,
            "scan.hosts_found doit correspondre au nombre d'éléments de scan.hosts.",
        )

    if report_probe_id != probe_id:
        _log_rejection(probe_id, report_id, "probe_id_mismatch")
        return _response(
            403,
            "rejected",
            report_id,
            "Le token ne correspond pas au probe_id du rapport.",
        )

    received_hash = request.headers.get("X-Report-SHA256", "")
    actual_hash = hashlib.sha256(raw_report).hexdigest()
    if (
        len(received_hash) != 64
        or any(character not in "0123456789abcdef" for character in received_hash)
        or not hmac.compare_digest(actual_hash, received_hash)
    ):
        _log_rejection(probe_id, report_id, "sha256_mismatch")
        return _response(400, "rejected", report_id, "Empreinte SHA-256 absente ou incorrecte.")

    created = store_report(
        Path(current_app.config["DATABASE_PATH"]),
        Path(current_app.config["REPORTS_DIRECTORY"]),
        report_id,
        probe_id,
        report["probe"]["hostname"],
        report["probe"]["ip"],
        report["probe"]["version"],
        report["scan"]["status"],
        report["scan"]["started_at"],
        raw_report,
    )
    if not created:
        logger.info("report_duplicate probe_id=%s report_id=%s", probe_id, report_id)
        return _response(409, "duplicate", report_id)

    logger.info("report_accepted probe_id=%s report_id=%s", probe_id, report_id)
    return _response(201, "accepted", report_id)
