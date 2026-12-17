import json
import logging
import os
import re
from pathlib import Path
from typing import Any

from flask import Flask, g, jsonify
from jsonschema import Draft202012Validator, FormatChecker
from werkzeug.exceptions import InternalServerError, RequestEntityTooLarge

from nester.src.api.reports import reports_blueprint
from nester.src.log import log_event, setup_logging
from nester.src.services.report_repository import initialize_database


MAX_REPORT_BYTES = 1_000_000
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOKEN_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
PROBE_ID_PATTERN = re.compile(r"^[a-z0-9-]{3,64}$")

def _validate_token_hashes(token_hashes: Any) -> dict[str, str]:
    if not isinstance(token_hashes, dict) or not token_hashes:
        raise RuntimeError(
            "Configurez TOKEN_HASHES ou la variable NESTER_TOKEN_HASHES "
            "avec un objet JSON probe_id:sha256."
        )

    validated: dict[str, str] = {}
    for probe_id, token_hash in token_hashes.items():
        if (
            not isinstance(probe_id, str)
            or not PROBE_ID_PATTERN.fullmatch(probe_id)
            or not isinstance(token_hash, str)
            or not TOKEN_HASH_PATTERN.fullmatch(token_hash)
        ):
            raise RuntimeError(
                "Chaque entrée de NESTER_TOKEN_HASHES doit associer un "
                "probe_id valide à une empreinte SHA-256 hexadécimale."
            )
        validated[probe_id] = token_hash
    return validated


def _load_token_hashes() -> dict[str, str]:
    raw_hashes = os.environ.get("NESTER_TOKEN_HASHES")
    if raw_hashes is None:
        raise RuntimeError(
            "La variable d'environnement NESTER_TOKEN_HASHES est requise."
        )
    try:
        token_hashes = json.loads(raw_hashes)
    except json.JSONDecodeError as error:
        raise RuntimeError("NESTER_TOKEN_HASHES doit être du JSON valide.") from error
    return _validate_token_hashes(token_hashes)


def create_app(config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    nester_root = REPOSITORY_ROOT / "nester"
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=MAX_REPORT_BYTES,
        REPORT_SCHEMA_PATH=REPOSITORY_ROOT / "contrat" / "report.schema.json",
        DATABASE_PATH=nester_root / "storage" / "nester.sqlite3",
        REPORTS_DIRECTORY=nester_root / "storage" / "reports",
        LOGS_DIRECTORY=nester_root / "logs",
    )
    if config is not None:
        app.config.update(config)

    token_hashes = app.config.get("TOKEN_HASHES")
    if token_hashes is None:
        token_hashes = _load_token_hashes()
    app.config["TOKEN_HASHES"] = _validate_token_hashes(token_hashes)

    schema_path = Path(app.config["REPORT_SCHEMA_PATH"])
    with schema_path.open(encoding="utf-8") as schema_file:
        schema = json.load(schema_file)
    app.config["REPORT_VALIDATOR"] = Draft202012Validator(
        schema, format_checker=FormatChecker()
    )

    initialize_database(Path(app.config["DATABASE_PATH"]))
    setup_logging(Path(app.config["LOGS_DIRECTORY"]))
    app.register_blueprint(reports_blueprint)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_request_too_large(error: RequestEntityTooLarge):
        del error
        probe_id = getattr(g, "authenticated_probe_id", None)
        report_id = getattr(g, "report_id", None)
        log_event(
            app.logger,
            logging.WARNING,
            "report_rejected",
            "Rapport rejeté.",
            probe_id=probe_id,
            report_id=report_id,
            reason="size_limit",
        )
        return (
            jsonify(
                status="rejected",
                report_id=report_id,
                error="Le rapport dépasse la taille maximale de 1 Mo.",
            ),
            413,
        )

    @app.errorhandler(InternalServerError)
    def handle_internal_error(error: InternalServerError):
        probe_id = getattr(g, "authenticated_probe_id", None)
        report_id = getattr(g, "report_id", None)
        if error.original_exception is not None:
            log_event(
                app.logger,
                logging.ERROR,
                "report_processing_failed",
                "Erreur interne lors du traitement du rapport.",
                probe_id=probe_id,
                report_id=report_id,
            )
        return (
            jsonify(
                status="error",
                report_id=report_id,
                error="Erreur interne lors de l'enregistrement du rapport.",
            ),
            500,
        )

    return app
