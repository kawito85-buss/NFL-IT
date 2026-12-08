import argparse
import getpass
import hashlib
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Envoie un rapport JSON à l'API Nester pour vérifier sa réception."
    )
    parser.add_argument("--url", required=True, help="URL HTTPS complète de l'API")
    parser.add_argument("--report", required=True, type=Path, help="Fichier JSON à envoyer")
    args = parser.parse_args()

    parsed_url = urlparse(args.url)
    if parsed_url.scheme != "https" or not parsed_url.netloc:
        parser.error("--url doit être une URL HTTPS valide.")

    try:
        report_bytes = args.report.read_bytes()
    except OSError as error:
        print(f"Impossible de lire le rapport : {error}", file=sys.stderr)
        return 1

    token = getpass.getpass("Token Nester : ")
    if not token:
        print("Le token ne peut pas être vide.", file=sys.stderr)
        return 1

    request = Request(
        args.url,
        data=report_bytes,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-Report-SHA256": hashlib.sha256(report_bytes).hexdigest(),
        },
        method="POST",
    )

    try:
        with urlopen(request, timeout=10) as response:
            status = response.status
            response_body = response.read().decode("utf-8", errors="replace")
    except HTTPError as error:
        status = error.code
        response_body = error.read().decode("utf-8", errors="replace")
    except URLError as error:
        print(f"Échec de connexion au Nester : {error.reason}", file=sys.stderr)
        return 1
    except TimeoutError:
        print("Délai dépassé lors de la connexion au Nester.", file=sys.stderr)
        return 1

    print(f"HTTP {status}: {response_body}")
    if status in (201, 409):
        print("Rapport reçu (ou déjà présent) par le Nester.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
