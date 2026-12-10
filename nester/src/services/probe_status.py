from datetime import datetime, timedelta, timezone
from typing import Literal


ProbeStatus = Literal["connected", "disconnected"]
DEFAULT_COLLECTION_INTERVAL_MINUTES = 30


def get_probe_status(
    last_contact: str | None,
    *,
    now: datetime | None = None,
    collection_interval_minutes: int = DEFAULT_COLLECTION_INTERVAL_MINUTES,
) -> ProbeStatus:
    if collection_interval_minutes <= 0:
        raise ValueError("L'intervalle de collecte doit être positif.")
    if last_contact is None:
        return "disconnected"

    timestamp = datetime.fromisoformat(
        last_contact[:-1] + "+00:00" if last_contact.endswith("Z") else last_contact
    )
    if timestamp.utcoffset() is None:
        raise ValueError("Le dernier contact doit inclure un fuseau horaire.")

    current_time = now or datetime.now(timezone.utc)
    if current_time.utcoffset() is None:
        raise ValueError("La date de référence doit inclure un fuseau horaire.")

    elapsed = current_time.astimezone(timezone.utc) - timestamp.astimezone(timezone.utc)
    timeout = timedelta(minutes=2 * collection_interval_minutes)
    return "connected" if elapsed <= timeout else "disconnected"
