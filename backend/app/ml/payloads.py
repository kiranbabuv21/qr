import re
from urllib.parse import urlparse


_SERIES_URL = re.compile(
    r"^\s*\d+\s+(https?://\S+)\s*\nName: url, dtype: object\s*$",
    re.IGNORECASE,
)


def extract_http_url(payload: str) -> tuple[str | None, bool]:
    value = payload.strip()
    if re.match(r"^https?://", value, re.IGNORECASE):
        candidate = value
        truncated = False
    else:
        match = _SERIES_URL.fullmatch(value)
        if not match:
            return None, False
        candidate = match.group(1)
        truncated = candidate.endswith("...")
        if truncated:
            candidate = candidate[:-3]

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return None, truncated
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None, truncated
    return candidate, truncated
