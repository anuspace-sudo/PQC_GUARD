import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAX_DOMAIN_LENGTH = 253 - len("_pqcguard-verification") - 1
_NON_PUBLIC_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".intranet",
    ".lan",
    ".test",
    ".invalid",
    ".example",
    ".home.arpa",
)


class WebsiteUrlError(ValueError):
    pass


@dataclass(frozen=True)
class NormalizedWebsiteUrl:
    domain: str
    scheme: str


def normalize_website_url(value: str) -> NormalizedWebsiteUrl:
    candidate = value.strip()
    if not candidate or len(candidate) > 2048:
        raise WebsiteUrlError("Website URL is invalid")

    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise WebsiteUrlError("Website URL is invalid") from exc

    if (
        scheme not in {"http", "https"}
        or not parsed.netloc
        or hostname is None
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise WebsiteUrlError("Only public HTTP and HTTPS website URLs are accepted")

    expected_port = 80 if scheme == "http" else 443
    if port is not None and port != expected_port:
        raise WebsiteUrlError("Non-standard website ports are not accepted")

    if hostname.endswith(".."):
        raise WebsiteUrlError("Website hostname is invalid")
    if hostname.endswith("."):
        hostname = hostname[:-1]
    if not hostname or "%" in hostname:
        raise WebsiteUrlError("Website hostname is invalid")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise WebsiteUrlError("Website verification requires a public DNS name")

    try:
        domain = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise WebsiteUrlError("Website hostname is invalid") from exc

    labels = domain.split(".")
    if (
        len(domain) > _MAX_DOMAIN_LENGTH
        or len(labels) < 2
        or any(not _LABEL_PATTERN.fullmatch(label) for label in labels)
        or any(
            domain == suffix.lstrip(".") or domain.endswith(suffix)
            for suffix in _NON_PUBLIC_SUFFIXES
        )
    ):
        raise WebsiteUrlError("A fully qualified public domain is required")

    return NormalizedWebsiteUrl(domain=domain, scheme=scheme)
