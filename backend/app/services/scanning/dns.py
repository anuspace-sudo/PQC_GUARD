import asyncio
import ipaddress
import re

import dns.asyncresolver
import dns.exception
import dns.resolver

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

DNS_LOOKUP_TIMEOUT_SECONDS = 2.5
MAX_DNS_ADDRESSES = 8
DNS_RECORD_TYPES = ("A", "AAAA")
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_SPECIAL_USE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
        "::/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
    )
)


class DNSResolutionError(RuntimeError):
    pass


class NonPublicDNSAddressError(ValueError):
    pass


class DNSAnswerLimitError(ValueError):
    pass


def canonicalize_hostname(hostname: str) -> str:
    if not isinstance(hostname, str) or not hostname or len(hostname) > 253:
        raise ValueError("A canonical public DNS hostname is required")
    try:
        canonical = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("A canonical public DNS hostname is required") from exc
    try:
        ipaddress.ip_address(canonical)
    except ValueError:
        pass
    else:
        raise ValueError("A public DNS hostname is required, not an IP literal")
    labels = canonical.split(".")
    if (
        len(canonical) > 253
        or len(labels) < 2
        or any(not _DNS_LABEL.fullmatch(label) for label in labels)
        or canonical.endswith(".")
    ):
        raise ValueError("A canonical public DNS hostname is required")
    return canonical


def validate_public_address(value: str | IPAddress) -> IPAddress:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise NonPublicDNSAddressError("DNS returned an invalid IP address") from exc

    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped

    if not address.is_global or any(
        address.version == network.version and address in network
        for network in _SPECIAL_USE_NETWORKS
    ):
        raise NonPublicDNSAddressError(
            "Website domain resolves to a non-public or special-use address"
        )
    return address


class PublicDNSResolver:
    def __init__(
        self,
        resolver: dns.asyncresolver.Resolver | None = None,
        *,
        timeout_seconds: float = DNS_LOOKUP_TIMEOUT_SECONDS,
        max_addresses: int = MAX_DNS_ADDRESSES,
    ) -> None:
        if timeout_seconds <= 0 or max_addresses < 1:
            raise ValueError("DNS limits must be positive")
        self._resolver = resolver or dns.asyncresolver.Resolver(configure=True)
        self._resolver.nameservers = self._resolver.nameservers[:1]
        self._resolver.retry_servfail = False
        self._timeout_seconds = timeout_seconds
        self._max_addresses = max_addresses

    async def resolve(self, hostname: str) -> tuple[IPAddress, ...]:
        addresses: set[IPAddress] = set()
        answer_count = 0
        non_public_address_found = False

        for record_type in DNS_RECORD_TYPES:
            try:
                answer = await asyncio.wait_for(
                    self._resolver.resolve(
                        hostname,
                        record_type,
                        lifetime=self._timeout_seconds,
                        search=False,
                        raise_on_no_answer=False,
                    ),
                    timeout=self._timeout_seconds + 0.1,
                )
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except (
                asyncio.TimeoutError,
                dns.exception.DNSException,
                OSError,
            ) as exc:
                raise DNSResolutionError("DNS resolution did not complete") from exc

            if answer.rrset is None:
                continue
            for record in answer:
                answer_count += 1
                if answer_count > self._max_addresses:
                    raise DNSAnswerLimitError("DNS answer exceeds the address limit")
                try:
                    addresses.add(validate_public_address(record.address))
                except NonPublicDNSAddressError:
                    non_public_address_found = True

        if non_public_address_found:
            raise NonPublicDNSAddressError(
                "Website domain resolves to a non-public or special-use address"
            )
        if not addresses:
            raise DNSResolutionError("Hostname has no public A or AAAA records")
        return tuple(sorted(addresses, key=lambda address: (address.version, int(address))))
