import ipaddress

import dns.asyncresolver
import dns.exception
import dns.resolver


class DnsResolutionError(RuntimeError):
    pass


class NonPublicDnsAddressError(ValueError):
    pass


class DnsResolver:
    def __init__(self) -> None:
        self._resolver = dns.asyncresolver.Resolver(configure=True)

    async def resolve_public_addresses(
        self, domain: str
    ) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
        addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for record_type in ("A", "AAAA"):
            try:
                answer = await self._resolver.resolve(
                    domain,
                    record_type,
                    lifetime=3,
                    search=False,
                    raise_on_no_answer=False,
                )
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except (dns.exception.Timeout, dns.resolver.NoNameservers, OSError) as exc:
                raise DnsResolutionError("DNS resolution is unavailable") from exc

            if answer.rrset is None:
                continue
            for record in answer:
                address = ipaddress.ip_address(record.address)
                if not address.is_global:
                    raise NonPublicDnsAddressError(
                        "Website domain resolves to a non-public address"
                    )
                addresses.append(address)

        if not addresses:
            raise DnsResolutionError(
                "Website domain does not resolve to a public address"
            )
        return tuple(addresses)

    async def resolve_txt(self, record_name: str) -> tuple[str, ...]:
        try:
            answer = await self._resolver.resolve(
                record_name,
                "TXT",
                lifetime=3,
                search=False,
                raise_on_no_answer=False,
            )
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return ()
        except (dns.exception.Timeout, dns.resolver.NoNameservers, OSError) as exc:
            raise DnsResolutionError("DNS verification lookup is unavailable") from exc

        if answer.rrset is None:
            return ()
        values: list[str] = []
        for record in answer:
            try:
                values.append(b"".join(record.strings).decode("utf-8"))
            except UnicodeDecodeError:
                continue
        return tuple(values)
