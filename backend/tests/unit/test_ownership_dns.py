from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services.ownership.dns import (
    DnsResolver,
    NonPublicDnsAddressError,
)


class _Answer(list):
    def __init__(self, records: list[object], *, has_rrset: bool = True) -> None:
        super().__init__(records)
        self.rrset = object() if has_rrset else None


@pytest.mark.asyncio
async def test_dns_resolver_accepts_only_public_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = DnsResolver()
    answers = [
        _Answer([SimpleNamespace(address="8.8.8.8")]),
        _Answer([], has_rrset=False),
    ]

    monkeypatch.setattr(
        resolver._resolver, "resolve", AsyncMock(side_effect=answers)
    )
    addresses = await resolver.resolve_public_addresses("example.org")

    assert [str(address) for address in addresses] == ["8.8.8.8"]


@pytest.mark.asyncio
async def test_dns_resolver_rejects_private_dns_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = DnsResolver()

    monkeypatch.setattr(
        resolver._resolver,
        "resolve",
        AsyncMock(return_value=_Answer([SimpleNamespace(address="10.10.0.2")])),
    )
    with pytest.raises(NonPublicDnsAddressError):
        await resolver.resolve_public_addresses("example.org")


@pytest.mark.asyncio
async def test_dns_txt_resolver_joins_record_chunks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = DnsResolver()
    answer = _Answer(
        [SimpleNamespace(strings=(b"pqcguard-verification=", b"token-value"))]
    )

    monkeypatch.setattr(
        resolver._resolver, "resolve", AsyncMock(return_value=answer)
    )
    values = await resolver.resolve_txt("_pqcguard-verification.example.org")

    assert values == ("pqcguard-verification=token-value",)
