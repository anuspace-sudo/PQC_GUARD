import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv6Address
from typing import Protocol
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.website import Website, WebsiteVerificationChallenge
from app.services.audit import record_audit_event
from app.services.ownership.dns import DnsResolver
from app.services.ownership.urls import NormalizedWebsiteUrl

CHALLENGE_TTL = timedelta(minutes=30)
MAX_CHALLENGE_ATTEMPTS = 5
TXT_RECORD_PREFIX = "pqcguard-verification="
TXT_RECORD_LABEL = "_pqcguard-verification"


class WebsiteNotFoundError(LookupError):
    pass


class WebsiteConflictError(RuntimeError):
    pass


class WebsiteChallengeNotPendingError(RuntimeError):
    pass


class WebsiteChallengeExpiredError(RuntimeError):
    pass


class WebsiteChallengeEncryptionError(RuntimeError):
    pass


class WebsiteNotVerifiedError(RuntimeError):
    pass


class DnsResolverProtocol(Protocol):
    async def resolve_public_addresses(
        self, domain: str
    ) -> tuple[IPv4Address | IPv6Address, ...]: ...

    async def resolve_txt(self, record_name: str) -> tuple[str, ...]: ...


@dataclass(frozen=True)
class VerificationOutcome:
    website: Website
    challenge: WebsiteVerificationChallenge
    verified: bool


def _encryption_key(settings: Settings) -> bytes:
    secret = settings.ownership_verification_key
    if secret is None:
        raise RuntimeError("Ownership verification encryption key is unavailable")
    return hashlib.sha256(
        b"pqc-guard-website-token-encryption-v1\x00"
        + secret.get_secret_value().encode("utf-8")
    ).digest()


def _associated_data(
    website_id: UUID, challenge_id: UUID, requester_id: UUID
) -> bytes:
    return f"{website_id.hex}:{challenge_id.hex}:{requester_id.hex}".encode("ascii")


def _encrypt_token(
    token: str,
    settings: Settings,
    website_id: UUID,
    challenge_id: UUID,
    requester_id: UUID,
) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_encryption_key(settings)).encrypt(
        nonce,
        token.encode("ascii"),
        _associated_data(website_id, challenge_id, requester_id),
    )
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def _decrypt_token(
    ciphertext: str,
    settings: Settings,
    website_id: UUID,
    challenge_id: UUID,
    requester_id: UUID,
) -> str:
    try:
        encrypted = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
        token = AESGCM(_encryption_key(settings)).decrypt(
            encrypted[:12],
            encrypted[12:],
            _associated_data(website_id, challenge_id, requester_id),
        )
        return token.decode("ascii")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise WebsiteChallengeEncryptionError(
            "Verification instructions cannot be decrypted; request a new challenge"
        ) from exc


def _challenge_purpose(website: Website, requester_id: UUID) -> str:
    if website.owner_user_id != requester_id:
        return "transfer"
    if website.verified_at is not None:
        return "reverification"
    return "initial"


def _new_challenge(
    website: Website,
    requester_id: UUID,
    scheme: str,
    purpose: str,
    settings: Settings,
    now: datetime,
) -> WebsiteVerificationChallenge:
    challenge_id = uuid4()
    token = secrets.token_urlsafe(32)
    return WebsiteVerificationChallenge(
        id=challenge_id,
        website_id=website.id,
        requested_by_user_id=requester_id,
        requested_scheme=scheme,
        purpose=purpose,
        token_digest=hashlib.sha256(token.encode("ascii")).hexdigest(),
        token_ciphertext=_encrypt_token(
            token, settings, website.id, challenge_id, requester_id
        ),
        status="pending",
        expires_at=now + CHALLENGE_TTL,
        attempts=0,
        is_current=True,
    )


def _record_event(
    session: AsyncSession,
    *,
    event_type: str,
    actor_user_id: UUID,
    website: Website,
    request_id: str | None,
    event_data: dict[str, str] | None = None,
    audit_target_user_id: UUID | None = None,
) -> None:
    record_audit_event(
        session,
        event_type=event_type,
        actor_kind="user",
        actor_user_id=actor_user_id,
        target_user_id=audit_target_user_id or website.owner_user_id,
        request_id=request_id,
        event_data={"domain": website.domain, **(event_data or {})},
    )


class WebsiteOwnershipService:
    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        dns_resolver: DnsResolverProtocol | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._dns = dns_resolver or DnsResolver()

    async def submit(
        self,
        requester_id: UUID,
        website_url: NormalizedWebsiteUrl,
        request_id: str | None,
    ) -> tuple[Website, WebsiteVerificationChallenge]:
        await self._dns.resolve_public_addresses(website_url.domain)
        now = datetime.now(timezone.utc)
        try:
            website = await self._session.scalar(
                select(Website)
                .where(Website.domain == website_url.domain)
                .with_for_update()
            )
            if website is None:
                website = Website(
                    owner_user_id=requester_id,
                    domain=website_url.domain,
                    scheme=website_url.scheme,
                )
                self._session.add(website)
                await self._session.flush()
            purpose = _challenge_purpose(website, requester_id)
            challenge = await self._replace_current_challenge(
                website, requester_id, website_url.scheme, purpose, now
            )
            _record_event(
                self._session,
                event_type="website.submission_requested",
                actor_user_id=requester_id,
                website=website,
                request_id=request_id,
                event_data={"purpose": purpose},
            )
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise WebsiteConflictError(
                "A website challenge could not be created"
            ) from exc
        return website, challenge

    async def resend(
        self,
        website_id: UUID,
        requester_id: UUID,
        request_id: str | None,
    ) -> tuple[Website, WebsiteVerificationChallenge]:
        website = await self._session.scalar(
            select(Website)
            .where(Website.id == website_id)
            .with_for_update()
        )
        if website is None:
            raise WebsiteNotFoundError
        current = await self._current_challenge(website.id, lock=True)
        if (
            website.owner_user_id != requester_id
            and (
                current is None
                or current.requested_by_user_id != requester_id
            )
        ):
            raise WebsiteNotFoundError

        await self._dns.resolve_public_addresses(website.domain)
        now = datetime.now(timezone.utc)
        purpose = _challenge_purpose(website, requester_id)
        challenge = await self._replace_current_challenge(
            website, requester_id, website.scheme, purpose, now
        )
        _record_event(
            self._session,
            event_type="website.verification_challenge_resent",
            actor_user_id=requester_id,
            website=website,
            request_id=request_id,
            event_data={"purpose": purpose},
        )
        await self._session.commit()
        return website, challenge

    async def get_instructions(
        self,
        website_id: UUID,
        requester_id: UUID,
        request_id: str | None = None,
    ) -> tuple[Website, WebsiteVerificationChallenge, str]:
        website = await self._session.scalar(
            select(Website).where(Website.id == website_id)
        )
        if website is None:
            raise WebsiteNotFoundError
        challenge = await self._current_challenge(website.id)
        if (
            challenge is None
            or challenge.requested_by_user_id != requester_id
        ):
            raise WebsiteNotFoundError

        now = datetime.now(timezone.utc)
        if challenge.status != "pending":
            raise WebsiteChallengeNotPendingError
        if challenge.expires_at <= now:
            challenge.status = "expired"
            challenge.token_ciphertext = None
            challenge.completed_at = now
            _record_event(
                self._session,
                event_type="website.verification_expired",
                actor_user_id=requester_id,
                website=website,
                request_id=None,
            )
            await self._session.commit()
            raise WebsiteChallengeExpiredError
        if challenge.token_ciphertext is None:
            raise WebsiteChallengeEncryptionError(
                "Verification instructions are unavailable; request a new challenge"
            )
        token = _decrypt_token(
            challenge.token_ciphertext,
            self._settings,
            website.id,
            challenge.id,
            requester_id,
        )
        _record_event(
            self._session,
            event_type="website.verification_instructions_accessed",
            actor_user_id=requester_id,
            website=website,
            request_id=request_id,
            event_data={"purpose": challenge.purpose},
        )
        await self._session.commit()
        return website, challenge, token

    async def get_status(
        self, website_id: UUID, requester_id: UUID
    ) -> tuple[Website, WebsiteVerificationChallenge | None, str]:
        website = await self._session.scalar(
            select(Website).where(Website.id == website_id)
        )
        if website is None:
            raise WebsiteNotFoundError
        challenge = await self._current_challenge(website.id)
        is_owner = website.owner_user_id == requester_id
        is_requester = (
            challenge is not None
            and challenge.requested_by_user_id == requester_id
        )
        if not is_owner and not is_requester:
            raise WebsiteNotFoundError
        if is_owner:
            status = "verified" if website.verified_at is not None else (
                challenge.status if challenge is not None else "pending"
            )
        else:
            status = challenge.status if challenge is not None else "pending"
        if (
            challenge is not None
            and challenge.status == "pending"
            and challenge.expires_at <= datetime.now(timezone.utc)
            and (not is_owner or website.verified_at is None)
        ):
            status = "expired"
        return website, challenge, status

    async def list_owned(
        self, requester_id: UUID
    ) -> list[tuple[Website, WebsiteVerificationChallenge | None]]:
        rows = await self._session.execute(
            select(Website, WebsiteVerificationChallenge)
            .outerjoin(
                WebsiteVerificationChallenge,
                (WebsiteVerificationChallenge.website_id == Website.id)
                & WebsiteVerificationChallenge.is_current.is_(True),
            )
            .where(Website.owner_user_id == requester_id)
            .order_by(Website.created_at.desc())
        )
        return list(rows.all())

    async def domain_for_resend(
        self, website_id: UUID, requester_id: UUID
    ) -> str:
        website = await self._session.scalar(
            select(Website).where(Website.id == website_id)
        )
        if website is None:
            raise WebsiteNotFoundError
        challenge = await self._current_challenge(website.id)
        if (
            website.owner_user_id != requester_id
            and (
                challenge is None
                or challenge.requested_by_user_id != requester_id
            )
        ):
            raise WebsiteNotFoundError
        return website.domain

    async def domain_for_verification(
        self, website_id: UUID, requester_id: UUID
    ) -> str:
        website = await self._session.scalar(
            select(Website).where(Website.id == website_id)
        )
        if website is None:
            raise WebsiteNotFoundError
        challenge = await self._current_challenge(website.id)
        if (
            challenge is None
            or challenge.requested_by_user_id != requester_id
        ):
            raise WebsiteNotFoundError
        return website.domain

    async def verify(
        self,
        website_id: UUID,
        requester_id: UUID,
        request_id: str | None,
    ) -> VerificationOutcome:
        website = await self._session.scalar(
            select(Website)
            .where(Website.id == website_id)
            .with_for_update()
        )
        if website is None:
            raise WebsiteNotFoundError
        challenge = await self._current_challenge(website.id, lock=True)
        if (
            challenge is None
            or challenge.requested_by_user_id != requester_id
        ):
            raise WebsiteNotFoundError
        if challenge.status != "pending":
            raise WebsiteChallengeNotPendingError

        now = datetime.now(timezone.utc)
        if challenge.expires_at <= now:
            self._expire_challenge(challenge, now)
            _record_event(
                self._session,
                event_type="website.verification_expired",
                actor_user_id=requester_id,
                website=website,
                request_id=request_id,
            )
            await self._session.commit()
            return VerificationOutcome(website, challenge, False)

        challenge_id = challenge.id
        domain = website.domain
        record_name = f"{TXT_RECORD_LABEL}.{domain}"
        token_digest = challenge.token_digest
        await self._session.commit()

        await self._dns.resolve_public_addresses(domain)
        txt_records = await self._dns.resolve_txt(record_name)
        token_matches = False
        for value in txt_records:
            if value.startswith(TXT_RECORD_PREFIX):
                supplied_token = value[len(TXT_RECORD_PREFIX) :]
                supplied_digest = hashlib.sha256(
                    supplied_token.encode("utf-8")
                ).hexdigest()
                token_matches = hmac.compare_digest(
                    supplied_digest, token_digest
                ) | token_matches

        website = await self._session.scalar(
            select(Website)
            .where(Website.id == website_id)
            .with_for_update()
        )
        challenge = await self._session.scalar(
            select(WebsiteVerificationChallenge)
            .where(
                WebsiteVerificationChallenge.id == challenge_id,
                WebsiteVerificationChallenge.website_id == website_id,
                WebsiteVerificationChallenge.is_current.is_(True),
            )
            .with_for_update()
        )
        if website is None or challenge is None:
            raise WebsiteChallengeNotPendingError
        if (
            challenge.requested_by_user_id != requester_id
            or challenge.status != "pending"
        ):
            raise WebsiteChallengeNotPendingError

        now = datetime.now(timezone.utc)
        if challenge.expires_at <= now:
            self._expire_challenge(challenge, now)
            _record_event(
                self._session,
                event_type="website.verification_expired",
                actor_user_id=requester_id,
                website=website,
                request_id=request_id,
            )
            await self._session.commit()
            return VerificationOutcome(website, challenge, False)

        if token_matches:
            previous_owner_id = website.owner_user_id
            website.owner_user_id = requester_id
            website.scheme = challenge.requested_scheme
            website.verified_at = now
            challenge.status = "verified"
            challenge.completed_at = now
            challenge.token_ciphertext = None
            event_type = (
                "website.ownership_transferred"
                if previous_owner_id != requester_id
                else "website.verification_succeeded"
            )
            _record_event(
                self._session,
                event_type=event_type,
                actor_user_id=requester_id,
                website=website,
                request_id=request_id,
                audit_target_user_id=previous_owner_id,
                event_data={
                    "attempts": str(challenge.attempts),
                    **(
                        {"previous_owner_id": str(previous_owner_id)}
                        if previous_owner_id != requester_id
                        else {}
                    ),
                },
            )
        else:
            challenge.attempts += 1
            if challenge.attempts >= MAX_CHALLENGE_ATTEMPTS:
                challenge.status = "failed"
                challenge.completed_at = now
                challenge.token_ciphertext = None
            _record_event(
                self._session,
                event_type="website.verification_failed",
                actor_user_id=requester_id,
                website=website,
                request_id=request_id,
                event_data={
                    "attempts": str(challenge.attempts),
                    "status": challenge.status,
                },
            )
        await self._session.commit()
        return VerificationOutcome(website, challenge, token_matches)

    async def get_verified_website(
        self, website_id: UUID, requester_id: UUID
    ) -> Website:
        website = await self._session.scalar(
            select(Website).where(
                Website.id == website_id,
                Website.owner_user_id == requester_id,
            )
        )
        if website is None:
            raise WebsiteNotFoundError
        if website.verified_at is None:
            raise WebsiteNotVerifiedError(
                "Website ownership must be verified before assessment"
            )
        return website

    async def _current_challenge(
        self, website_id: UUID, *, lock: bool = False
    ) -> WebsiteVerificationChallenge | None:
        statement = select(WebsiteVerificationChallenge).where(
            WebsiteVerificationChallenge.website_id == website_id,
            WebsiteVerificationChallenge.is_current.is_(True),
        )
        if lock:
            statement = statement.with_for_update()
        return await self._session.scalar(statement)

    async def _replace_current_challenge(
        self,
        website: Website,
        requester_id: UUID,
        scheme: str,
        purpose: str,
        now: datetime,
    ) -> WebsiteVerificationChallenge:
        previous = await self._current_challenge(website.id, lock=True)
        if previous is not None:
            if (
                previous.status == "pending"
                and previous.requested_by_user_id != requester_id
                and website.owner_user_id != requester_id
            ):
                raise WebsiteConflictError(
                    "Another ownership challenge is already pending"
                )
            previous.is_current = False
            if previous.status == "pending":
                previous.status = "expired"
                previous.completed_at = now
                previous.token_ciphertext = None

        challenge = _new_challenge(
            website,
            requester_id,
            scheme,
            purpose,
            self._settings,
            now,
        )
        self._session.add(challenge)
        await self._session.flush()
        return challenge

    @staticmethod
    def _expire_challenge(
        challenge: WebsiteVerificationChallenge, now: datetime
    ) -> None:
        challenge.status = "expired"
        challenge.completed_at = now
        challenge.token_ciphertext = None
