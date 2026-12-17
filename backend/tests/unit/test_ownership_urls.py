import pytest

from app.services.ownership.urls import WebsiteUrlError, normalize_website_url


def test_normalize_website_url_to_ascii_domain_and_origin_scheme() -> None:
    normalized = normalize_website_url(
        "HTTPS://BÜCHER.example.org:443/shop?campaign=ignored#section"
    )

    assert normalized.domain == "xn--bcher-kva.example.org"
    assert normalized.scheme == "https"


@pytest.mark.parametrize(
    "url",
    [
        "example.org",
        "ftp://example.org",
        "http://user:password@example.org",
        "http://example.org:8080",
        "http://localhost",
        "http://service.internal",
        "http://127.0.0.1",
        "http://10.0.0.1",
        "http://[::1]",
        "http://192.168.1.1",
        "http://example..org",
        "http://example.org..",
        "http://-invalid.example.org",
    ],
)
def test_reject_unsafe_or_invalid_website_urls(url: str) -> None:
    with pytest.raises(WebsiteUrlError):
        normalize_website_url(url)


def test_reject_oversized_website_url() -> None:
    too_long_domain = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 40])
    with pytest.raises(WebsiteUrlError):
        normalize_website_url(f"https://{too_long_domain}")
