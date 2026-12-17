import io
import zipfile

import pytest

from app.services.digital_twin.inputs import (
    MAX_ARCHIVE_BYTES,
    TwinInputValidationError,
    parse_source_archive,
)


def _archive(entries: list[tuple[str, bytes]]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, content in entries:
            archive.writestr(path, content)
    return output.getvalue()


@pytest.mark.parametrize(
    "path",
    (
        "../outside.py",
        "/absolute/path.py",
        "..\\outside.py",
        "C:/outside.py",
        ".env",
        "secrets/private.py",
        "keys/private.pem",
    ),
)
def test_archive_rejects_traversal_and_secret_paths(path: str) -> None:
    with pytest.raises(TwinInputValidationError):
        parse_source_archive("project.zip", _archive([(path, b"safe text")]))


def test_archive_rejects_symbolic_links() -> None:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        entry = zipfile.ZipInfo("src/link.py")
        entry.create_system = 3
        entry.external_attr = (0o120777 << 16) | 0xA000
        archive.writestr(entry, "target.py")

    with pytest.raises(TwinInputValidationError, match="symbolic link"):
        parse_source_archive("project.zip", output.getvalue())


def test_archive_rejects_excessive_compression_ratio() -> None:
    content = _archive([("src/large.py", b"A" * (512 * 1024))])

    with pytest.raises(TwinInputValidationError, match="compression ratio"):
        parse_source_archive("project.zip", content)


def test_archive_rejects_non_allowlisted_file_types_and_oversized_input() -> None:
    with pytest.raises(TwinInputValidationError, match="unsupported file type"):
        parse_source_archive("project.zip", _archive([("binary.exe", b"no")]))

    with pytest.raises(TwinInputValidationError, match="size"):
        parse_source_archive("project.zip", b"x" * (MAX_ARCHIVE_BYTES + 1))


def test_archive_rejects_duplicate_normalized_paths() -> None:
    content = _archive(
        [
            ("src/app.py", b"first"),
            ("src/APP.py", b"second"),
        ]
    )

    with pytest.raises(TwinInputValidationError, match="duplicate paths"):
        parse_source_archive("project.zip", content)
