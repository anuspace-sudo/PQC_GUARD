import io
import json
import zipfile

import pytest

from app.services.digital_twin.inputs import (
    TwinInputValidationError,
    parse_source_archive,
)


def _archive(entries: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, content in entries.items():
            archive.writestr(path, content)
    return output.getvalue()


def test_archive_parsing_records_only_declared_dependencies_and_file_digests() -> None:
    secret_marker = b"example-source-content-not-retained"
    content = _archive(
        {
            "package.json": json.dumps(
                {
                    "name": "sample-app",
                    "dependencies": {"cryptography": "^1.2.3"},
                }
            ).encode(),
            "src/app.py": secret_marker,
            "config/openssl.cnf": b"MinProtocol = TLSv1.2\n",
        }
    )

    parsed = parse_source_archive("project.zip", content)

    assert parsed.size_bytes == len(content)
    assert parsed.manifest_count == 1
    assert len(parsed.files) == 3
    assert [(item.name, item.version_constraint) for item in parsed.dependencies] == [
        ("cryptography", "^1.2.3")
    ]
    assert all(item.sha256 for item in parsed.files)
    assert secret_marker.decode() not in repr(parsed)


def test_requirements_manifest_keeps_version_constraints_without_installing() -> None:
    parsed = parse_source_archive(
        "requirements.zip",
        _archive({"requirements.txt": b"cryptography>=42,<51\n"}),
    )

    assert len(parsed.dependencies) == 1
    assert parsed.dependencies[0].name == "cryptography"
    assert parsed.dependencies[0].version_constraint == ">=42,<51"


@pytest.mark.parametrize(
    "filename",
    ("../project.zip", "C:\\project.zip", ".env.zip", "invalid.tar.gz"),
)
def test_archive_filename_must_be_a_safe_zip_basename(filename: str) -> None:
    with pytest.raises(TwinInputValidationError):
        parse_source_archive(filename, b"not a zip")


def test_archive_rejects_unsupported_dependency_urls() -> None:
    content = _archive(
        {
            "package.json": json.dumps(
                {
                    "name": "sample-app",
                    "dependencies": {
                        "private-package": "https://user:token@example.test/pkg"
                    },
                }
            ).encode()
        }
    )

    with pytest.raises(TwinInputValidationError):
        parse_source_archive("project.zip", content)
