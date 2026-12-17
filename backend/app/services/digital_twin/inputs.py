import hashlib
import io
import json
import re
import stat
import tomllib
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

MAX_ARCHIVE_BYTES = 10 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 256
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_ENTRY_BYTES = 2 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100

_SOURCE_SUFFIXES = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".php",
    ".py",
    ".rb",
    ".rs",
    ".swift",
    ".ts",
    ".tsx",
}
_CONFIG_SUFFIXES = {
    ".cfg",
    ".cnf",
    ".conf",
    ".json",
    ".lock",
    ".properties",
    ".toml",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}
_MANIFESTS = {
    "cargo.toml": "cargo",
    "package.json": "npm",
    "pyproject.toml": "python",
    "requirements.txt": "python",
}
_SENSITIVE_PATH_PARTS = {
    ".aws",
    ".env",
    ".ssh",
    "credentials",
    "secrets",
}
_SENSITIVE_SUFFIXES = {
    ".der",
    ".jks",
    ".key",
    ".keystore",
    ".pem",
    ".p12",
    ".pfx",
    ".p8",
}


class TwinInputValidationError(ValueError):
    pass


@dataclass(frozen=True)
class SourceFile:
    path: str
    size_bytes: int
    sha256: str
    component_type: str


@dataclass(frozen=True)
class DependencyDeclaration:
    ecosystem: str
    name: str
    version_constraint: str | None
    manifest_path: str
    project_name: str | None


@dataclass(frozen=True)
class ParsedSourceArchive:
    filename: str
    content_sha256: str
    size_bytes: int
    files: tuple[SourceFile, ...]
    dependencies: tuple[DependencyDeclaration, ...]
    manifest_count: int


def validate_archive_filename(filename: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,123}\.zip", filename, re.I):
        raise TwinInputValidationError("Unsupported archive filename")
    return filename


def parse_source_archive(
    filename: str,
    content: bytes,
) -> ParsedSourceArchive:
    safe_filename = validate_archive_filename(filename)
    if not content or len(content) > MAX_ARCHIVE_BYTES:
        raise TwinInputValidationError("Archive size is outside the allowed limit")

    content_sha256 = hashlib.sha256(content).hexdigest()
    files: list[SourceFile] = []
    dependencies: list[DependencyDeclaration] = []
    seen_paths: set[str] = set()
    manifest_count = 0
    total_uncompressed_bytes = 0

    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                raise TwinInputValidationError("Archive contains too many entries")

            for entry in entries:
                normalized_path = _validate_entry(entry)
                if entry.is_dir():
                    continue
                folded_path = normalized_path.casefold()
                if folded_path in seen_paths:
                    raise TwinInputValidationError("Archive contains duplicate paths")
                seen_paths.add(folded_path)

                if entry.file_size > MAX_ARCHIVE_ENTRY_BYTES:
                    raise TwinInputValidationError("Archive entry exceeds the size limit")
                total_uncompressed_bytes += entry.file_size
                if total_uncompressed_bytes > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    raise TwinInputValidationError(
                        "Archive expanded size exceeds the allowed limit"
                    )
                if entry.file_size and (
                    entry.file_size / max(entry.compress_size, 1)
                    > MAX_COMPRESSION_RATIO
                ):
                    raise TwinInputValidationError(
                        "Archive compression ratio exceeds the allowed limit"
                    )
                if entry.compress_type not in {
                    zipfile.ZIP_STORED,
                    zipfile.ZIP_DEFLATED,
                }:
                    raise TwinInputValidationError(
                        "Archive uses an unsupported compression method"
                    )

                basename = PurePosixPath(normalized_path).name.lower()
                suffix = PurePosixPath(normalized_path).suffix.lower()
                manifest_ecosystem = _MANIFESTS.get(basename)
                component_type = _component_type(basename, suffix)
                if component_type is None:
                    raise TwinInputValidationError(
                        "Archive contains an unsupported file type"
                    )

                entry_bytes = _read_entry(archive, entry)
                entry_sha256 = hashlib.sha256(entry_bytes).hexdigest()
                files.append(
                    SourceFile(
                        path=normalized_path,
                        size_bytes=len(entry_bytes),
                        sha256=entry_sha256,
                        component_type=component_type,
                    )
                )
                if manifest_ecosystem is not None:
                    manifest_count += 1
                    dependencies.extend(
                        _parse_manifest(
                            normalized_path,
                            manifest_ecosystem,
                            entry_bytes,
                        )
                    )
    except TwinInputValidationError:
        raise
    except (
        OSError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
        zipfile.BadZipFile,
        tomllib.TOMLDecodeError,
    ) as exc:
        raise TwinInputValidationError("Archive is invalid or malformed") from exc

    if not files:
        raise TwinInputValidationError("Archive contains no supported files")

    return ParsedSourceArchive(
        filename=safe_filename,
        content_sha256=content_sha256,
        size_bytes=len(content),
        files=tuple(files),
        dependencies=tuple(dependencies),
        manifest_count=manifest_count,
    )


def _validate_entry(entry: zipfile.ZipInfo) -> str:
    raw_path = entry.filename
    if (
        not raw_path
        or "\x00" in raw_path
        or "\\" in raw_path
        or len(raw_path) > 512
        or raw_path.startswith("/")
        or ":" in raw_path
    ):
        raise TwinInputValidationError("Archive contains an unsafe path")

    path_value = raw_path[:-1] if entry.is_dir() and raw_path.endswith("/") else raw_path
    parts = path_value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise TwinInputValidationError("Archive contains an unsafe path")
    normalized = str(PurePosixPath(path_value))
    if normalized != path_value:
        raise TwinInputValidationError("Archive contains a non-canonical path")

    path_parts = {part.lower() for part in parts}
    basename = parts[-1].lower()
    suffix = PurePosixPath(basename).suffix
    if (
        path_parts & _SENSITIVE_PATH_PARTS
        or basename.startswith(".env")
        or any(part in basename for part in ("secret", "credential"))
        or suffix in _SENSITIVE_SUFFIXES
    ):
        raise TwinInputValidationError("Archive contains a disallowed sensitive file")

    mode = (entry.external_attr >> 16) & 0xFFFF
    if stat.S_ISLNK(mode):
        raise TwinInputValidationError("Archive contains a symbolic link")
    file_type = stat.S_IFMT(mode)
    if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
        raise TwinInputValidationError("Archive contains a special file")
    if entry.flag_bits & 0x1:
        raise TwinInputValidationError("Encrypted archive entries are unsupported")
    return normalized


def _component_type(basename: str, suffix: str) -> str | None:
    if basename in _MANIFESTS:
        return "project"
    if suffix in _SOURCE_SUFFIXES:
        return "source_file"
    if suffix in _CONFIG_SUFFIXES:
        return "configuration"
    return None


def _read_entry(archive: zipfile.ZipFile, entry: zipfile.ZipInfo) -> bytes:
    result = bytearray()
    with archive.open(entry) as source:
        while chunk := source.read(64 * 1024):
            result.extend(chunk)
            if len(result) > MAX_ARCHIVE_ENTRY_BYTES:
                raise TwinInputValidationError(
                    "Archive entry exceeds the size limit"
                )
    return bytes(result)


def _parse_manifest(
    path: str,
    ecosystem: str,
    raw_content: bytes,
) -> list[DependencyDeclaration]:
    content = raw_content.decode("utf-8")
    basename = PurePosixPath(path).name.lower()
    if basename == "package.json":
        manifest = _json_object(content)
        project_name = _optional_name(manifest.get("name"))
        dependencies: list[DependencyDeclaration] = []
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            section_value = manifest.get(section, {})
            if not isinstance(section_value, dict):
                raise TwinInputValidationError(
                    "Package manifest has an invalid dependency section"
                )
            for name, version in section_value.items():
                dependencies.append(
                    _dependency(path, ecosystem, name, version, project_name)
                )
        return dependencies

    if basename == "requirements.txt":
        return [
            _python_dependency(path, line, None)
            for line in content.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]

    manifest = tomllib.loads(content)
    if basename == "pyproject.toml":
        project = manifest.get("project", {})
        if not isinstance(project, dict):
            raise TwinInputValidationError("Python manifest is invalid")
        project_name = _optional_name(project.get("name"))
        dependencies_value = project.get("dependencies", [])
        if not isinstance(dependencies_value, list):
            raise TwinInputValidationError("Python manifest is invalid")
        dependency_values = list(dependencies_value)
        optional = project.get("optional-dependencies", {})
        if not isinstance(optional, dict):
            raise TwinInputValidationError("Python manifest is invalid")
        for group in optional.values():
            if not isinstance(group, list):
                raise TwinInputValidationError("Python manifest is invalid")
            dependency_values.extend(group)
        return [
            _python_dependency(path, value, project_name)
            for value in dependency_values
        ]

    if basename == "cargo.toml":
        package = manifest.get("package", {})
        project_name = (
            _optional_name(package.get("name"))
            if isinstance(package, dict)
            else None
        )
        dependencies = []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            section_value = manifest.get(section, {})
            if not isinstance(section_value, dict):
                raise TwinInputValidationError("Cargo manifest is invalid")
            for name, value in section_value.items():
                if isinstance(value, dict):
                    if set(value) - {"version", "features", "optional", "default-features"}:
                        raise TwinInputValidationError(
                            "Cargo dependency source is unsupported"
                        )
                    version = value.get("version")
                else:
                    version = value
                dependencies.append(
                    _dependency(path, ecosystem, name, version, project_name)
                )
        return dependencies

    return []


def _json_object(content: str) -> dict[str, Any]:
    value = json.loads(content)
    if not isinstance(value, dict):
        raise TwinInputValidationError("Package manifest must be a JSON object")
    return value


def _optional_name(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 200:
        raise TwinInputValidationError("Manifest project name is invalid")
    return value.strip()


def _dependency(
    path: str,
    ecosystem: str,
    name: object,
    version: object,
    project_name: str | None,
) -> DependencyDeclaration:
    if (
        not isinstance(name, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name)
        or not isinstance(version, str)
        or len(version) > 128
        or not version.strip()
        or not re.fullmatch(r"[A-Za-z0-9*^~<>=|.+_-]{1,128}", version.strip())
        or re.search(r"://|^(?:git\+|file:|workspace:|link:|\.{1,2}/|/)", version)
    ):
        raise TwinInputValidationError(
            "Manifest contains an unsupported dependency declaration"
        )
    return DependencyDeclaration(
        ecosystem=ecosystem,
        name=name,
        version_constraint=version.strip(),
        manifest_path=path,
        project_name=project_name,
    )


def _python_dependency(
    path: str,
    value: object,
    project_name: str | None,
) -> DependencyDeclaration:
    if not isinstance(value, str):
        raise TwinInputValidationError("Python dependency declaration is invalid")
    line = value.split("#", 1)[0].strip()
    match = re.fullmatch(
        r"([A-Za-z0-9][A-Za-z0-9._-]{0,199})"
        r"(?:\[[A-Za-z0-9._,-]{1,128}\])?"
        r"\s*([<>=!~][A-Za-z0-9.*+,!<>=~_-]{0,127})?",
        line,
    )
    if match is None or "@" in line or "://" in line:
        raise TwinInputValidationError(
            "Python dependency declaration is unsupported"
        )
    constraint = (match.group(2) or "").strip() or None
    return DependencyDeclaration(
        ecosystem="python",
        name=match.group(1),
        version_constraint=constraint,
        manifest_path=path,
        project_name=project_name,
    )
