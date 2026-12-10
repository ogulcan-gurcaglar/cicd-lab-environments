"""Read the npm and PyPI version identities declared by a build's CycloneDX output."""

import contextlib
import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath
from typing import Literal, Optional, TypedDict, Union
from urllib.parse import unquote

MAX_BYTES = 8 * 1024 * 1024
MAX_PACKAGES = 256


class MissingSbom(TypedDict):
    path: str
    status: Literal["absent"]


class ReadSbom(TypedDict):
    path: str
    status: Literal["read"]
    sha256: str
    file_change: Literal["created", "unchanged", "changed"]
    packages: list[str]
    total: int
    qualified_packages: list[str]
    qualified_total: int


def read_file(root: Path, relative: str) -> bytes:
    path = PurePosixPath(relative)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError("The SBOM must be a path inside the working directory")
    with contextlib.ExitStack() as stack:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        for part in path.parts[:-1]:
            directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            stack.callback(os.close, directory)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
                raise ValueError("Expected a regular CycloneDX JSON file of at most 8 MiB")
            data = stream.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES or os.fstat(fd).st_ctime_ns != before.st_ctime_ns:
                raise ValueError("SBOM changed while being read")
            return data


def read_if_present(root: Path, relative: str) -> Optional[bytes]:
    try:
        return read_file(root, relative)
    except FileNotFoundError:
        return None


def package_records(document: object) -> tuple[list[str], list[str]]:
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected CycloneDX JSON")
    components = document.get("components", [])
    if not isinstance(components, list):
        raise ValueError("Expected a CycloneDX components array")
    packages = set()
    qualified = set()
    stack = list(components)
    while stack:
        component = stack.pop()
        if not isinstance(component, dict) or not isinstance(component.get("components", []), list):
            raise ValueError("Invalid CycloneDX component")
        stack.extend(component.get("components", []))
        purl = component.get("purl", "")
        if not isinstance(purl, str):
            raise ValueError("Invalid CycloneDX package URL")
        core = purl.partition("#")[0].partition("?")[0]
        if core.startswith(("pkg:npm/", "pkg:pypi/")) and len(core) <= 512:
            name, separator, version = core.split("/", 1)[1].rpartition("@")
            if separator and name and version and all(s.isprintable() for s in (unquote(name), unquote(version))):
                target = qualified if "?" in purl.partition("#")[0] else packages
                target.add(core)
    return sorted(packages), sorted(qualified)


def report(root: Path, path: str, before: Optional[str]) -> Union[MissingSbom, ReadSbom]:
    data = read_if_present(root, path)
    if data is None:
        return {"status": "absent", "path": path}
    digest = hashlib.sha256(data).hexdigest()
    packages, qualified = package_records(json.loads(data))
    return {
        "status": "read",
        "path": path,
        "sha256": digest,
        "file_change": "created" if before is None else "unchanged" if before == digest else "changed",
        "packages": packages[:MAX_PACKAGES],
        "total": len(packages),
        "qualified_packages": qualified[:MAX_PACKAGES],
        "qualified_total": len(qualified),
    }
