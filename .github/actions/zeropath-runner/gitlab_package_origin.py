"""Check a GitLab.com npm artifact against a verifier-owned release policy."""

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from release_origin import snapshot

ISSUER = "https://gitlab.com"
PREDICATES = {"https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"}
PACKAGE = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
MAX_BUNDLE = 4 * 1024 * 1024


VerificationStatus = Literal["verified", "unverified", "invalid_bundle", "unavailable", "timeout"]


def read_bundle(path: Path) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected a regular Sigstore bundle")
        data = stream.read(MAX_BUNDLE + 1)
    if len(data) > MAX_BUNDLE:
        raise ValueError("Sigstore bundle exceeds 4 MiB")
    return data


def verify(path: Path, work: Path, args: argparse.Namespace) -> VerificationStatus:
    try:
        from sigstore.errors import Error
        from sigstore.models import Bundle
        from sigstore.verify import policy
    except ImportError:
        return "unavailable"

    repo = ISSUER + "/" + args.repo
    identity = repo + "@" + args.ref
    try:
        bundle = Bundle.from_json(read_bundle(args.bundle))
        canonical = bundle.to_json()
        envelope = json.loads(canonical)
        if (
            envelope["mediaType"] != "application/vnd.dev.sigstore.bundle.v0.3+json"
            or "certificate" not in envelope["verificationMaterial"]
            or envelope["dsseEnvelope"]["payloadType"] != "application/vnd.in-toto+json"
            or len(envelope["dsseEnvelope"]["signatures"]) != 1
        ):
            return "invalid_bundle"
        policy.AllOf(
            [
                policy.Identity(identity=identity, issuer=ISSUER),
                policy.OIDCBuildSignerURI(repo + "/-/jobs/" + args.job),
                policy.OIDCSourceRepositoryURI(repo),
                policy.OIDCSourceRepositoryIdentifier(args.project_id),
                policy.OIDCSourceRepositoryDigest(args.commit),
                policy.OIDCSourceRepositoryRef(args.ref),
                policy.OIDCRunInvocationURI(repo + "/-/pipelines/" + args.pipeline),
                policy.OIDCRunnerEnvironment("gitlab-hosted"),
            ]
        ).verify(bundle.signing_certificate)
        statement = json.loads(base64.b64decode(envelope["dsseEnvelope"]["payload"], validate=True))
        predicate = statement["predicateType"]
        if predicate not in PREDICATES or statement["_type"] not in (
            "https://in-toto.io/Statement/v0.1",
            "https://in-toto.io/Statement/v1",
        ):
            return "unverified"
        digest = hashlib.sha512()
        with path.open("rb") as src:
            while block := src.read(1024 * 1024):
                digest.update(block)
        subject = "pkg:npm/" + quote(args.package, safe="/") + "@" + quote(args.version, safe="")
        if not any(
            isinstance(s, dict)
            and s.get("name") == subject
            and isinstance(s.get("digest"), dict)
            and s["digest"].get("sha512") == digest.hexdigest()
            for s in statement["subject"]
        ):
            return "unverified"
    except (Error, KeyError, TypeError, ValueError):
        return "unverified"

    saved = work / "attestation.sigstore.json"
    saved.write_text(canonical, encoding="utf-8")
    try:
        checked = subprocess.run(
            [
                "cosign",
                "verify-blob-attestation",
                "--bundle",
                str(saved),
                "--trusted-root",
                str(args.trusted_root),
                "--certificate-identity",
                identity,
                "--certificate-oidc-issuer",
                ISSUER,
                "--type",
                predicate,
                "--digest",
                digest.hexdigest(),
                "--digestAlg",
                "sha512",
            ],
            stdout=subprocess.DEVNULL,
            timeout=120,
        )
    except OSError:
        return "unavailable"
    except subprocess.TimeoutExpired:
        return "timeout"
    return "verified" if checked.returncode == 0 else "unverified"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    for field in (
        "repo",
        "project-id",
        "ref",
        "commit",
        "pipeline",
        "job",
        "package",
        "version",
    ):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--trusted-root", type=Path, required=True)
    parser.add_argument("--admit-to", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)+[A-Za-z0-9_-][A-Za-z0-9._-]*", args.repo):
        parser.error("Expected a GitLab namespace and project path")
    if not all(re.fullmatch(r"[1-9][0-9]*", v) for v in (args.project_id, args.pipeline, args.job)):
        parser.error("Expected numeric project, pipeline and job IDs")
    if (
        not re.fullmatch(r"[a-f0-9]{40}", args.commit)
        or not re.fullmatch(r"refs/(heads|tags)/.+", args.ref)
        or not args.ref.isprintable()
    ):
        parser.error("Expected a full commit and branch or tag ref")
    if not re.fullmatch(PACKAGE, args.package) or not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", args.version):
        parser.error("Expected an npm package name and exact version")
    if not args.artifact.name.isprintable() or args.artifact.name in ("", ".", ".."):
        parser.error("Expected a printable artifact filename")
    if args.admit_to and os.path.lexists(args.admit_to):
        parser.error("--admit-to requires a new destination")
    with tempfile.TemporaryDirectory(dir=args.admit_to.parent if args.admit_to else None) as directory:
        work = Path(directory)
        path = work / "artifact"
        digest = snapshot(args.artifact, path)
        status = verify(path, work, args)
        if status == "verified" and args.admit_to:
            path.chmod(0o400)
            os.link(path, args.admit_to)
    print(
        json.dumps(
            {
                "schema": "zeropath.gitlab-package-origin/v1",
                "file": args.artifact.name,
                "sha256": digest,
                "expected": {
                    "repo": args.repo,
                    "project_id": args.project_id,
                    "ref": args.ref,
                    "commit": args.commit,
                    "pipeline": args.pipeline,
                    "job": args.job,
                    "package": args.package,
                    "version": args.version,
                },
                "status": status,
            },
            separators=(",", ":"),
        )
    )
    return int(status != "verified")
