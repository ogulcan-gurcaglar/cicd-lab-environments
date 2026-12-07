"""Verify the signing attempt and optional published release of one GitHub artifact."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Literal, Optional, TypedDict, Union

PROVENANCE = "https://slsa.dev/provenance/v1"
RELEASE = "https://in-toto.io/attestation/release/v0.2"
GITHUB = "https://github.com/"


FailureReason = Literal["unavailable", "timeout", "unsuccessful", "invalid_output"]


class Verified(TypedDict):
    status: Literal["verified"]


class Unverified(TypedDict):
    status: Literal["unverified"]


class CheckFailed(Unverified):
    check_error: FailureReason


class OtherAttempt(TypedDict):
    status: Literal["different_attempt"]
    observed: list[dict[str, str]]


OriginResult = Union[Verified, Unverified, CheckFailed, OtherAttempt]


def snapshot(source: Path, destination: Path) -> str:
    digest = hashlib.sha256()
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as src:
        before = os.fstat(src.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Expected a regular artifact file")
        with destination.open("xb") as out:
            while block := src.read(1024 * 1024):
                digest.update(block)
                out.write(block)
        after = os.fstat(src.fileno())
        if (before.st_ctime_ns, before.st_mtime_ns, before.st_size) != (
            after.st_ctime_ns,
            after.st_mtime_ns,
            after.st_size,
        ):
            raise ValueError("Artifact changed while taking its snapshot")
    return digest.hexdigest()


class VerificationError(Exception):
    def __init__(self, reason: FailureReason):
        super().__init__(reason)
        self.reason = reason


def verified_json(command: list[str]) -> object:
    env = {**os.environ, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1"}
    try:
        result = subprocess.run(["gh", *command], stdout=subprocess.PIPE, env=env, timeout=120)
    except OSError as error:
        raise VerificationError("unavailable") from error
    except subprocess.TimeoutExpired as error:
        raise VerificationError("timeout") from error
    if result.returncode:
        raise VerificationError("unsuccessful") from None
    try:
        return json.loads(result.stdout)
    except (ValueError, UnicodeDecodeError) as error:
        raise VerificationError("invalid_output") from error


def has_subject(statement: dict, digest: str, name: Optional[str] = None) -> bool:
    return any(
        s["digest"].get("sha256") == digest and (name is None or s.get("name") == name) for s in statement["subject"]
    )


def verify_origin(
    path: Path, digest: str, policy: Mapping[str, str], bundle: Optional[Path], root: Optional[Path]
) -> OriginResult:
    repo = policy["repository"]
    workflow = repo + "/" + policy["workflow"]
    command = [
        "attestation",
        "verify",
        str(path),
        "--repo",
        repo,
        "--signer-workflow",
        "github.com/" + workflow,
        "--source-ref",
        policy["ref"],
        "--source-digest",
        policy["commit"],
        "--deny-self-hosted-runners",
        "--predicate-type",
        PROVENANCE,
        "--format",
        "json",
    ]
    if bundle:
        command.extend(["--bundle", str(bundle)])
    if root:
        command.extend(["--custom-trusted-root", str(root)])
    try:
        results = verified_json(command)
    except VerificationError as error:
        return {"status": "unverified", "check_error": error.reason}
    if not isinstance(results, list):
        return {"status": "unverified", "check_error": "invalid_output"}
    attempts = set()
    repo_uri = re.escape(GITHUB) + "(?ai:" + re.escape(repo) + ")"
    signer = repo_uri + re.escape("/" + policy["workflow"] + "@" + policy["ref"])
    for row in results:
        verified = row["verificationResult"]
        cert = verified["signature"]["certificate"]
        statement = verified["statement"]
        if (
            not re.fullmatch(signer, cert.get("buildSignerURI", ""))
            or cert.get("buildSignerDigest") != policy["commit"]
            or statement["predicateType"] != PROVENANCE
            or not has_subject(statement, digest)
        ):
            continue
        prefix = repo_uri + "/actions/runs/"
        match = re.fullmatch(prefix + r"([1-9][0-9]*)/attempts/([1-9][0-9]*)", cert.get("runInvocationURI", ""))
        if match:
            attempts.add(match.groups())
    expected = (policy["run"], policy["attempt"])
    if expected in attempts:
        return {"status": "verified"}
    if attempts:
        return {"status": "different_attempt", "observed": [{"run": r, "attempt": a} for r, a in sorted(attempts)]}
    return {"status": "unverified"}


class ReleaseResult(TypedDict):
    repository: str
    tag: str
    status: Literal["verified", "unverified"]


class ReleaseCheckFailed(TypedDict):
    repository: str
    tag: str
    status: Literal["unverified"]
    check_error: FailureReason


def verify_release(path: Path, digest: str, repo: str, tag: str) -> Union[ReleaseResult, ReleaseCheckFailed]:
    try:
        output = verified_json(
            ["release", "verify-asset", "--repo", "github.com/" + repo, "--format", "json", "--", tag, str(path)]
        )
    except VerificationError as error:
        return {"repository": repo, "tag": tag, "status": "unverified", "check_error": error.reason}
    if not isinstance(output, dict):
        return {"repository": repo, "tag": tag, "status": "unverified", "check_error": "invalid_output"}
    matched = False
    if output:
        statement = output["verificationResult"]["statement"]
        matched = (
            statement["predicateType"] == RELEASE
            and statement["predicate"].get("repository", "").lower() == repo.lower()
            and statement["predicate"].get("tag") == tag
            and has_subject(statement, digest, path.name)
        )
    return {"repository": repo, "tag": tag, "status": "verified" if matched else "unverified"}


def repository(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", value) or value.split("/")[1] in (".", ".."):
        raise argparse.ArgumentTypeError("Expected a GitHub owner/repository")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--repo", type=repository, required=True)
    parser.add_argument(
        "--workflow", required=True, help="Expected .github/workflows/... workflow in the source repository"
    )
    parser.add_argument("--ref", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--bundle", type=Path, help="Saved artifact attestation bundle or JSONL")
    parser.add_argument(
        "--trusted-root", type=Path, help="Verifier-controlled Sigstore roots for offline use with --bundle"
    )
    parser.add_argument("--release-repo", type=repository)
    parser.add_argument("--tag", help="Also require membership in this published release")
    parser.add_argument("--admit-to", type=Path, help="Create a new read-only copy of the verified bytes at this path")
    args = parser.parse_args()
    if not args.artifact.name.isprintable() or not args.artifact.name:
        parser.error("Expected a printable artifact filename")
    if not args.workflow.isprintable() or not re.fullmatch(r"\.github/workflows/[^/\\]+\.ya?ml", args.workflow):
        parser.error("Expected a workflow under .github/workflows/")
    if not re.fullmatch(r"refs/(heads|tags)/.+", args.ref) or not args.ref.isprintable():
        parser.error("Expected a full branch or tag ref")
    if not re.fullmatch(r"[a-f0-9]{40}", args.commit):
        parser.error("Expected a full lowercase source commit")
    if not all(re.fullmatch(r"[1-9][0-9]*", n) for n in (args.run, args.attempt)):
        parser.error("Expected positive run and attempt numbers")
    if (args.release_repo and not args.tag) or (
        args.tag is not None and (args.tag in ("", ".", "..") or not args.tag.isprintable())
    ):
        parser.error("Supply a nonempty release tag with --release-repo")
    if args.trusted_root and not args.bundle:
        parser.error("Supply --bundle with --trusted-root")
    policy = dict(
        repository=args.repo,
        workflow=args.workflow,
        ref=args.ref,
        commit=args.commit,
        run=args.run,
        attempt=args.attempt,
    )
    if args.admit_to and os.path.lexists(args.admit_to):
        parser.error("--admit-to requires a new destination")
    with tempfile.TemporaryDirectory(dir=args.admit_to.parent if args.admit_to else None) as directory:
        path = Path(directory) / args.artifact.name
        digest = snapshot(args.artifact, path)
        origin = verify_origin(path, digest, policy, args.bundle, args.trusted_root)
        release = verify_release(path, digest, args.release_repo or args.repo, args.tag) if args.tag else None
        passed = origin["status"] == "verified" and (release is None or release["status"] == "verified")
        if passed and args.admit_to:
            path.chmod(0o400)
            os.link(path, args.admit_to)
    receipt = dict(
        schema="zeropath.release-origin/v1",
        file=args.artifact.name,
        sha256=digest,
        expected=policy,
        origin=origin,
        release=release,
    )
    print(json.dumps(receipt, separators=(",", ":"), allow_nan=False))
    return int(not passed)


if __name__ == "__main__":
    sys.exit(main())
