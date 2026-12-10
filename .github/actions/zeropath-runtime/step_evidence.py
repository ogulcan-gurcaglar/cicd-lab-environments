"""Record Git-tracked input changes and redacted output findings for a single CI command."""

import argparse
import contextlib
import hashlib
import json
import os
import re
import selectors
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from re import Pattern
from typing import BinaryIO, Literal, Optional, TypedDict, Union

MAX_LINE = 64 * 1024
MAX_FINDINGS = 1000
MAX_CHANGES = 256
TOKEN = re.compile(rb"ghs_[0-9]+_[A-Za-z0-9._-]{36,}|(?:github_pat_|gh[pousr]_)[A-Za-z0-9_]{36,}")
MASK = b"[REDACTED]"


class FileDigest(TypedDict):
    kind: Literal["file"]
    executable: bool
    sha256: str


class LinkDigest(TypedDict):
    kind: Literal["symlink"]
    sha256: str


class OtherFile(TypedDict):
    kind: Literal["other"]


FileState = Optional[Union[FileDigest, LinkDigest, OtherFile]]
OutputRules = list[tuple[str, Pattern[bytes]]]


class Change(TypedDict):
    path: str
    before: FileState
    after: FileState


class OutputFinding(TypedDict):
    stream: str
    line: int
    rule: str


class OutputEvidence(TypedDict):
    findings: list[OutputFinding]
    total: int
    oversized_lines: int


class StepReceipt(TypedDict):
    schema: Literal["zeropath.step-evidence/v1"]
    step: str
    commit: str
    exit_code: int
    tracked_paths: int
    excluded_submodules: int
    changes: list[Change]
    total_changes: int
    job_output: OutputEvidence


def git(directory: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", directory, *args])


def tracked_paths(root: Path, commit: str) -> tuple[list[str], int]:
    paths = []
    submodules = 0
    for row in git(root, "ls-tree", "-rz", "--full-tree", commit).split(b"\0"):
        if row:
            metadata, raw = row.split(b"\t", 1)
            mode, kind, _ = metadata.split(b" ")
            if kind == b"blob":
                paths.append(os.fsdecode(raw))
            elif mode == b"160000":
                submodules += 1
            else:
                raise ValueError("Unexpected Git tree entry")
    return paths, submodules


def file_state(root_fd: int, path: str) -> FileState:
    components = path.split("/")
    if any(c in {"", ".", ".."} for c in components):
        raise ValueError("Invalid Git tree path")
    with contextlib.ExitStack() as close:
        parent = root_fd
        try:
            for part in components[:-1]:
                parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                close.callback(os.close, parent)
            name = components[-1]
            original = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if stat.S_ISLNK(original.st_mode):
            target = os.readlink(os.fsencode(name), dir_fd=parent)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not os.path.samestat(original, named) or original.st_ctime_ns != named.st_ctime_ns:
                raise OSError("Tracked symlink changed while taking its snapshot")
            return {"kind": "symlink", "sha256": hashlib.sha256(target).hexdigest()}
        if not stat.S_ISREG(original.st_mode):
            return {"kind": "other"}
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or not os.path.samestat(original, before):
                raise OSError("Tracked file was replaced while taking its snapshot")
            digest = hashlib.sha256()
            while chunk := stream.read(256 * 1024):
                digest.update(chunk)
            after = os.fstat(fd)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if before.st_ctime_ns != after.st_ctime_ns or not os.path.samestat(after, named):
                raise OSError("Tracked file changed while taking its snapshot")
            return {"kind": "file", "executable": bool(after.st_mode & 0o111), "sha256": digest.hexdigest()}


def output_rules(names: Iterable[str]) -> OutputRules:
    rules = [("github-token", TOKEN)]
    for name in dict.fromkeys(names):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ValueError("--mask-env needs an environment variable name")
        value = os.environb.get(os.fsencode(name))
        if value is None:
            raise ValueError(f"--mask-env variable {name} is unset")
        if not value or b"\n" in value or b"\r" in value:
            raise ValueError(f"--mask-env variable {name} must have a nonempty single-line value")
        rules.append(("configured-secret", re.compile(re.escape(value))))
    return rules


class JobOutput:
    def __init__(self, rules: OutputRules):
        self.rules = rules
        self.findings: list[OutputFinding] = []
        self.total = 0
        self.oversized = 0

    def redact(self, line: bytes, stream: str, number: int) -> bytes:
        matches = []
        reported = set()
        for rule, pattern in self.rules:
            found = False
            for match in pattern.finditer(line):
                matches.append(match.span())
                found = True
            if found and rule not in reported:
                reported.add(rule)
                self.total += 1
                if len(self.findings) < MAX_FINDINGS:
                    self.findings.append({"stream": stream, "line": number, "rule": rule})
        if not matches:
            return line
        out = bytearray()
        end = 0
        for start, stop in sorted(matches):
            if stop <= end:
                continue
            if start >= end:
                out.extend(line[end:start])
                out.extend(MASK)
            end = stop
        out.extend(line[end:])
        return bytes(out)

    def result(self) -> OutputEvidence:
        return {"findings": self.findings, "total": self.total, "oversized_lines": self.oversized}


class OutputStream:
    def __init__(self, name: str, destination: BinaryIO, monitor: JobOutput):
        self.name = name
        self.destination = destination
        self.monitor = monitor
        self.pending = bytearray()
        self.discard = False
        self.number = 1

    def receive(self, chunk: bytes) -> None:
        parts = chunk.split(b"\n")
        for i, part in enumerate(parts):
            if not self.discard:
                if len(self.pending) + len(part) <= MAX_LINE:
                    self.pending.extend(part)
                else:
                    self.pending.clear()
                    self.discard = True
            if i < len(parts) - 1:
                self.emit(b"\n")

    def emit(self, terminator: bytes) -> None:
        if self.discard:
            self.monitor.oversized += 1
            line = b"[line withheld: exceeds inspection limit]"
        else:
            line = self.monitor.redact(bytes(self.pending), self.name, self.number)
        self.destination.write(line + terminator)
        self.destination.flush()
        self.pending.clear()
        self.discard = False
        self.number += 1


def run_command(command: Sequence[str], cwd: Path, monitor: JobOutput, stdout: BinaryIO, stderr: BinaryIO) -> int:
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            with selectors.DefaultSelector() as selector:
                for pipe, name, out in [(child.stdout, "stdout", stdout), (child.stderr, "stderr", stderr)]:
                    assert pipe is not None
                    selector.register(pipe, selectors.EVENT_READ, OutputStream(name, out, monitor))
                while selector.get_map():
                    for key, _ in selector.select():
                        data = os.read(key.fd, 32 * 1024)
                        stream = key.data
                        if data:
                            stream.receive(data)
                        else:
                            selector.unregister(key.fileobj)
                            if stream.pending or stream.discard:
                                stream.emit(b"")
            return child.wait()
        finally:
            if child.poll() is None:
                child.kill()


def collect(
    cwd: Path, command: Sequence[str], label: str, rules: OutputRules, stdout: BinaryIO, stderr: BinaryIO
) -> StepReceipt:
    root = Path(os.fsdecode(git(cwd, "rev-parse", "--show-toplevel").removesuffix(b"\n")))
    commit = git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    paths, submodules = tracked_paths(root, commit)
    monitor = JobOutput(rules)
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = {p: file_state(root_fd, p) for p in paths}
        status = run_command(command, cwd, monitor, stdout, stderr)
        if not os.path.samestat(os.fstat(root_fd), root.stat()):
            raise OSError("Checkout root was replaced")
        changes: list[Change] = []
        total_changes = 0
        for path, old in before.items():
            current = file_state(root_fd, path)
            if old != current:
                total_changes += 1
                if len(changes) < MAX_CHANGES:
                    changes.append({"path": path, "before": old, "after": current})
    finally:
        os.close(root_fd)
    return {
        "schema": "zeropath.step-evidence/v1",
        "step": label,
        "commit": commit,
        "exit_code": status if status >= 0 else 128 - status,
        "tracked_paths": len(paths),
        "excluded_submodules": submodules,
        "changes": changes,
        "total_changes": total_changes,
        "job_output": monitor.result(),
    }


def provider_attempt(env: Mapping[str, str]) -> Optional[dict[str, str]]:
    if env.get("GITHUB_ACTIONS") == "true":
        fields = {
            "provider": "github",
            "repository": env.get("GITHUB_REPOSITORY"),
            "run": env.get("GITHUB_RUN_ID"),
            "attempt": env.get("GITHUB_RUN_ATTEMPT"),
            "job": env.get("GITHUB_JOB"),
        }
        ids = ("run", "attempt")
        if check_run := env.get("ZP_GITHUB_CHECK_RUN_ID"):
            fields["job_id"] = check_run
            ids += ("job_id",)
    elif env.get("GITLAB_CI") == "true":
        fields = {
            "provider": "gitlab",
            "repository": env.get("CI_PROJECT_PATH"),
            "run": env.get("CI_PIPELINE_ID"),
            "job_id": env.get("CI_JOB_ID"),
            "job": env.get("CI_JOB_NAME"),
        }
        ids = ("run", "job_id")
    else:
        return None
    values = {k: v for k, v in fields.items() if isinstance(v, str) and 0 < len(v) <= 512 and v.isprintable()}
    if len(values) != len(fields) or not all(re.fullmatch(r"[1-9][0-9]{0,30}", values[k]) for k in ids):
        return {"provider": values["provider"], "status": "unavailable"}
    return values


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--step", required=True)
    parser.add_argument("--output", type=Path, required=True, help="New JSON file outside the checkout")
    parser.add_argument("--mask-env", action="append", default=[], metavar="NAME")
    parser.add_argument("--sbom", help="Relative path to the build command’s CycloneDX JSON output")
    parser.add_argument("--network-interface", help="Dedicated job interface for DNS and TCP SYN observations")
    parser.add_argument("--dns-baseline", type=Path, help="Reviewed DNS names, one per line")
    parser.add_argument("--dns-baseline-sha256", help="Expected SHA-256 of the reviewed DNS baseline file")
    parser.add_argument("--command-json", help="Command as a JSON array of strings")
    parser.add_argument("--allow-tcp-ports", help="Restrict new TCP connections to these ports, or 'none'")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if args.command_json is not None:
        if command:
            parser.error("Choose one command input")
        try:
            command = json.loads(args.command_json)
        except ValueError:
            parser.error("Invalid JSON command")
        if not isinstance(command, list) or not all(isinstance(s, str) and "\0" not in s for s in command):
            parser.error("Expected a JSON array of command arguments")
    if not command or not command[0] or not args.step.strip():
        parser.error("Supply a step name and a command after --")
    cwd = Path.cwd()
    output = args.output.absolute()
    root = Path(os.fsdecode(git(cwd, "rev-parse", "--show-toplevel").removesuffix(b"\n"))).resolve()
    if output.resolve().is_relative_to(root) or os.path.lexists(output):
        parser.error("--output must be a new file outside the checkout")
    attempt = provider_attempt(os.environ)
    try:
        rules = output_rules(args.mask_env)
    except ValueError as error:
        parser.error(str(error))
    ports = None
    if args.allow_tcp_ports is not None:
        from tcp_policy import enforce, parse_ports

        try:
            ports = parse_ports(args.allow_tcp_ports)
        except ValueError as error:
            parser.error(str(error))
    if args.dns_baseline_sha256 is not None and not args.dns_baseline:
        parser.error("--dns-baseline-sha256 requires --dns-baseline")
    if args.dns_baseline_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.dns_baseline_sha256):
        parser.error("Expected a 64-character hexadecimal DNS baseline SHA-256")
    if args.dns_baseline and not args.network_interface:
        parser.error("--dns-baseline requires --network-interface")
    observer = contextlib.nullcontext()
    if args.network_interface:
        from network_capture import DnsBaseline, observe

        try:
            baseline = DnsBaseline.load(args.dns_baseline, args.dns_baseline_sha256) if args.dns_baseline else None
        except (OSError, ValueError) as error:
            parser.error(str(error))
        observer = observe(args.network_interface, baseline)
    previous_sbom = None
    if args.sbom:
        import sbom

        previous = sbom.read_if_present(cwd, args.sbom)
        if previous is not None:
            previous_sbom = hashlib.sha256(previous).hexdigest()
        del previous
    with observer as network:
        try:
            policy = enforce(ports) if ports is not None else None
        except (OSError, RuntimeError) as error:
            parser.error(str(error))
        receipt = collect(cwd, command, args.step, rules, sys.stdout.buffer, sys.stderr.buffer)
    result: dict[str, object] = dict(receipt)
    if args.sbom:
        result["sbom"] = sbom.report(cwd, args.sbom, previous_sbom)
    if network is not None:
        result["network"] = network.result()
    if attempt is not None:
        result["provider_context"] = attempt
    if policy is not None:
        result["tcp_policy"] = policy
    stream = tempfile.NamedTemporaryFile(mode="w", dir=output.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(result, stream, separators=(",", ":"), allow_nan=False)
            stream.write("\n")
        os.link(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)
    if network is not None and network.health is not None and network.health["gap"] is not None:
        print(
            "Network observation stopped during collection. The report contains the coverage interval.", file=sys.stderr
        )
        return receipt["exit_code"] or 125
    return receipt["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
