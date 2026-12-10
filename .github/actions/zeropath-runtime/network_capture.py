"""Summarize DNS messages and TCP SYN packets on a dedicated runner interface."""

import collections
import contextlib
import hashlib
import ipaddress
import os
import re
import select
import signal
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Literal, NamedTuple, Optional, TypedDict, Union


class DnsKey(NamedTuple):
    name: str
    qtype: int
    transport: Literal["tcp", "udp"]
    reply: bool
    rcode: Optional[int]
    answer: Optional[str]


class TcpKey(NamedTuple):
    source: str
    destination: str
    port: int


class DnsObservation(TypedDict):
    name: str
    qtype: int
    transport: Literal["udp", "tcp"]
    reply: bool
    rcode: Optional[int]
    answer: Optional[str]
    outside_baseline: Optional[bool]
    count: int


class TcpObservation(TypedDict):
    source: str
    destination: str
    port: int
    count: int


class ObserverGap(TypedDict):
    last_alive_ms: int
    detected_ms: int
    component: Literal["dumpcap", "tshark"]


class ObserverHealth(TypedDict):
    duration_ms: int
    gap: Optional[ObserverGap]


class BaselineFile(TypedDict):
    sha256: str
    names: int
    pinned: bool


class DnsBaseline(NamedTuple):
    names: frozenset[str]
    sha256: str
    pinned: bool

    @classmethod
    def load(cls, path: Path, expected_sha256: Optional[str]) -> "DnsBaseline":
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256.lower():
            raise ValueError("DNS baseline file does not match its configured SHA-256")
        try:
            lines = raw.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            raise ValueError("Expected a UTF-8 DNS baseline") from None
        names = frozenset(line.strip().lower().rstrip(".") for line in lines if line.strip())
        if any(not re.fullmatch(r"[a-z0-9_.-]{1,253}", name) for name in names):
            raise ValueError("Invalid DNS name in baseline")
        return cls(names, digest, expected_sha256 is not None)


class OptionalNetworkEvidence(TypedDict, total=False):
    baseline_file: BaselineFile
    observer: ObserverHealth


class NetworkEvidence(OptionalNetworkEvidence):
    interface: str
    dns: list[DnsObservation]
    tcp_syn: list[TcpObservation]
    omitted: int


MAX_ROWS = 256
FIELDS = (
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "tcp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "dns.flags.response",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.rcode",
    "dns.a",
    "dns.aaaa",
)


class Capture:
    def __init__(self, interface: str, baseline: Optional[DnsBaseline]):
        self.interface = interface
        self.baseline = baseline
        self.rows: collections.Counter[Union[DnsKey, TcpKey]] = collections.Counter()
        self.omitted = 0
        self.health: Optional[ObserverHealth] = None

    def record(self, line: str) -> None:
        fields = line.rstrip("\n").split("\t")
        if len(fields) != len(FIELDS):
            raise ValueError("unexpected packet column count")
        src4, src6, dst4, dst6, port, syn, ack, response, name, qtype, rcode, a, aaaa = fields
        if name and response in {"0", "1", "False", "True"} and qtype.isdecimal():
            name = name.lower().rstrip(".")
            if not re.fullmatch(r"[a-z0-9_.-]{1,253}", name):
                self.omitted += 1
                return
            key = DnsKey(
                name,
                packet_number(qtype, 65535),
                "tcp" if port else "udp",
                response in {"1", "True"},
                packet_number(rcode, 4095) if rcode else None,
                packet_address(a or aaaa) if a or aaaa else None,
            )
        elif syn in {"1", "True"} and ack in {"0", "False"} and port and (src4 or src6) and (dst4 or dst6):
            key = TcpKey(packet_address(src4 or src6), packet_address(dst4 or dst6), packet_number(port, 65535))
        else:
            return
        if len(self.rows) < MAX_ROWS or key in self.rows:
            self.rows[key] += 1
        else:
            self.omitted += 1

    def result(self) -> NetworkEvidence:
        dns: list[DnsObservation] = []
        connections: list[TcpObservation] = []
        for key, count in self.rows.items():
            if isinstance(key, DnsKey):
                name, qtype, transport, reply, rcode, answer = key
                dns.append(
                    DnsObservation(
                        name=name,
                        qtype=qtype,
                        transport=transport,
                        reply=reply,
                        rcode=rcode,
                        answer=answer,
                        outside_baseline=None if self.baseline is None else name not in self.baseline.names,
                        count=count,
                    )
                )
            else:
                src, dst, port = key
                connections.append(TcpObservation(source=src, destination=dst, port=port, count=count))
        result = NetworkEvidence(interface=self.interface, dns=dns, tcp_syn=connections, omitted=self.omitted)
        if self.baseline is not None:
            result["baseline_file"] = BaselineFile(
                sha256=self.baseline.sha256, names=len(self.baseline.names), pinned=self.baseline.pinned
            )
        if self.health is not None:
            result["observer"] = self.health
        return result


def packet_address(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError("invalid packet IP address") from None


def packet_number(value: str, maximum: int) -> int:
    if not value.isascii() or not value.isdecimal() or len(value) > 5 or int(value) > maximum:
        raise ValueError("invalid packet numeric field")
    return int(value)


@contextlib.contextmanager
def observe(interface: str, baseline: Optional[DnsBaseline]) -> Iterator[Capture]:
    capture = Capture(interface, baseline)
    capture_filter = (
        "udp port 53 or tcp port 53 or tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn "
        "or (ip6[6] == 6 and ip6[53] & 0x12 == 2)"
    )
    args = [
        "tshark",
        "-n",
        "-l",
        "-M",
        "10000",
        "-r",
        "-",
        "-Y",
        "dns.qry.name or (tcp.flags.syn == 1 and tcp.flags.ack == 0)",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
    ]
    for field in FIELDS:
        args.extend(["-e", field])
    parse_error: Optional[ValueError] = None
    with contextlib.ExitStack() as processes:
        source = subprocess.Popen(
            ["dumpcap", "-q", "-p", "-i", interface, "-s", "1536", "-f", capture_filter, "-P", "-w", "-"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        processes.enter_context(source)
        try:
            # A readable pcap header means dumpcap has opened and configured the interface.
            assert source.stdout is not None
            if not select.select([source.stdout], [], [], 8)[0] or source.poll() is not None:
                raise RuntimeError("dumpcap could not start on the selected interface")
            reader = subprocess.Popen(
                args,
                stdin=source.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                env={**os.environ, "LC_ALL": "C"},
            )
            processes.enter_context(reader)
            source.stdout.close()
            lines = reader.stdout
            assert lines is not None

            def packets() -> None:
                nonlocal parse_error
                for number, line in enumerate(lines, 1):
                    if parse_error is not None:
                        continue
                    try:
                        capture.record(line)
                    except ValueError as error:
                        parse_error = ValueError(f"Invalid network observation at row {number} ({error})")

            thread = threading.Thread(target=packets)
            thread.start()
            start = time.monotonic_ns()
            last_alive = 0
            gap: Optional[ObserverGap] = None
            done = threading.Event()

            def sample() -> None:
                nonlocal last_alive, gap
                if gap is not None:
                    return
                before = (time.monotonic_ns() - start) // 1_000_000
                component: Optional[Literal["dumpcap", "tshark"]] = None
                if source.poll() is not None:
                    component = "dumpcap"
                elif reader.poll() is not None:
                    component = "tshark"
                if component is not None:
                    gap = ObserverGap(
                        component=component,
                        last_alive_ms=last_alive,
                        detected_ms=(time.monotonic_ns() - start) // 1_000_000,
                    )
                    return
                last_alive = before

            def watch() -> None:
                while not done.wait(0.25):
                    sample()
                    if gap is not None:
                        return

            watcher = threading.Thread(target=watch)
            watcher.start()
            try:
                yield capture
            finally:
                done.set()
                watcher.join()
                sample()
                capture.health = ObserverHealth(duration_ms=(time.monotonic_ns() - start) // 1_000_000, gap=gap)
                if gap is None:
                    # Flush the final live buffer after measuring the observation window.
                    time.sleep(0.5)
                if source.poll() is None:
                    source.send_signal(signal.SIGINT)
                timeout = None
                try:
                    source.wait(timeout=8)
                    reader.wait(timeout=8)
                except subprocess.TimeoutExpired as exc:
                    source.kill()
                    reader.kill()
                    timeout = exc
                finally:
                    thread.join()
                if timeout is not None:
                    if parse_error is not None:
                        raise RuntimeError(
                            "Network capture did not flush and returned unreadable observations"
                        ) from parse_error
                    raise RuntimeError("Network capture did not flush") from timeout
                if parse_error is not None:
                    raise RuntimeError("Network capture returned unreadable observations") from parse_error
            if gap is None and (source.returncode or reader.returncode):
                raise RuntimeError("Network capture returned incomplete or unreadable observations")
        finally:
            if source.poll() is None:
                source.kill()
