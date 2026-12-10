"""Restrict new TCP connections for this process and its children on Linux."""

import ctypes
import os
import platform
import sys
from typing import Literal, TypedDict


class TcpPolicy(TypedDict):
    mechanism: Literal["landlock"]
    abi: int
    allowed_ports: list[int]


def parse_ports(value: str) -> list[int]:
    if value == "none":
        return []
    parts = value.split(",")
    if any(not p.isascii() or not p.isdecimal() or not 1 <= int(p) <= 65535 for p in parts):
        raise ValueError("Use comma-separated TCP ports from 1 to 65535 or 'none'")
    return sorted({int(p) for p in parts})


def enforce(ports: list[int]) -> TcpPolicy:
    if (
        sys.platform != "linux"
        or platform.machine() not in {"aarch64", "x86_64"}
        or ctypes.sizeof(ctypes.c_void_p) != 8
    ):
        raise RuntimeError("TCP port policy requires a 64-bit Linux arm64 or x86-64 runner with Landlock ABI 4+")
    libc = ctypes.CDLL(None, use_errno=True)

    def syscall(operation, *args):
        result = libc.syscall(operation, *args)
        if result < 0:
            error = ctypes.get_errno()
            raise OSError(error, f"Landlock setup failed: {os.strerror(error)}")
        return result

    # Linux UAPI numbers shared by the two supported 64-bit architectures.
    create_ruleset, add_rule, restrict_self = 444, 445, 446
    abi = syscall(create_ruleset, None, 0, 1)
    if abi < 4:
        raise RuntimeError(f"TCP port policy requires Landlock ABI 4+, found {abi}")
    connect_tcp = 1 << 1
    pair = ctypes.c_uint64 * 2
    attr = pair(0, connect_tcp)
    ruleset = syscall(create_ruleset, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    try:
        for port in ports:
            rule = pair(connect_tcp, port)
            syscall(add_rule, ruleset, 2, ctypes.byref(rule), 0)
        if libc.prctl(38, 1, 0, 0, 0) < 0:  # PR_SET_NO_NEW_PRIVS
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        syscall(restrict_self, ruleset, 0)
    finally:
        os.close(ruleset)
    return {"mechanism": "landlock", "abi": abi, "allowed_ports": ports}
