"""Narrow outbound block adapter. Host isolation is not performed."""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from dataclasses import dataclass

RULE_NAME_RE = re.compile(r"^RDP-Block-[A-Za-z0-9-]{8,48}$")


@dataclass
class FirewallOutcome:
    attempted: bool
    success: bool
    simulated: bool
    rule_name: str
    detail: str
    verification_status: str
    error: str | None = None
    removal: str = ""


def removal_instruction(rule_name: str) -> str:
    return (
        "Remove only the rule created by this application. "
        f'netsh advfirewall firewall delete rule name="{rule_name}"'
    )


def validate_rule_name(rule_name: str) -> None:
    if not RULE_NAME_RE.fullmatch(rule_name):
        raise ValueError("firewall rule name is not an application-scoped RDP-Block name")


def validate_block_target(remote_ip: str, port: int | None, protocol: str | None) -> str | None:
    """Return a rejection reason, or None when the target is a single host endpoint."""

    try:
        address = ipaddress.ip_address(remote_ip)
    except ValueError:
        return f"remote IP {remote_ip!r} is not a single IP address"
    if address.is_unspecified or address.is_multicast or address.is_reserved:
        return f"remote IP {address} is not an approved block target"
    if protocol not in {"tcp", "udp"}:
        return "protocol is missing or not tcp/udp"
    if port is None or isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        return "destination port is missing or outside 1-65535"
    return None


def build_netsh_add(rule_name: str, remote_ip: str, port: int, protocol: str) -> list[str]:
    """Build one outbound deny rule for a single IP, protocol, and port."""

    validate_rule_name(rule_name)
    reason = validate_block_target(remote_ip, port, protocol)
    if reason:
        raise ValueError(reason)
    address = ipaddress.ip_address(remote_ip)
    return [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=out",
        "action=block",
        f"remoteip={address}",
        f"protocol={protocol}",
        f"remoteport={port}",
        "profile=any",
    ]


def build_netsh_show(rule_name: str) -> list[str]:
    validate_rule_name(rule_name)
    return ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]


class RecordingFirewall:
    """Test double. Records the request and does not call the operating system."""

    def __init__(self, *, succeed: bool = True, detail: str = "mocked firewall call") -> None:
        self.calls: list[dict[str, object]] = []
        self.succeed = succeed
        self.detail = detail

    def block(self, *, rule_name: str, remote_ip: str, port: int, protocol: str) -> FirewallOutcome:
        self.calls.append(
            {"rule_name": rule_name, "remote_ip": remote_ip, "port": port, "protocol": protocol}
        )
        removal = removal_instruction(rule_name)
        if self.succeed:
            return FirewallOutcome(
                True,
                True,
                False,
                rule_name,
                self.detail,
                "verified_by_mock",
                None,
                removal,
            )
        return FirewallOutcome(
            True,
            False,
            False,
            rule_name,
            self.detail,
            "verification_failed",
            self.detail,
            removal,
        )


class WindowsDefenderFirewall:
    """Windows Defender Firewall outbound block. Refuses any target the validator rejects."""

    def block(self, *, rule_name: str, remote_ip: str, port: int, protocol: str) -> FirewallOutcome:
        removal = removal_instruction(rule_name)
        if sys.platform != "win32":
            return FirewallOutcome(
                False,
                False,
                False,
                rule_name,
                "Windows Defender Firewall adapter is only available on Windows",
                "unavailable",
                "platform is not win32",
                removal,
            )
        try:
            command = build_netsh_add(rule_name, remote_ip, port, protocol)
        except ValueError as exc:
            return FirewallOutcome(False, False, False, rule_name, str(exc), "rejected", str(exc), removal)
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=10, shell=False, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return FirewallOutcome(True, False, False, rule_name, f"firewall command failed: {exc}", "failed", str(exc), removal)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "netsh returned a non-zero status").strip()
            return FirewallOutcome(True, False, False, rule_name, detail, "failed", detail, removal)
        verified = self._verify(rule_name)
        if not verified:
            return FirewallOutcome(
                True,
                False,
                False,
                rule_name,
                "netsh add returned success but the rule was not shown afterwards",
                "verification_failed",
                "rule not listed by netsh show",
                removal,
            )
        return FirewallOutcome(
            True,
            True,
            False,
            rule_name,
            "Windows Defender Firewall accepted the outbound block and the rule was listed",
            "verified",
            None,
            removal,
        )

    def _verify(self, rule_name: str) -> bool:
        try:
            completed = subprocess.run(
                build_netsh_show(rule_name),
                capture_output=True,
                text=True,
                timeout=10,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        output = f"{completed.stdout}\n{completed.stderr}"
        return completed.returncode == 0 and rule_name in output
