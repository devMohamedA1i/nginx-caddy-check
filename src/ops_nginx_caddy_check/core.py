"""Reverse-proxy (nginx/Caddy) configuration linting."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

LOCATION_RE = re.compile(r"^\s*location\s+(\S+)\s*\{")
SERVER_NAME_RE = re.compile(r"^\s*server_name\s+([^;]+);")
PROXY_PASS_RE = re.compile(r"^\s*proxy_pass\s+(https?://\S+?);?\s*$")
TIMEOUT_RE = re.compile(r"(proxy_connect_timeout|proxy_read_timeout|proxy_send_timeout)\s+(\S+);")
RETURN_RE = re.compile(r"^\s*return\s+(\d{3})\s+(\S+);")
SKIP_RETURN_HOSTS = ("$scheme", "$host", "://$host")


@dataclass(frozen=True, slots=True)
class Finding:
    line: int
    rule: str
    severity: str
    message: str

    def to_dict(self):
        return {
            "line": self.line,
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
        }


def lint_text(text):
    findings = []
    seen_locations = {}
    seen_servers = {}
    has_proxy_timeout = bool(TIMEOUT_RE.search(str(text)))
    proxy_lines = []
    for index, line in enumerate(str(text).splitlines(), 1):
        location = LOCATION_RE.match(line)
        if location:
            path = location.group(1)
            if path in seen_locations:
                findings.append(
                    Finding(
                        index,
                        "duplicate_location",
                        "high",
                        f"duplicate location {path} (first at line {seen_locations[path]})",
                    )
                )
            else:
                seen_locations[path] = index
        server = SERVER_NAME_RE.match(line)
        if server:
            for name in server.group(1).split():
                if name in seen_servers:
                    findings.append(
                        Finding(
                            index,
                            "duplicate_server_name",
                            "high",
                            f"duplicate server_name {name} (first at line {seen_servers[name]})",
                        )
                    )
                else:
                    seen_servers[name] = index
        proxy = PROXY_PASS_RE.match(line)
        if proxy:
            proxy_lines.append((index, proxy.group(1)))
        ret = RETURN_RE.match(line)
        if ret:
            status, target = ret.group(1), ret.group(2)
            if status in {"301", "302", "307", "308"}:
                if "$request_uri" in target or "?" in target:
                    findings.append(
                        Finding(
                            index,
                            "open_redirect_risk",
                            "medium",
                            f"redirect target embeds request data: {target}",
                        )
                    )
                fixed_host = not any(host in target for host in SKIP_RETURN_HOSTS)
                if fixed_host and "example" not in target and "$" not in target:
                    findings.append(
                        Finding(
                            index,
                            "hardcoded_redirect",
                            "low",
                            f"absolute redirect to a fixed host: {target}",
                        )
                    )
        if "try_files" in line and "$uri" not in line:
            findings.append(
                Finding(index, "try_files_no_uri", "low", "try_files without $uri fallback")
            )
        if re.search(r"listen\s+80\s*;", line) and "default_server" in line:
            findings.append(
                Finding(
                    index,
                    "default_server_http",
                    "low",
                    "default_server on plain HTTP may serve traffic without TLS",
                )
            )
    if proxy_lines and not has_proxy_timeout:
        findings.append(
            Finding(
                proxy_lines[0][0],
                "missing_proxy_timeouts",
                "medium",
                "proxy_pass without proxy_*_timeout directives",
            )
        )
    if "ssl_protocols" in text and re.search(
        r"ssl_protocols[^;]*\b(SSLv3|TLSv1\.0|TLSv1\.1)\b", text
    ):
        findings.append(
            Finding(1, "weak_tls_protocols", "high", "enable only TLSv1.2+ in ssl_protocols")
        )
    findings.sort(key=lambda f: (f.line, f.rule))
    return findings


def lint_file(path):
    return lint_text(Path(path).read_text(encoding="utf-8"))
