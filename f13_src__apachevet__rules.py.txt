"""Rules for apachevet: Apache httpd configuration directives."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .conf import Directive, parse_conf

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "proxy-requests-on": "high",
    "root-open": "high",
    "status-handler-public": "high",
    "htaccess-public": "high",
    "allowoverride-all": "medium",
    "autoindex": "medium",
    "options-includes": "medium",
    "exec-cgi": "medium",
    "script-alias": "medium",
    "userdir-enabled": "medium",
    "ssl-protocol-old": "medium",
    "ssl-cipher-weak": "medium",
    "ssl-insecure-renegotiation": "medium",
    "trace-enabled": "medium",
    "satisfy-any": "medium",
    "legacy-allow-all": "medium",
    "cors-wildcard": "medium",
    "server-tokens-full": "low",
    "server-signature-on": "low",
    "errorlog-devnull": "low",
    "hostname-lookups-on": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

ROOT_TARGETS = {"/", ".*", "^.*$", "~.*", "^/$", "~ /"}
HT_BLOCKS = {"files", "filesmatch"}

OLD_SSL = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}
WEAK_CIPHER_TOKENS = {
    "ALL",
    "ANULL",
    "ENULL",
    "NULL",
    "EXPORT",
    "LOW",
    "RC4",
    "3DES",
    "DES",
    "MD5",
    "SSLV3",
    "TLSV1",
}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, line: int, message: str, subject: str = "", source: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=line,
        subject=subject,
        source=source,
    )


def _on(value: str) -> bool:
    return value.strip().lower() in ("on", "1", "true", "yes")


def _block_name(block: str) -> str:
    return block.split(" ", 1)[0].lower()


def _block_target(block: str) -> str:
    parts = block.split(" ", 1)
    return parts[1].strip() if len(parts) > 1 else ""


def _group_by_block(directives: List[Directive]) -> Dict[Tuple[str, ...], List[Directive]]:
    groups: Dict[Tuple[str, ...], List[Directive]] = {}
    for directive in directives:
        groups.setdefault(directive.blocks, []).append(directive)
    return groups


def _has_open_require(group: List[Directive]) -> bool:
    for directive in group:
        if directive.name == "require":
            args = [arg.lower() for arg in directive.args]
            if args == ["all", "granted"] or args == ["all", "granted"]:
                return True
    return False


def _has_any_require(group: List[Directive]) -> bool:
    return any(directive.name == "require" for directive in group)


def _options_values(group: List[Directive]) -> List[Tuple[str, Directive]]:
    values: List[Tuple[str, Directive]] = []
    for directive in group:
        if directive.name == "options":
            for arg in directive.args:
                values.append((arg, directive))
    return values


def analyse(text: str) -> List[Finding]:
    directives = parse_conf(text)
    findings: List[Finding] = []
    groups = _group_by_block(directives)

    for directive in directives:
        name = directive.name
        args = directive.args
        subject = directive.block_subject()

        if name == "proxyrequests" and args and _on(args[0]):
            findings.append(
                _finding(
                    "proxy-requests-on",
                    directive.line,
                    "ProxyRequests On turns httpd into an open forward proxy anyone can relay traffic through",
                    subject,
                )
            )

        if name == "allowoverride" and args and args[0].lower() == "all":
            findings.append(
                _finding(
                    "allowoverride-all",
                    directive.line,
                    "AllowOverride All lets every .htaccess file override the server configuration",
                    subject,
                )
            )

        if name == "options":
            # Options -Indexes removes a feature; only the ones being added count
            lowered = [arg.lower().lstrip("+") for arg in args if not arg.startswith("-")]
            if "indexes" in lowered:
                findings.append(
                    _finding(
                        "autoindex",
                        directive.line,
                        "Options Indexes lists directory contents when there is no index file",
                        subject,
                    )
                )
            if "includes" in lowered or "includesnoexec" in lowered:
                findings.append(
                    _finding(
                        "options-includes",
                        directive.line,
                        "Options Includes enables server-side includes; IncludesNOEXEC still runs SSI directives",
                        subject,
                    )
                )
            if "execcgi" in lowered:
                findings.append(
                    _finding(
                        "exec-cgi",
                        directive.line,
                        "Options ExecCGI lets this directory run CGI programs",
                        subject,
                    )
                )

        if name == "addhandler" and args and args[0].lower() == "cgi-script":
            findings.append(
                _finding(
                    "exec-cgi",
                    directive.line,
                    "AddHandler cgi-script treats matching files as CGI programs",
                    subject,
                )
            )

        if name in ("scriptalias", "scriptaliasmatch"):
            findings.append(
                _finding(
                    "script-alias",
                    directive.line,
                    "ScriptAlias maps a URL to a CGI directory; every file in it is executed",
                    subject,
                )
            )

        if name == "userdir" and args and args[0].lower() != "disabled":
            findings.append(
                _finding(
                    "userdir-enabled",
                    directive.line,
                    f"UserDir {args[0]} serves per-user web directories under the same host",
                    subject,
                )
            )

        if name == "sslprotocol":
            for arg in args:
                if arg.startswith("-"):
                    continue
                token = arg.lower().lstrip("+")
                if token == "all" or token in OLD_SSL:
                    findings.append(
                        _finding(
                            "ssl-protocol-old",
                            directive.line,
                            f"SSLProtocol {arg} allows an obsolete TLS version; use SSLProtocol -all +TLSv1.2 +TLSv1.3",
                            subject,
                        )
                    )
                    break

        if name == "sslciphersuite":
            value = " ".join(args).upper()
            tokens = set()
            for part in value.replace(",", ":").split(":"):
                part = part.strip()
                if part.startswith("!"):
                    continue  # an excluded cipher is not a weakness
                tokens.add(part)
            hit = sorted(tokens & WEAK_CIPHER_TOKENS)
            if hit:
                findings.append(
                    _finding(
                        "ssl-cipher-weak",
                        directive.line,
                        "SSLCipherSuite allows weak ciphers: " + ", ".join(hit),
                        subject,
                    )
                )

        if name == "sslinsecurerenegotiation" and args and _on(args[0]):
            findings.append(
                _finding(
                    "ssl-insecure-renegotiation",
                    directive.line,
                    "SSLInsecureRenegotiation on allows an attacker to inject data into a TLS session",
                    subject,
                )
            )

        if name == "traceenable" and args and _on(args[0]):
            findings.append(
                _finding(
                    "trace-enabled",
                    directive.line,
                    "TraceEnable on answers the TRACE method (cross-site tracing); set it Off",
                    subject,
                )
            )

        if name == "satisfy" and args and args[0].lower() == "any":
            findings.append(
                _finding(
                    "satisfy-any",
                    directive.line,
                    "Satisfy any lets a client through when either the host rule or the auth rule passes",
                    subject,
                )
            )

        if name == "allow" and [arg.lower() for arg in args] == ["from", "all"]:
            findings.append(
                _finding(
                    "legacy-allow-all",
                    directive.line,
                    "Allow from all (mod_access_compat) opens this section to every client",
                    subject,
                )
            )

        if name == "header" and len(args) >= 2:
            for index, arg in enumerate(args):
                if arg.lower() == "access-control-allow-origin" and index + 1 < len(args):
                    if args[index + 1].strip() == "*":
                        findings.append(
                            _finding(
                                "cors-wildcard",
                                directive.line,
                                "Access-Control-Allow-Origin * lets any site read the response",
                                subject,
                            )
                        )
                    break

        if name == "servertokens" and args and args[0].lower() != "prod":
            findings.append(
                _finding(
                    "server-tokens-full",
                    directive.line,
                    f"ServerTokens {args[0]} puts the version (and OS) in the Server header; use ServerTokens Prod",
                    subject,
                )
            )

        if name == "serversignature" and args and _on(args[0]):
            findings.append(
                _finding(
                    "server-signature-on",
                    directive.line,
                    "ServerSignature On adds the server version to error pages; set it Off",
                    subject,
                )
            )

        if name == "errorlog" and args and args[0] == "/dev/null":
            findings.append(
                _finding(
                    "errorlog-devnull",
                    directive.line,
                    "ErrorLog /dev/null discards every error message",
                    subject,
                )
            )

        if name == "hostnamelookups" and args and _on(args[0]):
            findings.append(
                _finding(
                    "hostname-lookups-on",
                    directive.line,
                    "HostnameLookups On does a reverse DNS lookup for every request; keep it Off",
                    subject,
                )
            )

    # Block-scoped rules: look at every block and what it contains.
    for blocks, group in groups.items():
        if not blocks:
            continue
        block = blocks[-1]
        block_name = _block_name(block)
        target = _block_target(block)
        subject = " / ".join(blocks)
        open_require = _has_open_require(group)

        if open_require and block_name in ("directory", "location", "files", "filesmatch", "locationmatch"):
            if target in ROOT_TARGETS or target.strip('"') in ROOT_TARGETS:
                for directive in group:
                    if directive.name == "require":
                        findings.append(
                            _finding(
                                "root-open",
                                directive.line,
                                "Require all granted on the document root exposes every path the server can read",
                                subject,
                            )
                        )
                        break

        if open_require and block_name in HT_BLOCKS and ".ht" in target:
            for directive in group:
                if directive.name == "require":
                    findings.append(
                        _finding(
                            "htaccess-public",
                            directive.line,
                            "the .ht* block grants access to .htaccess and .htpasswd files",
                            subject,
                        )
                    )
                    break

        for directive in group:
            if directive.name == "sethandler" and directive.args and directive.args[0].lower() in ("server-status", "server-info"):
                if open_require or not _has_any_require(group):
                    findings.append(
                        _finding(
                            "status-handler-public",
                            directive.line,
                            f"the {directive.args[0].lower()} handler is reachable without Require local or an IP allowlist",
                            subject,
                        )
                    )

    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.line, f.rule),
    )
