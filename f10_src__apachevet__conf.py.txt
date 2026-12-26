"""Parser for Apache httpd configuration files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Tuple


class ConfError(ValueError):
    """A configuration line could not be parsed."""


BLOCK_START = re.compile(r"^<\s*([A-Za-z][A-Za-z0-9_]*)\s*(.*?)\s*>$")
BLOCK_END = re.compile(r"^</\s*([A-Za-z][A-Za-z0-9_]*)\s*>$")


@dataclass
class Directive:
    name: str
    args: List[str]
    line: int
    blocks: Tuple[str, ...] = field(default_factory=tuple)

    def block_subject(self) -> str:
        return " / ".join(self.blocks)


def _strip_comment(line: str) -> str:
    quoted = False
    out: List[str] = []
    for char in line:
        if char == '"':
            quoted = not quoted
        elif char == "#" and not quoted:
            break
        out.append(char)
    return "".join(out)


def split_args(text: str) -> List[str]:
    """Split on whitespace, keeping quoted strings together and unquoting them."""
    args: List[str] = []
    buffer: List[str] = []
    quoted = False
    for char in text:
        if quoted:
            if char == '"':
                quoted = False
            else:
                buffer.append(char)
            continue
        if char == '"':
            quoted = True
            continue
        if char in " \t":
            if buffer:
                args.append("".join(buffer))
                buffer = []
            continue
        buffer.append(char)
    if quoted:
        raise ConfError("unterminated quote")
    if buffer:
        args.append("".join(buffer))
    return args


def parse_conf(text: str) -> List[Directive]:
    """Return every directive with the block path it appears in.

    A block is `<Directory "/var/www">` ... `</Directory>`; the block path is
    stored as "Directory /var/www" so a rule can tell which section a line is
    in. Lines ending in a backslash continue on the next line.
    """
    directives: List[Directive] = []
    blocks: List[str] = []
    pending = ""
    pending_line = 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if pending:
            line = pending + " " + line.strip()
            start_line = pending_line
            pending = ""
        else:
            start_line = number
        if line.endswith("\\"):
            pending = line[:-1].rstrip()
            pending_line = start_line
            continue
        stripped = _strip_comment(line).strip()
        if not stripped:
            continue
        end = BLOCK_END.match(stripped)
        if end:
            if not blocks:
                raise ConfError(f"line {start_line}: </{end.group(1)}> without an opening block")
            blocks.pop()
            continue
        start = BLOCK_START.match(stripped)
        if start:
            name = start.group(1)
            try:
                args = split_args(start.group(2))
            except ConfError as exc:
                raise ConfError(f"line {start_line}: {exc}") from None
            subject = " ".join([name] + args).strip()
            blocks.append(subject)
            continue
        try:
            parts = split_args(stripped)
        except ConfError as exc:
            raise ConfError(f"line {start_line}: {exc}") from None
        if not parts:
            continue
        directives.append(
            Directive(
                name=parts[0].lower(),
                args=parts[1:],
                line=start_line,
                blocks=tuple(blocks),
            )
        )
    if pending:
        raise ConfError(f"line {pending_line}: line ends with a continuation")
    return directives


def block_paths(directives: List[Directive]) -> List[str]:
    seen: List[str] = []
    for directive in directives:
        for block in directive.blocks:
            if block not in seen:
                seen.append(block)
    return seen
