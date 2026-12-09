"""Normalize argument strings the way a POSIX shell would see them.

Regexes over raw argument text are easy to dodge: ``r'm' -r'f' /`` is
``rm -rf /`` to a shell, and ``echo cm0gLXJmIC8= | base64 -d | sh`` never
spells the command at all. :func:`shell_variants` returns the raw string plus
the forms a shell (or a decoder in the pipeline) would produce, so
``deny_arg_patterns`` can be matched against what actually runs.

Everything here is pure and deterministic; nothing is executed.
"""

from __future__ import annotations

import base64
import binascii
import re
import shlex

_ANSI_C_SIMPLE = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
    "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}
_DQUOTE_ESCAPABLE = {"$", "`", '"', "\\", "\n"}

# A decoder somewhere in the string: base64 -d / --decode / -D, openssl base64 -d.
_DECODER = re.compile(r"\bbase64\b[^|;&]*?(?:\s-d\b|\s--decode\b|\s-D\b)|\bb64decode\b")
_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])")
_MAX_DEPTH = 2

_CONTROL_OPS = re.compile(r"\|\||&&|[;&|\n]")


def _ansi_c(body: str) -> str:
    """Decode the inside of a bash ``$'...'`` string."""
    out: list[str] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 >= len(body):
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in _ANSI_C_SIMPLE:
            out.append(_ANSI_C_SIMPLE[nxt])
            i += 2
        elif nxt == "x":
            m = re.match(r"[0-9a-fA-F]{1,2}", body[i + 2:])
            if m:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append("\\x")
                i += 2
        elif nxt in "uU":
            m = re.match(r"[0-9a-fA-F]{1,%d}" % (4 if nxt == "u" else 8), body[i + 2:])
            if m and int(m.group(0), 16) <= 0x10FFFF:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append("\\" + nxt)
                i += 2
        elif nxt in "01234567":
            m = re.match(r"[0-7]{1,3}", body[i + 1:])
            assert m is not None
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + len(m.group(0))
        else:
            out.append("\\" + nxt)
            i += 2
    return "".join(out)


def dequote(text: str) -> str:
    """Remove POSIX quoting the way the shell does before running a command.

    ``'...'`` is literal, ``"..."`` honours ``\\$ \\` \\" \\\\``, a backslash
    outside quotes escapes the next character, and bash ``$'...'`` strings
    decode their C escapes. Unterminated quotes run to the end of the string.
    Whitespace and operators are kept, so the result still reads as a command.
    """
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 < n:
                if text[i + 1] != "\n":  # line continuation disappears
                    out.append(text[i + 1])
                i += 2
            else:
                i += 1
        elif ch == "'":
            end = text.find("'", i + 1)
            end = n if end < 0 else end
            out.append(text[i + 1:end])
            i = end + 1
        elif ch == "$" and i + 1 < n and text[i + 1] == "'":
            j = i + 2
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            out.append(_ansi_c(text[i + 2:min(j, n)]))
            i = j + 1
        elif ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n and text[j + 1] in _DQUOTE_ESCAPABLE:
                    if text[j + 1] != "\n":
                        out.append(text[j + 1])
                    j += 2
                else:
                    out.append(text[j])
                    j += 1
            i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _decoded_payloads(text: str) -> list[str]:
    """Base64 words in ``text`` that decode to printable UTF-8, if a decoder is present."""
    if not _DECODER.search(text):
        return []
    found: list[str] = []
    for m in _B64_TOKEN.finditer(text):
        token = m.group(0)
        if len(token) % 4:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if decoded and all(c.isprintable() or c in "\n\r\t" for c in decoded):
            found.append(decoded)
    return found


def shell_variants(text: str, _depth: int = 0) -> list[str]:
    """``text`` plus its de-quoted form and any base64 payloads it decodes (deduplicated)."""
    variants: list[str] = [text]

    def add(v: str) -> None:
        if v not in variants:
            variants.append(v)

    plain = dequote(text)
    add(plain)
    if _depth < _MAX_DEPTH:
        for source in (text, plain):
            for payload in _decoded_payloads(source):
                for v in shell_variants(payload, _depth + 1):
                    add(v)
    return variants


def split_commands(text: str) -> list[list[str]]:
    """Split a command line on ``; & | && || newline`` into argv lists.

    Uses :func:`shlex.split` per segment (falling back to whitespace splitting
    for unbalanced quotes). Leading ``VAR=value`` assignments are dropped.
    """
    commands: list[list[str]] = []
    for segment in _CONTROL_OPS.split(text):
        segment = segment.strip()
        if not segment:
            continue
        try:
            argv = shlex.split(segment)
        except ValueError:
            argv = segment.split()
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
        if argv:
            commands.append(argv)
    return commands
