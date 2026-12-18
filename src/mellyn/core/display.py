"""Escape characters that could hide or reorder text shown to a human approver. Standard library only."""

from __future__ import annotations

import unicodedata


def escape_invisible(value: object) -> str:
    r"""
    Return `str(value)` with control, format, and line/paragraph-separator characters escaped (`\x1b`, `\u202e`).

    `displaySafe` in `ui/static/approvals.js` applies the same rule in the browser; keep the two in step.
    """
    out: list[str] = []
    for ch in str(value):
        if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            code = ord(ch)
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)
