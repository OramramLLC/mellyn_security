"""
Shared stdlib-only argument-name and regex rule engine.

Used by both Airlock (`mellyn.airlock.engine`) and Gateway (`mellyn.authorizer`) so
argument allowlists, fullmatch allow-regexes, substring deny-regexes, Unicode NFKC
rules, and ReDoS bounds enforce identical fail-closed semantics everywhere.

Strict DAG invariant: imports ONLY Python stdlib and `mellyn.core.normalize`.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Literal

from mellyn.core.normalize import (
    exact_json_bytes,
    has_invisible_unicode,
    normalize_str,
)

DEFAULT_MAX_ARG_REGEX_CHARS = 4096
MAX_REGEX_PATTERN_CHARS = 1024
MAX_DENY_WALK_DEPTH = 64

_ALL_ASCII_MASK = (1 << 128) - 1


def _chars_mask(chars: str) -> int:
    mask = 0
    for ch in chars:
        cp = ord(ch)
        if cp < 128:
            mask |= 1 << cp
    return mask


_ASCII_DIGITS_MASK = _chars_mask("0123456789")
_ASCII_WORD_MASK = _chars_mask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_ASCII_SPACE_MASK = _chars_mask(" \t\n\r\f\v")
_SINGLE_ESCAPES: dict[str, str] = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
}


class UnsafeRegexError(ValueError):
    """Raised when a configured regex pattern fails validation or ReDoS safety checks."""


@dataclass(frozen=True)
class _CharSet:
    ascii_mask: int = 0
    other_non_ascii: bool = False
    unicode_word: bool = False
    unicode_digit: bool = False
    unicode_space: bool = False

    @classmethod
    def wildcard(cls) -> _CharSet:
        return cls(
            ascii_mask=_ALL_ASCII_MASK,
            other_non_ascii=True,
            unicode_word=True,
            unicode_digit=True,
            unicode_space=True,
        )

    @classmethod
    def single(cls, cp: int, *, ignorecase: bool = False) -> _CharSet:
        if cp < 128:
            mask = 1 << cp
            if ignorecase:
                ch = chr(cp)
                lo = ch.lower()
                up = ch.upper()
                if lo.isascii():
                    mask |= 1 << ord(lo)
                if up.isascii():
                    mask |= 1 << ord(up)
            return cls(ascii_mask=mask)
        return cls(
            other_non_ascii=True,
            unicode_word=True,
            unicode_digit=True,
            unicode_space=True,
        )

    def union(self, other: _CharSet) -> _CharSet:
        return _CharSet(
            ascii_mask=self.ascii_mask | other.ascii_mask,
            other_non_ascii=self.other_non_ascii or other.other_non_ascii,
            unicode_word=self.unicode_word or other.unicode_word,
            unicode_digit=self.unicode_digit or other.unicode_digit,
            unicode_space=self.unicode_space or other.unicode_space,
        )

    def overlaps(self, other: _CharSet) -> bool:
        if (self.ascii_mask & other.ascii_mask) != 0:
            return True
        if self.other_non_ascii and other.other_non_ascii:
            return True
        if (self.unicode_word and (other.unicode_word or other.other_non_ascii)) or (
            other.unicode_word and self.other_non_ascii
        ):
            return True
        if (self.unicode_digit and (other.unicode_digit or other.unicode_word or other.other_non_ascii)) or (
            other.unicode_digit and (self.unicode_word or self.other_non_ascii)
        ):
            return True
        if (self.unicode_space and (other.unicode_space or other.other_non_ascii)) or (
            other.unicode_space and self.other_non_ascii
        ):
            return True
        return False


_WILDCARD_SET = _CharSet.wildcard()
_DIGIT_SET = _CharSet(ascii_mask=_ASCII_DIGITS_MASK, unicode_digit=True)
_NON_DIGIT_SET = _CharSet(
    ascii_mask=_ALL_ASCII_MASK ^ _ASCII_DIGITS_MASK,
    other_non_ascii=True,
    unicode_word=True,
    unicode_space=True,
)
_WORD_SET = _CharSet(ascii_mask=_ASCII_WORD_MASK, unicode_word=True, unicode_digit=True)
_NON_WORD_SET = _CharSet(
    ascii_mask=_ALL_ASCII_MASK ^ _ASCII_WORD_MASK,
    other_non_ascii=True,
    unicode_space=True,
)
_SPACE_SET = _CharSet(ascii_mask=_ASCII_SPACE_MASK, unicode_space=True)
_NON_SPACE_SET = _CharSet(
    ascii_mask=_ALL_ASCII_MASK ^ _ASCII_SPACE_MASK,
    other_non_ascii=True,
    unicode_word=True,
    unicode_digit=True,
)


@dataclass(frozen=True)
class _Quantifier:
    min_rep: int
    max_rep: int | None

    @property
    def is_repeating(self) -> bool:
        return self.max_rep is None or self.max_rep >= 2

    @property
    def is_unbounded(self) -> bool:
        return self.max_rep is None

    @property
    def is_variable_length(self) -> bool:
        return self.max_rep is None or self.min_rep != self.max_rep


@dataclass(frozen=True)
class _AtomSummary:
    can_match_empty: bool
    is_zero_width: bool
    first_chars: _CharSet
    all_chars: _CharSet
    has_unbounded: bool
    has_variable_quantifier: bool
    has_backref: bool
    quant: _Quantifier | None = None


@dataclass(frozen=True)
class _BranchSummary:
    can_match_empty: bool
    first_chars: _CharSet
    all_chars: _CharSet
    has_unbounded: bool
    has_variable_quantifier: bool
    has_backref: bool


def _read_escape_cp(pattern: str, pos: int, *, in_class: bool) -> tuple[int | None, _CharSet | None, str, int]:
    """
    Decode an escape sequence starting at `pattern[pos]` (right after `\\`).
    Returns `(literal_cp, charset_or_none, kind, next_pos)`.
    `kind` is one of `"char"`, `"class"`, `"backref"`, `"anchor"`.
    """
    if pos >= len(pattern):
        raise UnsafeRegexError("Trailing backslash in regex pattern.")
    ch = pattern[pos]
    pos += 1

    if not in_class and ch in ("A", "Z", "b", "B"):
        return None, None, "anchor", pos
    if ch == "d":
        return None, _DIGIT_SET, "class", pos
    if ch == "D":
        return None, _NON_DIGIT_SET, "class", pos
    if ch == "w":
        return None, _WORD_SET, "class", pos
    if ch == "W":
        return None, _NON_WORD_SET, "class", pos
    if ch == "s":
        return None, _SPACE_SET, "class", pos
    if ch == "S":
        return None, _NON_SPACE_SET, "class", pos

    if ch in ("x", "u", "U"):
        width = 2 if ch == "x" else (4 if ch == "u" else 8)
        hex_part = pattern[pos : pos + width]
        if len(hex_part) != width:
            raise UnsafeRegexError("Malformed hex/unicode escape in regex pattern.")
        return int(hex_part, 16), None, "char", pos + width

    if ch == "N" and pos < len(pattern) and pattern[pos] == "{":
        end_brace = pattern.find("}", pos + 1)
        if end_brace == -1:
            raise UnsafeRegexError("Unclosed named Unicode escape in regex pattern.")
        # Validated already by re.compile; non-ASCII/named char conservatively treated as non-ASCII char.
        return 0x100, None, "char", end_brace + 1

    if ch.isdigit():
        if ch == "0":
            digits = "0"
            while len(digits) < 3 and pos < len(pattern) and pattern[pos] in "01234567":
                digits += pattern[pos]
                pos += 1
            return int(digits, 8), None, "char", pos
        # 1..9: either 3-digit octal (\100..\377) or 1..2 digit backref (\1..\99)
        if (
            not in_class
            and pos + 1 < len(pattern)
            and ch in "123"
            and pattern[pos] in "01234567"
            and pattern[pos + 1] in "01234567"
        ):
            val = int(ch + pattern[pos : pos + 2], 8)
            return val, None, "char", pos + 2
        if not in_class:
            if pos < len(pattern) and pattern[pos].isdigit():
                pos += 1
            return None, _WILDCARD_SET, "backref", pos
        if pos + 1 < len(pattern) and pattern[pos] in "01234567" and pattern[pos + 1] in "01234567":
            val = int(ch + pattern[pos : pos + 2], 8)
            return val, None, "char", pos + 2
        raise UnsafeRegexError("Octal escape out of range in character class.")

    if ch in _SINGLE_ESCAPES:
        return ord(_SINGLE_ESCAPES[ch]), None, "char", pos
    return ord(ch), None, "char", pos


def _parse_char_class(pattern: str, pos: int, *, ignorecase: bool) -> tuple[_CharSet, int]:
    """Parse `[...]` starting just after `[` and return `(_CharSet, next_pos)`."""
    negated = False
    if pos < len(pattern) and pattern[pos] == "^":
        negated = True
        pos += 1

    items: list[tuple[int | None, _CharSet | None]] = []
    first = True
    while pos < len(pattern):
        ch = pattern[pos]
        if ch == "]" and not first:
            pos += 1
            break
        first = False
        if ch == "\\":
            cp, cset, _kind, pos = _read_escape_cp(pattern, pos + 1, in_class=True)
            items.append((cp, cset))
        else:
            items.append((ord(ch), None))
            pos += 1

        # Check range `a-z`
        if items[-1][0] is not None and pos + 1 < len(pattern) and pattern[pos] == "-" and pattern[pos + 1] != "]":
            start_cp = items[-1][0]
            if pattern[pos + 1] == "\\":
                end_cp, end_cset, _kind, next_pos = _read_escape_cp(pattern, pos + 2, in_class=True)
            else:
                end_cp, end_cset, next_pos = ord(pattern[pos + 1]), None, pos + 2
            if start_cp is not None and end_cp is not None and end_cset is None and start_cp <= end_cp:
                items.pop()
                if end_cp - start_cp <= 256:
                    for code in range(start_cp, end_cp + 1):
                        items.append((code, None))
                else:
                    items.append((None, _WILDCARD_SET))
                pos = next_pos

    combined = _CharSet()
    for cp, cset in items:
        if cset is not None:
            combined = combined.union(cset)
        elif cp is not None:
            combined = combined.union(_CharSet.single(cp, ignorecase=ignorecase))

    if negated:
        return (
            _CharSet(
                ascii_mask=_ALL_ASCII_MASK ^ combined.ascii_mask,
                other_non_ascii=True,
                unicode_word=True,
                unicode_digit=True,
                unicode_space=True,
            ),
            pos,
        )
    return combined, pos


def _parse_quantifier(pattern: str, pos: int) -> tuple[_Quantifier | None, int]:
    """Parse `*`, `+`, `?`, or `{m,n}` (plus optional lazy/possessive suffix) if present at `pos`."""
    if pos >= len(pattern):
        return None, pos
    ch = pattern[pos]
    quant: _Quantifier | None = None
    next_pos = pos

    if ch == "*":
        quant = _Quantifier(0, None)
        next_pos = pos + 1
    elif ch == "+":
        quant = _Quantifier(1, None)
        next_pos = pos + 1
    elif ch == "?":
        quant = _Quantifier(0, 1)
        next_pos = pos + 1
    elif ch == "{":
        match = re.match(r"\{(\d*)(?:,(\d*))?\}", pattern[pos:])
        if match is not None and (match.group(1) != "" or match.group(2) is not None):
            min_s, max_s = match.group(1), match.group(2)
            if min_s != "" or (max_s is not None and max_s != ""):
                min_rep = int(min_s) if min_s else 0
                if max_s is None:
                    max_rep: int | None = min_rep
                elif max_s == "":
                    max_rep = None
                else:
                    max_rep = int(max_s)
                quant = _Quantifier(min_rep, max_rep)
                next_pos = pos + match.end()

    if quant is None:
        return None, pos
    if next_pos < len(pattern) and pattern[next_pos] in ("?", "+"):
        next_pos += 1
    return quant, next_pos


def _parse_group_header(pattern: str, pos: int, ignorecase: bool) -> tuple[str, bool, bool, int]:
    """
    Parse group opening header after `(`.
    Returns `(group_kind, child_ignorecase, is_flag_only_directive, next_pos)`.
    `group_kind` is `"normal"` | `"lookaround"` | `"backref"` | `"comment"` | `"flags"`.
    """
    if pos >= len(pattern) or pattern[pos] != "?":
        return "normal", ignorecase, False, pos
    pos += 1
    if pos >= len(pattern):
        return "normal", ignorecase, False, pos

    marker = pattern[pos]
    if marker == "#":
        close = pattern.find(")", pos + 1)
        if close == -1:
            raise UnsafeRegexError("Unclosed regex comment group.")
        return "comment", ignorecase, True, close + 1
    if marker == ":":
        return "normal", ignorecase, False, pos + 1
    if marker == ">":
        # Atomic groups do not grant a nesting escape hatch.
        return "normal", ignorecase, False, pos + 1
    if marker in ("=", "!"):
        return "lookaround", ignorecase, False, pos + 1
    if marker == "<":
        if pos + 1 < len(pattern) and pattern[pos + 1] in ("=", "!"):
            return "lookaround", ignorecase, False, pos + 2
        return "normal", ignorecase, False, pos + 1
    if marker == "P":
        if pos + 1 < len(pattern) and pattern[pos + 1] == "=":
            close = pattern.find(")", pos + 2)
            if close == -1:
                raise UnsafeRegexError("Unclosed named backreference.")
            return "backref", ignorecase, False, close + 1
        if pos + 1 < len(pattern) and pattern[pos + 1] == "<":
            close = pattern.find(">", pos + 2)
            if close == -1:
                raise UnsafeRegexError("Unclosed named group.")
            return "normal", ignorecase, False, close + 1
    if marker == "(":
        close = pattern.find(")", pos + 1)
        if close == -1:
            raise UnsafeRegexError("Unclosed conditional group condition.")
        return "normal", ignorecase, False, close + 1

    # Inline flags: (?aiLmsux) or (?imsx-imsx:...)
    flag_end = pos
    add_i = False
    remove_i = False
    in_minus = False
    while flag_end < len(pattern) and pattern[flag_end] in "aiLmsux-":
        fl = pattern[flag_end]
        if fl == "-":
            in_minus = True
        elif fl == "i":
            if in_minus:
                remove_i = True
            else:
                add_i = True
        flag_end += 1

    next_ignorecase = (ignorecase or add_i) and not remove_i
    if flag_end < len(pattern) and pattern[flag_end] == ")":
        return "flags", next_ignorecase, True, flag_end + 1
    if flag_end < len(pattern) and pattern[flag_end] == ":":
        return "normal", next_ignorecase, False, flag_end + 1
    return "normal", ignorecase, False, pos


def _summarize_branch(atoms: list[_AtomSummary]) -> _BranchSummary:
    if not atoms:
        return _BranchSummary(
            can_match_empty=True,
            first_chars=_CharSet(),
            all_chars=_CharSet(),
            has_unbounded=False,
            has_variable_quantifier=False,
            has_backref=False,
        )

    can_match_empty = True
    first_chars = _CharSet()
    all_chars = _CharSet()
    has_unbounded = False
    has_variable_quantifier = False
    has_backref = False
    collecting_first = True

    last_unbounded_chars: _CharSet | None = None

    for atom in atoms:
        has_unbounded = has_unbounded or atom.has_unbounded
        has_variable_quantifier = has_variable_quantifier or atom.has_variable_quantifier
        has_backref = has_backref or atom.has_backref
        all_chars = all_chars.union(atom.all_chars)

        if collecting_first and not atom.is_zero_width:
            first_chars = first_chars.union(atom.first_chars)
            if not atom.can_match_empty:
                collecting_first = False

        if not atom.can_match_empty:
            can_match_empty = False

        if atom.quant is not None and atom.quant.is_unbounded:
            if last_unbounded_chars is not None and last_unbounded_chars.overlaps(atom.all_chars):
                raise UnsafeRegexError("Regex pattern rejected: adjacent overlapping unbounded quantifiers risk ReDoS.")
            last_unbounded_chars = (
                atom.all_chars if last_unbounded_chars is None else last_unbounded_chars.union(atom.all_chars)
            )
        elif not atom.can_match_empty:
            # A mandatory non-empty atom separates adjacent unbounded quantifiers.
            last_unbounded_chars = None

    return _BranchSummary(
        can_match_empty=can_match_empty,
        first_chars=first_chars,
        all_chars=all_chars,
        has_unbounded=has_unbounded,
        has_variable_quantifier=has_variable_quantifier,
        has_backref=has_backref,
    )


def _validate_group_body(
    branches: list[_BranchSummary],
    quant: _Quantifier | None,
) -> tuple[bool, bool, _CharSet, _CharSet, bool, bool, bool]:
    any_unbounded = any(b.has_unbounded for b in branches)
    any_variable = any(b.has_variable_quantifier for b in branches)
    any_backref = any(b.has_backref for b in branches)
    any_empty = any(b.can_match_empty for b in branches)

    if quant is not None and quant.is_repeating:
        if any_unbounded:
            raise UnsafeRegexError("Regex pattern rejected: nested unbounded quantifier inside repeating group.")
        if any_backref:
            raise UnsafeRegexError("Regex pattern rejected: backreference inside repeating group.")
        if quant.is_unbounded:
            if any_variable:
                raise UnsafeRegexError("Regex pattern rejected: variable-length quantifier inside unbounded group.")
            if len(branches) >= 2:
                if any_empty:
                    raise UnsafeRegexError("Regex pattern rejected: empty-matching alternation inside unbounded group.")
                for idx, branch in enumerate(branches):
                    for other in branches[idx + 1 :]:
                        if branch.first_chars.overlaps(other.first_chars):
                            raise UnsafeRegexError(
                                "Regex pattern rejected: overlapping alternation branches inside unbounded group."
                            )

    first_chars = _CharSet()
    all_chars = _CharSet()
    for branch in branches:
        first_chars = first_chars.union(branch.first_chars)
        all_chars = all_chars.union(branch.all_chars)

    has_unbounded = any_unbounded or (quant is not None and quant.is_unbounded)
    has_variable = any_variable or (quant is not None and quant.is_variable_length)
    can_match_empty = any_empty or (quant is not None and quant.min_rep == 0)
    return can_match_empty, False, first_chars, all_chars, has_unbounded, has_variable, any_backref


def _parse_pattern_branches(
    pattern: str,
    pos: int,
    *,
    stop_on_close_paren: bool,
    ignorecase: bool,
) -> tuple[list[_BranchSummary], int]:
    branches: list[_BranchSummary] = []
    atoms: list[_AtomSummary] = []

    while pos < len(pattern):
        ch = pattern[pos]
        if stop_on_close_paren and ch == ")":
            pos += 1
            branches.append(_summarize_branch(atoms))
            return branches, pos
        if ch == "|":
            branches.append(_summarize_branch(atoms))
            atoms = []
            pos += 1
            continue

        atom: _AtomSummary | None = None
        if ch == "(":
            group_kind, child_ic, is_directive, next_pos = _parse_group_header(pattern, pos + 1, ignorecase)
            if group_kind == "flags":
                ignorecase = child_ic
                pos = next_pos
                continue
            if group_kind == "comment":
                pos = next_pos
                continue
            if group_kind == "backref":
                quant, pos = _parse_quantifier(pattern, next_pos)
                if quant is not None and quant.is_repeating:
                    raise UnsafeRegexError("Regex pattern rejected: repeating backreference risks ReDoS.")
                atom = _AtomSummary(
                    can_match_empty=(quant is not None and quant.min_rep == 0),
                    is_zero_width=False,
                    first_chars=_WILDCARD_SET,
                    all_chars=_WILDCARD_SET,
                    has_unbounded=(quant is not None and quant.is_unbounded),
                    has_variable_quantifier=(quant is not None and quant.is_variable_length),
                    has_backref=True,
                    quant=quant,
                )
            else:
                inner_branches, pos = _parse_pattern_branches(
                    pattern,
                    next_pos,
                    stop_on_close_paren=True,
                    ignorecase=child_ic,
                )
                quant, pos = _parse_quantifier(pattern, pos)
                if group_kind == "lookaround":
                    any_unbounded = any(b.has_unbounded for b in inner_branches)
                    any_var = any(b.has_variable_quantifier for b in inner_branches)
                    any_backref = any(b.has_backref for b in inner_branches)
                    atom = _AtomSummary(
                        can_match_empty=True,
                        is_zero_width=True,
                        first_chars=_CharSet(),
                        all_chars=_CharSet(),
                        has_unbounded=any_unbounded or (quant is not None and quant.is_unbounded),
                        has_variable_quantifier=any_var or (quant is not None and quant.is_variable_length),
                        has_backref=any_backref,
                        quant=quant,
                    )
                else:
                    cme, zw, fc, ac, hu, hv, hb = _validate_group_body(inner_branches, quant)
                    atom = _AtomSummary(
                        can_match_empty=cme,
                        is_zero_width=zw,
                        first_chars=fc,
                        all_chars=ac,
                        has_unbounded=hu,
                        has_variable_quantifier=hv,
                        has_backref=hb,
                        quant=quant,
                    )
        elif ch == "[":
            cset, next_pos = _parse_char_class(pattern, pos + 1, ignorecase=ignorecase)
            quant, pos = _parse_quantifier(pattern, next_pos)
            atom = _AtomSummary(
                can_match_empty=(quant is not None and quant.min_rep == 0),
                is_zero_width=False,
                first_chars=cset,
                all_chars=cset,
                has_unbounded=(quant is not None and quant.is_unbounded),
                has_variable_quantifier=(quant is not None and quant.is_variable_length),
                has_backref=False,
                quant=quant,
            )
        elif ch == "\\":
            cp, esc_set, kind, next_pos = _read_escape_cp(pattern, pos + 1, in_class=False)
            quant, pos = _parse_quantifier(pattern, next_pos)
            if kind == "anchor":
                atom = _AtomSummary(
                    can_match_empty=True,
                    is_zero_width=True,
                    first_chars=_CharSet(),
                    all_chars=_CharSet(),
                    has_unbounded=(quant is not None and quant.is_unbounded),
                    has_variable_quantifier=(quant is not None and quant.is_variable_length),
                    has_backref=False,
                    quant=quant,
                )
            elif kind == "backref":
                if quant is not None and quant.is_repeating:
                    raise UnsafeRegexError("Regex pattern rejected: repeating backreference risks ReDoS.")
                atom = _AtomSummary(
                    can_match_empty=(quant is not None and quant.min_rep == 0),
                    is_zero_width=False,
                    first_chars=_WILDCARD_SET,
                    all_chars=_WILDCARD_SET,
                    has_unbounded=(quant is not None and quant.is_unbounded),
                    has_variable_quantifier=(quant is not None and quant.is_variable_length),
                    has_backref=True,
                    quant=quant,
                )
            else:
                char_set = (
                    esc_set
                    if esc_set is not None
                    else _CharSet.single(cp if cp is not None else 0, ignorecase=ignorecase)
                )
                atom = _AtomSummary(
                    can_match_empty=(quant is not None and quant.min_rep == 0),
                    is_zero_width=False,
                    first_chars=char_set,
                    all_chars=char_set,
                    has_unbounded=(quant is not None and quant.is_unbounded),
                    has_variable_quantifier=(quant is not None and quant.is_variable_length),
                    has_backref=False,
                    quant=quant,
                )
        elif ch in ("^", "$"):
            quant, pos = _parse_quantifier(pattern, pos + 1)
            atom = _AtomSummary(
                can_match_empty=True,
                is_zero_width=True,
                first_chars=_CharSet(),
                all_chars=_CharSet(),
                has_unbounded=(quant is not None and quant.is_unbounded),
                has_variable_quantifier=(quant is not None and quant.is_variable_length),
                has_backref=False,
                quant=quant,
            )
        elif ch == ".":
            quant, pos = _parse_quantifier(pattern, pos + 1)
            atom = _AtomSummary(
                can_match_empty=(quant is not None and quant.min_rep == 0),
                is_zero_width=False,
                first_chars=_WILDCARD_SET,
                all_chars=_WILDCARD_SET,
                has_unbounded=(quant is not None and quant.is_unbounded),
                has_variable_quantifier=(quant is not None and quant.is_variable_length),
                has_backref=False,
                quant=quant,
            )
        else:
            quant, pos = _parse_quantifier(pattern, pos + 1)
            char_set = _CharSet.single(ord(ch), ignorecase=ignorecase)
            atom = _AtomSummary(
                can_match_empty=(quant is not None and quant.min_rep == 0),
                is_zero_width=False,
                first_chars=char_set,
                all_chars=char_set,
                has_unbounded=(quant is not None and quant.is_unbounded),
                has_variable_quantifier=(quant is not None and quant.is_variable_length),
                has_backref=False,
                quant=quant,
            )

        if atom is not None:
            atoms.append(atom)

    if stop_on_close_paren:
        raise UnsafeRegexError("Unclosed group in regex pattern.")
    branches.append(_summarize_branch(atoms))
    return branches, pos


def validate_safe_regex(pattern: str) -> None:
    """
    Validate regex syntax and reject nested/overlapping unbounded quantifiers (ReDoS).

    Raises `UnsafeRegexError` (a `ValueError`) if the pattern is invalid, oversized,
    or contains backtracking-prone quantifier structures.
    """
    if not isinstance(pattern, str):
        raise UnsafeRegexError("Regex pattern must be a string.")
    if len(pattern) > MAX_REGEX_PATTERN_CHARS:
        raise UnsafeRegexError(f"Regex pattern exceeds maximum allowed length of {MAX_REGEX_PATTERN_CHARS} characters.")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise UnsafeRegexError(f"Invalid regex pattern: {exc}") from exc

    if compiled.flags & re.VERBOSE:
        raise UnsafeRegexError("Verbose (?x) regex mode is not supported in policy argument rules.")

    ignorecase = bool(compiled.flags & re.IGNORECASE)
    _parse_pattern_branches(pattern, 0, stop_on_close_paren=False, ignorecase=ignorecase)


def compile_safe_regex(pattern: str) -> re.Pattern[str]:
    """Validate `pattern` against ReDoS constraints and compile it once."""
    validate_safe_regex(pattern)
    return re.compile(pattern)


@dataclass(frozen=True)
class CompiledArgRules:
    """Pre-compiled, immutable per-tool argument-name and regex policy rules."""

    allowed_arg_names: frozenset[str] | None = None
    allow_regexes: tuple[tuple[str, re.Pattern[str]], ...] = field(default_factory=tuple)
    deny_regexes: tuple[tuple[str, re.Pattern[str]], ...] = field(default_factory=tuple)
    max_arg_chars: int = DEFAULT_MAX_ARG_REGEX_CHARS

    @property
    def is_empty(self) -> bool:
        return self.allowed_arg_names is None and not self.allow_regexes and not self.deny_regexes


@dataclass(frozen=True)
class ArgRuleResult:
    """Deterministic fail-closed evaluation outcome from shared argument rules."""

    allowed: bool
    violation: Literal["none", "undeclared_argument", "arg_regex"] = "none"
    reason: str = ""


def compile_arg_rules(
    *,
    allowed_arg_names: Collection[str] | None = None,
    arg_regex_rules: Mapping[str, str] | None = None,
    arg_deny_regex_rules: Mapping[str, str] | None = None,
    max_arg_chars: int = DEFAULT_MAX_ARG_REGEX_CHARS,
) -> CompiledArgRules:
    """Validate and compile argument allowlists and allow/deny regex rules."""
    if isinstance(max_arg_chars, bool) or not isinstance(max_arg_chars, int) or max_arg_chars < 1:
        raise ValueError("max_arg_chars must be a positive integer.")

    compiled_names: frozenset[str] | None = None
    if allowed_arg_names is not None:
        cleaned_names: set[str] = set()
        for name in allowed_arg_names:
            if not isinstance(name, str) or not name.strip():
                raise ValueError("allowed_arg_names entries must be non-empty strings.")
            cleaned_names.add(name)
        compiled_names = frozenset(cleaned_names)

    compiled_allow: list[tuple[str, re.Pattern[str]]] = []
    if arg_regex_rules:
        for arg_name, pattern in arg_regex_rules.items():
            if not isinstance(arg_name, str) or not arg_name.strip():
                raise ValueError("arg_regex_rules argument keys must be non-empty strings.")
            if not isinstance(pattern, str):
                raise ValueError(f"Invalid arg_regex_rules pattern for {arg_name!r}: expected string.")
            try:
                compiled_allow.append((arg_name, compile_safe_regex(pattern)))
            except UnsafeRegexError as exc:
                raise UnsafeRegexError(f"Invalid arg_regex_rules pattern for {arg_name!r}: {exc}") from exc

    compiled_deny: list[tuple[str, re.Pattern[str]]] = []
    if arg_deny_regex_rules:
        for arg_name, pattern in arg_deny_regex_rules.items():
            if not isinstance(arg_name, str) or not arg_name.strip():
                raise ValueError("arg_deny_regex_rules argument keys must be non-empty strings.")
            if not isinstance(pattern, str):
                raise ValueError(f"Invalid arg_deny_regex_rules pattern for {arg_name!r}: expected string.")
            try:
                compiled_deny.append((arg_name, compile_safe_regex(pattern)))
            except UnsafeRegexError as exc:
                raise UnsafeRegexError(f"Invalid arg_deny_regex_rules pattern for {arg_name!r}: {exc}") from exc

    return CompiledArgRules(
        allowed_arg_names=compiled_names,
        allow_regexes=tuple(compiled_allow),
        deny_regexes=tuple(compiled_deny),
        max_arg_chars=max_arg_chars,
    )


def evaluate_arg_names(
    arguments: Mapping[str, object],
    rules: CompiledArgRules,
    *,
    implicit_allowed: frozenset[str] = frozenset(),
) -> ArgRuleResult:
    """Enforce `allowed_arg_names` allowlist on top-level `arguments` keys."""
    if rules.allowed_arg_names is None:
        return ArgRuleResult(allowed=True)
    permitted = rules.allowed_arg_names | implicit_allowed
    undeclared = [key for key in arguments if key not in permitted]
    if undeclared:
        return ArgRuleResult(
            allowed=False,
            violation="undeclared_argument",
            reason=f"{len(undeclared)} argument(s) not declared in allowed_arg_names.",
        )
    return ArgRuleResult(allowed=True)


def _check_allow_regex_str(
    val: str,
    *,
    label: str,
    pattern: re.Pattern[str],
    max_arg_chars: int,
) -> str | None:
    if len(val) > max_arg_chars:
        return f"Argument '{label}' exceeds maximum allowed regex inspection length of {max_arg_chars} characters."
    if has_invisible_unicode(val):
        return f"Argument '{label}' contains invisible Unicode characters."
    norm_val = normalize_str(val)
    if len(norm_val) > max_arg_chars:
        return f"Argument '{label}' exceeds maximum allowed regex inspection length of {max_arg_chars} characters."
    # Forwarded bytes are exact; rejecting non-NFKC input blocks compatibility-character bypasses.
    if norm_val != val:
        return f"Argument '{label}' is not in Unicode NFKC normal form."
    if pattern.fullmatch(val) is None:
        return f"Argument '{label}' failed required regex constraint."
    return None


def _check_deny_text(
    text: str,
    *,
    location: str,
    pattern: re.Pattern[str],
    max_arg_chars: int,
    label_kind: Literal["Argument", "Argument key"],
) -> str | None:
    if len(text) > max_arg_chars:
        return (
            f"{label_kind} '{location}' exceeds maximum allowed regex inspection length of {max_arg_chars} characters."
        )
    norm_val = normalize_str(text)
    if len(norm_val) > max_arg_chars:
        return (
            f"{label_kind} '{location}' exceeds maximum allowed regex inspection length of {max_arg_chars} characters."
        )
    if pattern.search(text) is not None or (norm_val != text and pattern.search(norm_val) is not None):
        suffix = "key " if label_kind == "Argument key" else ""
        return f"Argument '{location}' {suffix}matched blocked regex constraint."
    return None


def _find_deny_regex_hit(
    node: object,
    *,
    location: str,
    pattern: re.Pattern[str],
    max_arg_chars: int,
    depth: int = 0,
) -> str | None:
    if depth > MAX_DENY_WALK_DEPTH:
        return (
            f"Argument '{location}' exceeded maximum nesting depth ({MAX_DENY_WALK_DEPTH}) for deny regex inspection."
        )
    if isinstance(node, str):
        return _check_deny_text(
            node,
            location=location,
            pattern=pattern,
            max_arg_chars=max_arg_chars,
            label_kind="Argument",
        )
    if isinstance(node, list):
        for idx, item in enumerate(node):
            hit = _find_deny_regex_hit(
                item,
                location=f"{location}[{idx}]",
                pattern=pattern,
                max_arg_chars=max_arg_chars,
                depth=depth + 1,
            )
            if hit is not None:
                return hit
        return None
    if isinstance(node, dict):
        for child_key, child_val in node.items():
            if not isinstance(child_key, str):
                return f"Argument '{location}' contains non-string key."
            key_hit = _check_deny_text(
                child_key,
                location=f"{location}.{child_key}",
                pattern=pattern,
                max_arg_chars=max_arg_chars,
                label_kind="Argument key",
            )
            if key_hit is not None:
                return key_hit
            hit = _find_deny_regex_hit(
                child_val,
                location=f"{location}.{child_key}",
                pattern=pattern,
                max_arg_chars=max_arg_chars,
                depth=depth + 1,
            )
            if hit is not None:
                return hit
        return None
    if node is None or isinstance(node, bool | int | float):
        try:
            serialized = exact_json_bytes(node).decode("utf-8")
        except (TypeError, ValueError) as exc:
            return f"Argument '{location}' failed canonical JSON encoding for deny regex inspection: {exc}"
        return _check_deny_text(
            serialized,
            location=location,
            pattern=pattern,
            max_arg_chars=max_arg_chars,
            label_kind="Argument",
        )
    return f"Argument '{location}' has unsupported type '{type(node).__name__}' for deny regex inspection."


def evaluate_regex_rules(arguments: Mapping[str, object], rules: CompiledArgRules) -> ArgRuleResult:
    """Enforce compiled allow (`fullmatch`) and deny (`search` across raw + NFKC) regex rules."""
    for key, allow_pattern in rules.allow_regexes:
        if key not in arguments:
            return ArgRuleResult(
                allowed=False,
                violation="arg_regex",
                reason=f"Missing required argument '{key}' for regex policy rule.",
            )
        val = arguments[key]
        if isinstance(val, str):
            err = _check_allow_regex_str(
                val,
                label=key,
                pattern=allow_pattern,
                max_arg_chars=rules.max_arg_chars,
            )
            if err is not None:
                return ArgRuleResult(allowed=False, violation="arg_regex", reason=err)
        elif isinstance(val, list):
            if not val:
                return ArgRuleResult(
                    allowed=False,
                    violation="arg_regex",
                    reason=f"Argument '{key}' list cannot be empty for regex policy validation.",
                )
            for idx, item in enumerate(val):
                if not isinstance(item, str):
                    return ArgRuleResult(
                        allowed=False,
                        violation="arg_regex",
                        reason=f"Argument '{key}[{idx}]' must be a string for regex policy validation.",
                    )
                err = _check_allow_regex_str(
                    item,
                    label=f"{key}[{idx}]",
                    pattern=allow_pattern,
                    max_arg_chars=rules.max_arg_chars,
                )
                if err is not None:
                    return ArgRuleResult(allowed=False, violation="arg_regex", reason=err)
        else:
            return ArgRuleResult(
                allowed=False,
                violation="arg_regex",
                reason=f"Argument '{key}' must be a string or list of strings for regex policy validation.",
            )

    for key, deny_pattern in rules.deny_regexes:
        if key not in arguments:
            continue
        val = arguments[key]
        if not isinstance(val, str | list | dict):
            return ArgRuleResult(
                allowed=False,
                violation="arg_regex",
                reason=f"Argument '{key}' must be a string, list, or object for deny regex inspection.",
            )
        hit = _find_deny_regex_hit(
            val,
            location=key,
            pattern=deny_pattern,
            max_arg_chars=rules.max_arg_chars,
        )
        if hit is not None:
            return ArgRuleResult(allowed=False, violation="arg_regex", reason=hit)

    return ArgRuleResult(allowed=True)


def evaluate_arg_rules(
    arguments: Mapping[str, object],
    rules: CompiledArgRules,
    *,
    implicit_allowed: frozenset[str] = frozenset(),
) -> ArgRuleResult:
    """Run declared-argument allowlist followed by compiled allow/deny regex rules."""
    names_result = evaluate_arg_names(arguments, rules, implicit_allowed=implicit_allowed)
    if not names_result.allowed:
        return names_result
    return evaluate_regex_rules(arguments, rules)
