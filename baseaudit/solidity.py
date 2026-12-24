"""A dependency-free, offset-preserving Solidity reader.

It is not a full compiler front end. It is a careful lexer plus a structural
scanner that yields contracts, functions, modifiers and state variables with
exact source offsets, so detectors can report real file:line locations and
never match inside comments or string literals.
"""

from __future__ import annotations

import bisect
import dataclasses
import re
from typing import Dict, List, Optional, Sequence, Tuple

_IDENT = r"[A-Za-z_$][A-Za-z0-9_$]*"

_KEYWORDS = {
    "public", "external", "internal", "private", "view", "pure", "payable",
    "virtual", "override", "returns", "constant", "immutable", "memory",
    "storage", "calldata", "nonpayable",
}


def strip_comments_and_strings(src: str) -> str:
    """Return src with comments and string bodies blanked out.

    The result has exactly the same length as the input and keeps every
    newline, so an offset in the stripped text is an offset in the original.
    """

    out = list(src)
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            j = i
            while j < n and src[j] != "\n":
                out[j] = " "
                j += 1
            i = j
        elif ch == "/" and i + 1 < n and src[i + 1] == "*":
            j = i
            while j < n and not (src[j] == "*" and j + 1 < n and src[j + 1] == "/"):
                if src[j] != "\n":
                    out[j] = " "
                j += 1
            while j < n and j < i + 2 + (j - i):
                out[j] = " "
                j += 1
                if j - 1 >= 0 and src[j - 1] == "/" and j - 2 >= 0 and src[j - 2] == "*":
                    break
            i = j
        elif ch in "\"'":
            quote = ch
            j = i + 1
            while j < n:
                if src[j] == "\\" and j + 1 < n:
                    out[j] = " "
                    out[j + 1] = " "
                    j += 2
                    continue
                if src[j] == quote:
                    break
                if src[j] != "\n":
                    out[j] = " "
                j += 1
            i = j + 1
        else:
            i += 1
    return "".join(out)


def match_delimiter(code: str, open_index: int) -> int:
    """Index of the delimiter closing code[open_index], or -1."""

    pairs = {"(": ")", "[": "]", "{": "}"}
    opener = code[open_index]
    closer = pairs.get(opener)
    if closer is None:
        return -1
    depth = 0
    for i in range(open_index, len(code)):
        ch = code[i]
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i
    return -1


@dataclasses.dataclass
class StateVar:
    name: str
    type: str
    visibility: str
    is_constant: bool
    is_immutable: bool
    offset: int
    line: int

    @property
    def is_dynamic_array(self) -> bool:
        return bool(re.search(r"\[\s*\]", self.type))


@dataclasses.dataclass
class FunctionDef:
    name: str
    kind: str  # function | constructor | fallback | receive | modifier
    contract: str
    offset: int
    line: int
    header: str
    params: str
    modifiers: Tuple[str, ...]
    visibility: str
    mutability: str
    body: str
    body_offset: int
    has_body: bool

    @property
    def is_constructor(self) -> bool:
        return self.kind == "constructor"

    @property
    def is_externally_callable(self) -> bool:
        return self.visibility in ("public", "external") and not self.is_constructor

    @property
    def is_state_changing(self) -> bool:
        return self.mutability not in ("view", "pure") and self.has_body

    def has_modifier(self, *names: str) -> bool:
        lowered = {m.lower() for m in self.modifiers}
        return any(name.lower() in lowered for name in names)


@dataclasses.dataclass
class ContractDef:
    name: str
    kind: str
    is_abstract: bool
    bases: Tuple[str, ...]
    offset: int
    line: int
    body_offset: int
    body_end: int
    state_vars: List[StateVar]
    functions: List[FunctionDef]

    def var(self, name: str) -> Optional[StateVar]:
        for sv in self.state_vars:
            if sv.name == name:
                return sv
        return None

    def function(self, name: str) -> Optional[FunctionDef]:
        for fn in self.functions:
            if fn.name == name and fn.kind == "function":
                return fn
        return None

    def inherits(self, *names: str) -> bool:
        wanted = {n.lower() for n in names}
        return any(base.lower() in wanted for base in self.bases)


@dataclasses.dataclass
class SolFile:
    path: str
    raw: str
    code: str
    contracts: List[ContractDef]
    _newlines: List[int] = dataclasses.field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        if not self._newlines:
            self._newlines = [i for i, ch in enumerate(self.raw) if ch == "\n"]

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._newlines, offset - 1) + 1

    def snippet(self, offset: int, limit: int = 200) -> str:
        start = self.raw.rfind("\n", 0, offset) + 1
        end = self.raw.find("\n", offset)
        if end == -1:
            end = len(self.raw)
        text = " ".join(self.raw[start:end].split())
        if len(text) > limit:
            text = text[: limit - 3] + "..."
        return text

    def all_functions(self):
        for contract in self.contracts:
            for fn in contract.functions:
                yield contract, fn

    @property
    def pragma(self) -> Optional[str]:
        match = re.search(r"pragma\s+solidity\s+([^;]+);", self.code)
        return match.group(1).strip() if match else None


_CONTRACT_RE = re.compile(r"\b(contract|interface|library)\s+(%s)\s*([^{;]*)\{" % _IDENT)
_FUNCTION_RE = re.compile(
    r"\b(function\s+(%s)\s*\(|constructor\s*\(|fallback\s*\(|receive\s*\(|modifier\s+(%s)\s*\()"
    % (_IDENT, _IDENT)
)
_STATEMENT_SKIP = (
    "function", "constructor", "modifier", "fallback", "receive", "event",
    "error", "struct", "enum", "using", "pragma", "import", "type",
)


def _parse_modifiers(tail: str) -> Tuple[str, str, str, Tuple[str, ...]]:
    """Split the text between the parameter list and the body.

    Returns (modifiers, visibility, mutability, raw_modifier_text).
    """

    modifiers: List[str] = []
    visibility = ""
    mutability = ""
    # Drop a returns clause: everything up to its closing paren.
    cleaned = re.sub(r"\breturns\s*\([^)]*\)", " ", tail)
    for match in re.finditer(r"(%s)\s*(\([^()]*\))?" % _IDENT, cleaned):
        word = match.group(1)
        if word in ("returns",):
            continue
        if word in ("public", "external", "internal", "private"):
            visibility = word
            continue
        if word in ("view", "pure", "payable", "nonpayable"):
            mutability = word
            continue
        if word in ("virtual", "override"):
            continue
        modifiers.append(word)
    return tuple(modifiers), visibility, mutability, cleaned


def _parse_state_vars(code: str, start: int, end: int, line_of) -> List[StateVar]:
    variables: List[StateVar] = []
    i = start
    depth = 0
    stmt_start = start
    while i < end:
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ";" and depth == 0:
            stmt = code[stmt_start:i]
            parsed = _parse_one_state_var(stmt, stmt_start, line_of)
            if parsed:
                variables.append(parsed)
            stmt_start = i + 1
        i += 1
    return variables


def _parse_one_state_var(stmt: str, offset: int, line_of) -> Optional[StateVar]:
    text = stmt.strip()
    if not text:
        return None
    first = re.match(r"(%s)" % _IDENT, text)
    if not first:
        return None
    if first.group(1) in _STATEMENT_SKIP:
        return None
    if "(" in text and not text.startswith("mapping"):
        return None
    if text.startswith("mapping"):
        mapping_end = match_delimiter(text, text.index("("))
        if mapping_end == -1:
            return None
        type_text = text[: mapping_end + 1]
        rest = text[mapping_end + 1 :]
    else:
        match = re.match(r"(%s(?:\s*\.\s*%s)*(?:\s*\[\s*[^\]]*\s*\])*)\s+(.*)$" % (_IDENT, _IDENT), text, re.S)
        if not match:
            return None
        type_text = match.group(1)
        rest = match.group(2)
    rest = rest.split("=")[0]
    words = re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", rest)
    if not words:
        return None
    name = words[-1]
    if name in _KEYWORDS:
        return None
    visibility = ""
    for candidate in ("public", "private", "internal", "external"):
        if candidate in words:
            visibility = candidate
    return StateVar(
        name=name,
        type=" ".join(type_text.split()),
        visibility=visibility or "internal",
        is_constant="constant" in words,
        is_immutable="immutable" in words,
        offset=offset,
        line=line_of(offset + (len(stmt) - len(stmt.lstrip()))),
    )


def parse(path: str, raw: str) -> SolFile:
    code = strip_comments_and_strings(raw)
    newlines = [i for i, ch in enumerate(raw) if ch == "\n"]
    line_of = lambda off: bisect.bisect_right(newlines, off - 1) + 1  # noqa: E731

    contracts: List[ContractDef] = []
    for match in _CONTRACT_RE.finditer(code):
        kind, name, tail = match.group(1), match.group(2), match.group(3)
        body_offset = match.end() - 1
        body_end = match_delimiter(code, body_offset)
        if body_end == -1:
            body_end = len(code)
        base_text = re.sub(r"^\s*is\s+", "", tail.strip())
        bases = tuple(b.strip().split("(")[0].strip() for b in base_text.split(",") if b.strip())
        state_vars = _parse_state_vars(code, body_offset + 1, body_end, line_of)
        functions = _parse_functions(code, body_offset + 1, body_end, name, line_of)
        prefix = code[max(0, match.start() - 24) : match.start()]
        contracts.append(
            ContractDef(
                name=name,
                kind=kind,
                is_abstract=bool(re.search(r"\babstract\s+$", prefix)),
                bases=bases,
                offset=match.start(),
                line=line_of(match.start()),
                body_offset=body_offset,
                body_end=body_end,
                state_vars=state_vars,
                functions=functions,
            )
        )
    return SolFile(path=path, raw=raw, code=code, contracts=contracts, _newlines=newlines)


def _parse_functions(code: str, start: int, end: int, contract: str, line_of) -> List[FunctionDef]:
    functions: List[FunctionDef] = []
    region = code[start:end]
    for match in _FUNCTION_RE.finditer(region):
        offset = start + match.start()
        head = match.group(1)
        if head.startswith("function"):
            name = match.group(2)
            kind = "function"
        elif head.startswith("constructor"):
            name = "constructor"
            kind = "constructor"
        elif head.startswith("modifier"):
            name = match.group(3)
            kind = "modifier"
        else:
            name = head.split("(")[0].strip()
            kind = name
        paren_open = start + match.end() - 1
        paren_close = match_delimiter(code, paren_open)
        if paren_close == -1:
            continue
        params = code[paren_open + 1 : paren_close]
        cursor = paren_close + 1
        depth = 0
        body_open = -1
        while cursor < end:
            ch = code[cursor]
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif depth == 0 and ch == "{":
                body_open = cursor
                break
            elif depth == 0 and ch == ";":
                break
            cursor += 1
        header = code[offset : (body_open if body_open != -1 else cursor)]
        tail = code[paren_close + 1 : (body_open if body_open != -1 else cursor)]
        modifiers, visibility, mutability, _ = _parse_modifiers(tail)
        if kind == "constructor":
            visibility = "public"
        if body_open == -1:
            functions.append(
                FunctionDef(name, kind, contract, offset, line_of(offset), header, params, modifiers,
                            visibility or "public", mutability, "", -1, False)
            )
            continue
        body_close = match_delimiter(code, body_open)
        if body_close == -1:
            body_close = end
        functions.append(
            FunctionDef(
                name=name,
                kind=kind,
                contract=contract,
                offset=offset,
                line=line_of(offset),
                header=header,
                params=params,
                modifiers=modifiers,
                visibility=visibility or ("public" if kind in ("fallback", "receive") else "internal"),
                mutability=mutability,
                body=code[body_open + 1 : body_close],
                body_offset=body_open + 1,
                has_body=True,
            )
        )
    return functions


def statements(body: str) -> List[Tuple[int, str]]:
    """Split a function body into (offset, text) statements at top level."""

    out: List[Tuple[int, str]] = []
    depth = 0
    start = 0
    for i, ch in enumerate(body):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ";" and depth == 0:
            out.append((start, body[start:i]))
            start = i + 1
    tail = body[start:]
    if tail.strip():
        out.append((start, tail))
    return out


def params_list(params: str) -> List[Tuple[str, str]]:
    """[(type, name)] for a Solidity parameter string."""

    items: List[Tuple[str, str]] = []
    depth = 0
    current = ""
    for ch in params + ",":
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            piece = " ".join(current.split())
            if piece:
                words = piece.split()
                name = words[-1] if len(words) > 1 else ""
                type_text = " ".join(words[:-1]) if len(words) > 1 else piece
                items.append((type_text, name))
            current = ""
        else:
            current += ch
    return items
