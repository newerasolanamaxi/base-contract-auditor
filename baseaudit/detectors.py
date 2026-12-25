"""Detector framework and the vulnerability checks themselves.

Every detector is a small class with a stable id. Each returns Findings with a
real source location, so the report can be acted on without re-reading the code.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Iterable, List, Optional, Sequence, Set, Tuple

from .model import Confidence, Finding, Severity
from .solidity import ContractDef, FunctionDef, SolFile, StateVar, params_list, statements

_IDENT = r"[A-Za-z_$][A-Za-z0-9_$]*"

# Access control shows up as `onlyOwner`, `onlyPauser`, `ifAdmin`, `auth`, `requiresAuth`, ...
ACCESS_MODIFIER_RE = re.compile(
    r"^(only[A-Za-z_][A-Za-z0-9_]*|if[A-Z][A-Za-z0-9_]*|_only[A-Za-z_][A-Za-z0-9_]*)$"
)
ACCESS_MODIFIER_WORDS = {"auth", "authorized", "requiresauth", "restricted", "adminonly", "owneronly"}
GUARD_MODIFIER_RE = re.compile(r"(?i)(nonreentrant|reentrancyguard|lock|mutex|guard|noreentry)")
AUTH_HELPER_RE = re.compile(
    r"(_checkOwner\s*\(|_checkRole\s*\(|hasRole\s*\(|_authorizeUpgrade|onlyRole\s*\()"
)
AUTH_BODY_RE = re.compile(
    r"(msg\.sender\s*[!=]=|==\s*msg\.sender|!=\s*msg\.sender|_checkOwner\s*\(|_checkRole\s*\(|hasRole\s*\(|"
    r"_msgSender\(\)\s*[!=]=|[!=]=\s*_msgSender\(\)|_authorizeUpgrade|onlyRole\s*\()"
)
# Names that hand authority over the contract to the caller.
AUTHORITY_NAME_RE = re.compile(
    r"(?i)^_?(setowner|setadmin|setfee|setfees|setoracle|setimplementation|setsigner|setguardian|"
    r"settreasury|setminter|setprice|setlimit|upgrade|upgradeto|pause|unpause|kill|destroy|emergency|"
    r"transferownership|grant|grantrole|revoke|revokerole|enable|disable)"
)
# Names that move value out; only privileged when the caller picks the recipient.
PAYOUT_NAME_RE = re.compile(r"(?i)^_?(mint|burn|withdraw|sweep|rescue)")
RECIPIENT_PARAM_RE = re.compile(r"(?i)^(to|recipient|receiver|beneficiary|dest|dst|wallet|account|payee)$")
ACCOUNTING_STATE_RE = re.compile(r"(?i)(supply|balance|credit|share|owed|debt|reserve|minted|reward|stake)")
SENSITIVE_STATE_RE = re.compile(
    r"(?i)(owner|admin|fee|oracle|implementation|paused|signer|minter|guardian|treasury|price|limit)"
)
ETH_RECEIVERS = {"sender", "owner", "this", "to", "recipient", "receiver", "beneficiary", "admin", "treasury"}
TOKEN_LIKE_RE = re.compile(r"(?i)(token|erc20|usdc|usdt|dai|asset|underlying|reward|coin)")
LOW_LEVEL_RE = re.compile(r"\.(call|delegatecall|staticcall)\s*[({]")
CAST_CALL_RE = re.compile(r"\b([A-Z][A-Za-z0-9_$]*)\s*\(([^()]*)\)\s*\.\s*(%s)\s*\(" % _IDENT)
MEMBER_CALL_RE = re.compile(r"\.\s*(%s)\s*\(" % _IDENT)


@dataclasses.dataclass
class Ctx:
    file: SolFile
    contract: ContractDef

    def line(self, offset: int) -> int:
        return self.file.line_of(offset)


class Detector:
    id = "BA-000"
    title = ""
    severity = Severity.INFO
    confidence = Confidence.MEDIUM
    description = ""
    impact = ""
    recommendation = ""
    references: Sequence[str] = ()

    def run(self, ctx: Ctx) -> Iterable[Finding]:  # pragma: no cover - interface
        return []

    def make(
        self,
        ctx: Ctx,
        fn: Optional[FunctionDef],
        offset: int,
        description: Optional[str] = None,
        impact: Optional[str] = None,
        recommendation: Optional[str] = None,
        severity: Optional[Severity] = None,
        confidence: Optional[Confidence] = None,
        title: Optional[str] = None,
        snippet: Optional[str] = None,
    ) -> Finding:
        return Finding(
            detector=self.id,
            title=title or self.title,
            severity=severity or self.severity,
            confidence=confidence or self.confidence,
            path=ctx.file.path,
            line=ctx.line(offset),
            contract=(ctx.contract.name if ctx.contract else ""),
            function=(fn.name if fn else ""),
            snippet=snippet or ctx.file.snippet(offset),
            description=description or self.description,
            impact=impact or self.impact,
            recommendation=recommendation or self.recommendation,
            references=tuple(self.references),
        )


REGISTRY: List[Detector] = []


def register(cls):
    REGISTRY.append(cls())
    return cls


# ---------------------------------------------------------------------------
# shared analysis helpers
# ---------------------------------------------------------------------------

# Methods a standard interface declares view: the compiler emits STATICCALL for them, the
# callee cannot change state, and a re-entrant write would revert. Reading a balance is not
# handing control to anyone.
VIEW_METHODS = {
    "balanceof", "totalsupply", "decimals", "allowance", "name", "symbol", "owner",
    "getreserves", "token0", "token1", "price0cumulativelast", "price1cumulativelast",
    "getamountout", "getamountsin", "slot0", "liquidity", "sqrtpricex96",
}


def declared_view_methods(solfile) -> Set[str]:
    """Method names a file declares view or pure: the compiler emits STATICCALL for them."""
    names: Set[str] = set()
    for contract in solfile.contracts:
        for fn in contract.functions:
            if fn.mutability in ("view", "pure"):
                names.add(fn.name.lower())
    return names


def external_call_sites(body: str, static_methods: Optional[Set[str]] = None) -> List[Tuple[int, str]]:
    """Offsets of calls that can hand control to another contract."""

    known_view = VIEW_METHODS | (static_methods or set())

    sites: List[Tuple[int, str]] = []
    for match in LOW_LEVEL_RE.finditer(body):
        if match.group(1) == "staticcall":
            continue
        sites.append((match.start(), match.group(0)))
    for match in CAST_CALL_RE.finditer(body):
        if match.group(2).strip().startswith("this"):
            continue
        if match.group(3).lower() in known_view:
            continue
        sites.append((match.start(), match.group(0)))
    for match in MEMBER_CALL_RE.finditer(body):
        name = match.group(1)
        if name in ("transfer", "transferFrom", "send"):
            sites.append((match.start(), match.group(0)))
    sites.sort(key=lambda item: item[0])
    return sites


def state_write_sites(contract: ContractDef, body: str) -> List[Tuple[int, str, StateVar]]:
    """Offsets where a state variable is mutated."""

    sites: List[Tuple[int, str, StateVar]] = []
    for sv in contract.state_vars:
        if sv.is_constant or sv.is_immutable:
            continue
        pattern = re.compile(
            r"\b%s\b\s*(?:\[[^\]]*\]|\.%s\b)*\s*(?:\+\+|--|[+\-*/%%]?=[^=]|\.\s*(?:push|pop)\s*\()"
            % (re.escape(sv.name), _IDENT)
        )
        for match in pattern.finditer(body):
            sites.append((match.start(), match.group(0), sv))
    sites.sort(key=lambda item: item[0])
    return sites


def has_guard(fn: FunctionDef) -> bool:
    if any(GUARD_MODIFIER_RE.search(mod) for mod in fn.modifiers):
        return True
    lowered = fn.body.lower()
    return "nonreentrant" in lowered or "_nonreentrantbefore" in lowered


def has_access_modifier(fn: FunctionDef) -> bool:
    for mod in fn.modifiers:
        if ACCESS_MODIFIER_RE.match(mod) or mod.lower() in ACCESS_MODIFIER_WORDS:
            return True
    return False


_SENDER_RE = re.compile(r"(msg\.sender|_msgSender\(\))")
_NULL_SENDER_RE = re.compile(r"(?i)(msg\.sender|_msgSender\(\))\s*!=\s*address\s*\(\s*0\s*\)")


def _sender_check_matters(condition: str) -> bool:
    """False when the only caller comparison in the condition is a null-address check."""
    if not _SENDER_RE.search(condition):
        return False
    stripped = _NULL_SENDER_RE.sub("", condition)
    return bool(_SENDER_RE.search(stripped))


def _paren_span(text: str, open_index: int) -> int:
    """Index just past the closing paren that matches text[open_index] == '('."""
    depth = 0
    for i in range(open_index, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def has_caller_guard(body: str) -> bool:
    """True when the body compares the caller inside a construct that aborts.

    A comparison on its own proves nothing: `emit Ref(msg.sender == referrer)` and
    `if (msg.sender == referrer) { bonus += 1; }` both mention the caller without
    protecting anything. Only a check that aborts the call counts.
    """
    if AUTH_HELPER_RE.search(body):
        return True
    for match in re.finditer(r"\b(require|assert)\s*\(", body):
        end = _paren_span(body, body.index("(", match.start()))
        if end > 0 and _sender_check_matters(body[match.start():end]):
            return True
    for match in re.finditer(r"\bif\s*\(", body):
        end = _paren_span(body, body.index("(", match.start()))
        if end <= 0 or not _sender_check_matters(body[match.start():end]):
            continue
        tail = body[end:end + 160].lstrip()
        if tail.startswith("revert") or tail.startswith("return"):
            return True
        if tail.startswith("{") and re.match(r"\{\s*(revert|return)\b", tail):
            return True
    return False


def has_auth_check(fn: FunctionDef) -> bool:
    return has_caller_guard(fn.body) or has_access_modifier(fn)


def statement_of(body: str, offset: int) -> Tuple[int, str]:
    for start, text in statements(body):
        if start <= offset < start + len(text) + 1:
            return start, text
    return offset, body[offset : offset + 160]


def address_params(fn: FunctionDef) -> List[str]:
    return [name for type_text, name in params_list(fn.params) if "address" in type_text and name]


def is_wider_int(type_text: str) -> bool:
    return bool(re.search(r"\buint(256)?\b|\bint(256)?\b", type_text))


# ---------------------------------------------------------------------------
# BA-001 reentrancy
# ---------------------------------------------------------------------------

@register
class Reentrancy(Detector):
    id = "BA-001"
    title = "State updated after an external call (reentrancy)"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    description = (
        "The function hands control to another contract before it finishes updating its own "
        "state. The callee can call back in and observe the stale state."
    )
    impact = (
        "An attacker contract can re-enter and withdraw or mint more than it owns. This is the "
        "most exploited bug class on EVM chains, including Base."
    )
    recommendation = (
        "Follow checks-effects-interactions: update balances and flags before the external call. "
        "Add a nonReentrant guard, and prefer pull-payments over pushing ETH."
    )
    references = ("SWC-107", "https://swcregistry.io/docs/SWC-107")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body or not fn.is_state_changing or fn.kind == "modifier":
                continue
            if has_guard(fn):
                continue
            calls = external_call_sites(fn.body, declared_view_methods(ctx.file))
            if not calls:
                continue
            writes = state_write_sites(ctx.contract, fn.body)
            if not writes:
                continue
            first_call = calls[0][0]
            later = [w for w in writes if w[0] > first_call]
            if not later:
                continue
            yield self.make(
                ctx,
                fn,
                fn.body_offset + later[0][0],
                description=(
                    "`%s` calls out first and only then updates `%s`, so a callback re-enters while the "
                    "old value is still in storage." % (fn.name, later[0][2].name)
                ),
                snippet=ctx.file.snippet(fn.body_offset + first_call),
            )


# ---------------------------------------------------------------------------
# BA-002 missing access control
# ---------------------------------------------------------------------------

@register
class MissingAccessControl(Detector):
    id = "BA-002"
    title = "Privileged function is callable by anyone"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    description = (
        "A state-changing function with a privileged name (setter, mint, pause, withdraw, upgrade) "
        "is public or external and contains no caller check and no access-control modifier."
    )
    impact = "Any address can take the privileged action: drain funds, mint supply, or brick the contract."
    recommendation = (
        "Guard it with onlyOwner / onlyRole, or an explicit `require(msg.sender == owner)`; "
        "for upgrade hooks use `_authorizeUpgrade`."
    )
    references = ("SWC-105", "https://swcregistry.io/docs/SWC-105")

    SKIP = {"initialize", "init", "receive", "fallback"}

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        if ctx.contract.kind != "contract":
            return
        for fn in ctx.contract.functions:
            if not fn.has_body or not fn.is_externally_callable or fn.kind != "function":
                continue
            if fn.name.lower() in self.SKIP:
                continue
            if fn.mutability in ("view", "pure"):
                continue
            if has_auth_check(fn):
                continue
            written = state_write_sites(ctx.contract, fn.body)
            if AUTHORITY_NAME_RE.match(fn.name):
                yield self.make(ctx, fn, fn.offset)
                continue
            if any(SENSITIVE_STATE_RE.search(sv.name) for _, _, sv in written):
                yield self.make(ctx, fn, fn.offset)
                continue
            if PAYOUT_NAME_RE.match(fn.name):
                recipients = [name for name in address_params(fn) if RECIPIENT_PARAM_RE.match(name)]
                accounting = any(ACCOUNTING_STATE_RE.search(sv.name) for _, _, sv in written)
                if recipients and accounting:
                    yield self.make(ctx, fn, fn.offset)


# ---------------------------------------------------------------------------
# BA-003 unchecked low-level call
# ---------------------------------------------------------------------------

@register
class UncheckedLowLevelCall(Detector):
    id = "BA-003"
    title = "Return value of a low-level call is ignored"
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    description = (
        "`call` / `send` return a success flag instead of reverting. The flag is not checked, so a "
        "failed transfer continues as if it had succeeded."
    )
    impact = "Accounting drifts from reality: users are credited for funds that never moved."
    recommendation = "Wrap the call in `require(success, \"...\")`, or use Address.sendValue / SafeERC20."
    references = ("SWC-104", "https://swcregistry.io/docs/SWC-104")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        if ctx.contract.kind == "library":
            return
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            for match in re.finditer(r"\.(call|send)\s*[({]", fn.body):
                start, stmt = statement_of(fn.body, match.start())
                captured = re.search(r"\(\s*(?:bool\s+)?(%s)\s*," % _IDENT, stmt)
                if captured:
                    flag = captured.group(1)
                    tail = fn.body[start + len(stmt) :]
                    used = r"require\s*\(\s*%s\b|if\s*\(\s*!?\s*%s\b|return\s+%s\b|%s\s*=" % (flag, flag, flag, flag)
                    if re.search(used, tail + stmt):
                        continue
                    yield self.make(ctx, fn, fn.body_offset + match.start())
                    break
                if re.search(r"require\s*\([^;]*\.%s\s*[({]" % match.group(1), stmt):
                    continue
                if re.search(r"if\s*\(\s*!\s*\w+\.%s\s*[({]" % match.group(1), fn.body):
                    continue
                yield self.make(ctx, fn, fn.body_offset + match.start())
                break


# ---------------------------------------------------------------------------
# BA-004 tx.origin
# ---------------------------------------------------------------------------

@register
class TxOriginAuth(Detector):
    id = "BA-004"
    title = "Authorization uses tx.origin"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    description = (
        "`tx.origin` is the account that started the transaction, not the immediate caller. "
        "A phishing contract that calls this one passes the check."
    )
    impact = "Any contract the owner interacts with can act on their behalf here."
    recommendation = "Use `msg.sender` (or `_msgSender()`), never `tx.origin`, for authorization."
    references = ("SWC-115", "https://swcregistry.io/docs/SWC-115")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            for match in re.finditer(r"tx\.origin", fn.body):
                _, stmt = statement_of(fn.body, match.start())
                if re.search(r"require|if\s*\(|assert", stmt):
                    yield self.make(ctx, fn, fn.body_offset + match.start())
                    break


# ---------------------------------------------------------------------------
# BA-005 delegatecall
# ---------------------------------------------------------------------------

@register
class DelegatecallTarget(Detector):
    id = "BA-005"
    title = "delegatecall into a target that can change or comes from input"
    severity = Severity.CRITICAL
    confidence = Confidence.HIGH
    description = (
        "`delegatecall` runs foreign code in this contract's storage. The target is a function "
        "parameter, calldata, or a mutable state variable, so it is not fixed at deploy time."
    )
    impact = "Whoever controls the target controls this contract's storage, including ownership and balances."
    recommendation = (
        "Delegatecall only into an immutable implementation, and restrict upgrades to a timelock or "
        "multisig with `_authorizeUpgrade`."
    )
    references = ("SWC-112", "https://swcregistry.io/docs/SWC-112")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        if ctx.contract.kind == "library":
            return
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            for match in re.finditer(r"(%s)\s*\.\s*delegatecall\s*\(" % _IDENT, fn.body):
                target = match.group(1)
                if target in ("this", "super"):
                    continue
                sv = ctx.contract.var(target)
                params = {name for _, name in params_list(fn.params)}
                if target in params or "msg.data" in fn.body:
                    yield self.make(ctx, fn, fn.body_offset + match.start())
                elif sv is not None and not sv.is_immutable and not sv.is_constant:
                    yield self.make(
                        ctx,
                        fn,
                        fn.body_offset + match.start(),
                        severity=Severity.HIGH,
                        title="delegatecall into a mutable state variable",
                        description="`%s` is a mutable state variable used as a delegatecall target." % target,
                        recommendation="Make the implementation immutable, or gate the setter behind a timelock plus a storage layout check.",
                    )
                elif sv is None:
                    yield self.make(ctx, fn, fn.body_offset + match.start(), severity=Severity.HIGH)


# ---------------------------------------------------------------------------
# BA-006 selfdestruct
# ---------------------------------------------------------------------------

@register
class UnprotectedSelfdestruct(Detector):
    id = "BA-006"
    title = "selfdestruct reachable without access control"
    severity = Severity.CRITICAL
    confidence = Confidence.HIGH
    description = "A function that destroys the contract has no caller restriction."
    impact = "Anyone can wipe the contract and its code, taking every balance with it."
    recommendation = "Remove selfdestruct, or gate it behind onlyOwner plus a timelock. EIP-6780 limits it to same-tx creation."
    references = ("SWC-106", "https://swcregistry.io/docs/SWC-106")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body or "selfdestruct" not in fn.body:
                continue
            if has_auth_check(fn):
                continue
            yield self.make(ctx, fn, fn.body_offset + fn.body.index("selfdestruct"))


# ---------------------------------------------------------------------------
# BA-007 initializer
# ---------------------------------------------------------------------------

@register
class UnprotectedInitializer(Detector):
    id = "BA-007"
    title = "Initializer can be called by anyone, more than once"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    description = (
        "An `initialize`-style function is externally callable without the `initializer` modifier "
        "and without an `initialized` flag check."
    )
    impact = "An attacker front-runs deployment or re-initializes later to set themselves as owner."
    recommendation = "Use OpenZeppelin `initializer` / `reinitializer(n)`, and call `_disableInitializers()` in the constructor."
    references = ("https://docs.openzeppelin.com/upgrades-plugins/wizard/writing",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body or fn.kind != "function":
                continue
            if not re.match(r"(?i)^(initialize|init|__init)", fn.name):
                continue
            if re.match(r"(?i)^(initialize|init)v?\d", fn.name):
                continue
            if re.search(r"(?i)(version|_initialized|isinitialized|initializing)", fn.body):
                continue
            if fn.visibility not in ("public", "external"):
                continue
            guarded = (
                fn.has_modifier("initializer", "reinitializer")
                or bool(re.search(r"(?i)(initialized|_initializing)\s*(==|!=|=)", fn.body))
                or has_auth_check(fn)
            )
            if guarded:
                continue
            yield self.make(ctx, fn, fn.offset)


# ---------------------------------------------------------------------------
# BA-008 weak randomness
# ---------------------------------------------------------------------------

@register
class WeakRandomness(Detector):
    id = "BA-008"
    title = "Weak on-chain randomness"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    description = (
        "Randomness is derived from block attributes (timestamp, number, prevrandao, blockhash). "
        "Validators and, on Base, the sequencer see these before the transaction lands."
    )
    impact = "A searcher can predict or bias the draw and win every time."
    recommendation = "Use a VRF (Chainlink VRF on Base) or a commit-reveal scheme."
    references = ("SWC-120", "https://swcregistry.io/docs/SWC-120")

    RANDOM_SOURCE_RE = re.compile(r"(block\.(timestamp|number|prevrandao|difficulty|coinbase)|blockhash\s*\()")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            if not re.search(r"keccak256|sha256|uint\s*\(", fn.body):
                continue
            match = self.RANDOM_SOURCE_RE.search(fn.body)
            if not match:
                continue
            if not re.search(r"(%|random|winner|seed|lucky|draw)", fn.body, re.I):
                continue
            yield self.make(ctx, fn, fn.body_offset + match.start())


# ---------------------------------------------------------------------------
# BA-009 spot price oracle
# ---------------------------------------------------------------------------

@register
class SpotPriceOracle(Detector):
    id = "BA-009"
    title = "Price taken from AMM spot reserves"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    description = (
        "The contract prices assets from the instantaneous reserves of a pool (getReserves / slot0). "
        "Those values are movable inside a single transaction."
    )
    impact = "A flash loan can push the price, hit this function, and unwind in one block."
    recommendation = "Use a manipulation-resistant feed: Chainlink on Base, or a TWAP with a meaningful window."
    references = ("https://docs.uniswap.org/contracts/v2/guides/smart-contract-integration/building-an-oracle",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        if ctx.contract.kind == "library":
            return
        for fn in ctx.contract.functions:
            if not fn.has_body or not fn.is_externally_callable:
                continue
            match = re.search(r"(getReserves\s*\(|\.slot0\s*\()", fn.body)
            if not match:
                continue
            if "/" not in fn.body:
                continue
            spot_tick = ".slot0" in match.group(0)
            yield self.make(
                ctx,
                fn,
                fn.body_offset + match.start(),
                severity=(Severity.MEDIUM if spot_tick else self.severity),
                title=("Price taken from the current pool tick" if spot_tick else self.title),
            )


# ---------------------------------------------------------------------------
# BA-010 unchecked ERC20 return
# ---------------------------------------------------------------------------

@register
class UncheckedErc20Return(Detector):
    id = "BA-010"
    title = "ERC20 transfer return value is ignored"
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    description = (
        "A token `transfer` / `transferFrom` / `approve` result is discarded. Tokens that return "
        "false instead of reverting (USDT-style, several on Base) fail silently."
    )
    impact = "The contract records a payment that never happened."
    recommendation = "Use OpenZeppelin SafeERC20 (`safeTransfer`, `safeTransferFrom`) or check the boolean."
    references = ("https://docs.openzeppelin.com/contracts/4.x/api/token/erc20#SafeERC20",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            for match in re.finditer(r"(%s)\s*\.\s*(transfer|transferFrom|approve)\s*\(" % _IDENT, fn.body):
                receiver = match.group(1)
                if re.search(r"(?i)safe", receiver):
                    continue
                # `msg.sender.transfer(x)` and `owner.transfer(x)` move ETH, not tokens.
                if match.group(2) == "transfer" and receiver.lower() in ETH_RECEIVERS:
                    continue
                _, stmt = statement_of(fn.body, match.start())
                stripped = stmt.strip()
                if re.match(r"^(require|assert|if|return|bool)\b", stripped):
                    continue
                if re.search(r"(?i)(balance|amount|success|ok)\w*\s*=\s*%s\s*\.\s*transfer" % receiver, stmt):
                    continue
                yield self.make(ctx, fn, fn.body_offset + match.start())
                break


# ---------------------------------------------------------------------------
# BA-011 signature replay
# ---------------------------------------------------------------------------

@register
class SignatureReplay(Detector):
    id = "BA-011"
    title = "Signature can be replayed (no nonce or domain separation)"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    description = (
        "The contract recovers a signer with `ecrecover` but the signed payload has no per-signer "
        "nonce and no chain/contract binding (EIP-712 domain or block.chainid)."
    )
    impact = "The same signature works twice, and on every fork or sibling deployment of the contract."
    recommendation = (
        "Hash a struct that includes a used nonce, block.chainid and address(this) (EIP-712), "
        "mark the nonce used before the external effect, and use ECDSA.recover."
    )
    references = ("SWC-121", "https://swcregistry.io/docs/SWC-121")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        if ctx.contract.kind == "library":
            return
        has_nonce = any(re.search(r"(?i)nonce", sv.name) for sv in ctx.contract.state_vars)
        has_domain = bool(re.search(r"(?i)(domainseparator|block\.chainid|chainid\s*\(|_domain)", ctx.file.code))
        for fn in ctx.contract.functions:
            if not fn.has_body or fn.mutability in ("view", "pure"):
                continue
            match = re.search(r"ecrecover\s*\(", fn.body)
            if not match:
                continue
            if has_nonce and has_domain:
                continue
            missing = []
            if not has_nonce:
                missing.append("a used-nonce")
            if not has_domain:
                missing.append("a chain/contract domain separator")
            yield self.make(
                ctx,
                fn,
                fn.body_offset + match.start(),
                description="`%s` recovers a signer without %s." % (fn.name, " and ".join(missing)),
            )


# ---------------------------------------------------------------------------
# BA-012 swap without slippage bound
# ---------------------------------------------------------------------------

@register
class MissingSlippage(Detector):
    id = "BA-012"
    title = "Swap executed without a slippage bound"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    description = (
        "A swap is executed without a minimum-output (or maximum-input) parameter, so the trade "
        "accepts any price the pool offers at execution time."
    )
    impact = "A sandwich bot brackets the transaction and takes the difference; on Base this is routine MEV."
    recommendation = "Pass a caller-supplied `minAmountOut` (or `sqrtPriceLimitX96`) and check it against a reference price."
    references = ("https://solodit.xyz/issues",)

    SWAP_RE = re.compile(r"(swapExact\w*|exactInput\w*|\.swap\s*\(|swap\s*\()")
    BOUND_RE = re.compile(
        r"(?i)(minamountout|amountoutmin|amountinmax|maxamountin|minout|minethout|mincoinout|mineth|"
        r"mincoin|maxin|sqrtpricelimit|minreturn|minimum)"
    )
    # An exact-output swap is bounded by the input the caller caps: msg.value for a buy,
    # maxIn for a sell. Naming it "slippage" is not how those functions are written.
    EXACT_OUT_RE = re.compile(r"(?i)exact_?out")
    INPUT_CAP_RE = re.compile(r"(?i)(maxin|maxamountin|msg\.value)")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body or not fn.is_externally_callable:
                continue
            match = self.SWAP_RE.search(fn.body)
            if not match:
                continue
            if self.BOUND_RE.search(fn.body) or self.BOUND_RE.search(fn.header):
                continue
            if self.EXACT_OUT_RE.search(fn.name) and self.INPUT_CAP_RE.search(fn.header + fn.body):
                continue
            yield self.make(ctx, fn, fn.body_offset + match.start())


# ---------------------------------------------------------------------------
# BA-013 unbounded loop
# ---------------------------------------------------------------------------

@register
class UnboundedLoop(Detector):
    id = "BA-013"
    title = "Loop bound comes from a storage array that can grow"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "A loop iterates to the length of a dynamic storage array. Every entry adds gas to the "
        "call, and the array only ever grows."
    )
    impact = "The function stops being callable once the array is large enough (denial of service), which can freeze withdrawals."
    recommendation = "Use a pull-pattern with an index cursor, cap the array size, or bound the loop per call."
    references = ("SWC-128", "https://swcregistry.io/docs/SWC-128")

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        dynamic = {sv.name for sv in ctx.contract.state_vars if sv.is_dynamic_array}
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            for match in re.finditer(r"for\s*\([^;]*;([^;]*);", fn.body):
                condition = match.group(1)
                if any(re.search(r"\b%s\s*\.\s*length" % re.escape(name), condition) for name in dynamic):
                    yield self.make(ctx, fn, fn.body_offset + match.start())
                    break


# ---------------------------------------------------------------------------
# BA-014 hardcoded secret
# ---------------------------------------------------------------------------

@register
class HardcodedSecret(Detector):
    id = "BA-014"
    title = "Secret material is committed in the source"
    severity = Severity.CRITICAL
    confidence = Confidence.HIGH
    description = "A private key, mnemonic or seed phrase is embedded in the contract source."
    impact = "Anyone reading the verified source owns that key. If it is also the deployer, every balance is gone."
    recommendation = "Remove the value, rotate the key, and pass secrets in at deploy time from an external signer."
    references = ("SWC-136", "https://swcregistry.io/docs/SWC-136")
    scope = "file"

    KEY_RE = re.compile(
        r"(?i)([A-Za-z_$][\w$]*(?:private|secret|mnemonic|seed|key)[A-Za-z_$][\w$]*)\s*=\s*"
        r"(?:hex)?[\"'](0x[0-9a-fA-F]{64}|(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8})[\"']"
    )

    def run_file(self, file: SolFile) -> Iterable[Finding]:
        ctx = Ctx(file=file, contract=(file.contracts[0] if file.contracts else None))
        for match in self.KEY_RE.finditer(file.raw):
            finding = self.make(ctx, None, match.start())
            yield dataclasses.replace(finding, contract=(ctx.contract.name if ctx.contract else ""))


# ---------------------------------------------------------------------------
# BA-015 arbitrary call
# ---------------------------------------------------------------------------

@register
class ArbitraryCall(Detector):
    id = "BA-015"
    title = "Arbitrary call: target and calldata both come from the caller"
    severity = Severity.CRITICAL
    confidence = Confidence.HIGH
    description = (
        "The function takes an address and a `bytes` payload from its arguments and forwards them "
        "with `call`. The caller decides what code runs, from this contract's address."
    )
    impact = "Anyone can make the contract call any other contract with its own privileges, including token approvals it holds."
    recommendation = "Remove the generic call, or allowlist both the target and the selector, and keep the contract free of value and approvals."
    references = ("SWC-117",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        if ctx.contract.kind == "library":
            return
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            if has_auth_check(fn):
                continue
            parsed = params_list(fn.params)
            names = {name for _, name in parsed}
            has_bytes = any("bytes" in t for t, _ in parsed)
            has_address = any("address" in t for t, _ in parsed)
            if not (has_bytes and has_address):
                continue
            match = re.search(r"(%s)\s*\.\s*call\s*[({]" % _IDENT, fn.body)
            if not match or match.group(1) not in names:
                continue
            yield self.make(ctx, fn, fn.body_offset + match.start())


# ---------------------------------------------------------------------------
# BA-016 unsafe downcast
# ---------------------------------------------------------------------------

@register
class UnsafeDowncast(Detector):
    id = "BA-016"
    title = "Unsafe integer downcast"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "A 256-bit value (or an arithmetic expression) is cast to a narrower integer. Solidity "
        "truncates silently, so a large value wraps to a small one."
    )
    impact = "A balance or amount silently changes value, which breaks accounting and can be farmed."
    recommendation = "Use OpenZeppelin SafeCast (`toUint128`, `toUint96`, ...), or check the bound with `require` first."
    references = ("https://docs.openzeppelin.com/contracts/4.x/api/utils#SafeCast",)

    NARROW_RE = re.compile(
        r"\b(uint(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248)|int(8|16|32|64|128))\s*\(\s*([^()]*?)\s*\)"
    )

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        wide_names = {sv.name for sv in ctx.contract.state_vars if is_wider_int(sv.type)}
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            wide_params = {name for t, name in params_list(fn.params) if is_wider_int(t)}
            for match in self.NARROW_RE.finditer(fn.body):
                argument = match.group(4).strip()
                before = fn.body[max(0, match.start() - 24) : match.start()]
                if re.search(r"(?i)(to|safe)\w*$", before):
                    continue
                _, stmt = statement_of(fn.body, match.start())
                if re.fullmatch(_IDENT, argument) and re.search(
                    r"require\s*\(.*%s\s*\(\s*%s\s*\).*==\s*%s" % (match.group(1), argument, argument), stmt
                ):
                    continue
                if re.fullmatch(_IDENT, argument):
                    if argument not in wide_names and argument not in wide_params:
                        continue
                elif not re.search(r"[+\-*/]", argument):
                    continue
                yield self.make(ctx, fn, fn.body_offset + match.start())
                break


# ---------------------------------------------------------------------------
# BA-017 block.number as a clock (Base L2)
# ---------------------------------------------------------------------------

@register
class BlockNumberClock(Detector):
    id = "BA-017"
    title = "block.number used as a clock (Base is a 2-second L2)"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "Timing is derived from `block.number`. On Base the L2 block number advances roughly every "
        "two seconds, and the sequencer controls it, so a constant tuned on Ethereum L1 is wrong here by 6x."
    )
    impact = "Vesting, cooldowns and auction windows fire at the wrong time; the sequencer can also nudge the count."
    recommendation = "Use `block.timestamp` (seconds) for elapsed time, or an oracle clock. Keep block.number only where you mean L1 block arithmetic."
    references = ("https://docs.base.org/base-chain/network-information/network-faucets",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            for match in re.finditer(r"block\.number\s*[+\-*/%]|[+\-*/%]\s*block\.number|block\.number\s*[<>]=?", fn.body):
                context = fn.body[max(0, match.start() - 14) : match.start()]
                if "blockhash(" in context:
                    continue
                yield self.make(ctx, fn, fn.body_offset + match.start())
                break


# ---------------------------------------------------------------------------
# BA-018 payable with no outflow
# ---------------------------------------------------------------------------

@register
class PayableWithoutOutflow(Detector):
    id = "BA-018"
    title = "Contract accepts ETH but has no path to send it out"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "A payable function or a payable receive/fallback lets ETH in, and no function in the "
        "contract ever transfers value out."
    )
    impact = "ETH sent to the contract is stuck forever unless a selfdestruct or a later upgrade moves it."
    recommendation = "Add an owner-gated withdraw with a reentrancy guard, or make the contract explicitly non-payable."
    references = ("SWC-105",)
    scope = "contract"

    def run_contract(self, ctx: Ctx) -> Iterable[Finding]:
        if ctx.contract.kind != "contract" or ctx.contract.is_abstract:
            return
        if ctx.contract.name.endswith("Proxy") or ctx.contract.inherits("Proxy", "UpgradeabilityProxy", "ERC1967Proxy"):
            return
        if any(".delegatecall(" in fn.body for fn in ctx.contract.functions if fn.has_body):
            return
        takes_value = any(
            fn.mutability == "payable" or (fn.kind in ("receive", "fallback") and fn.mutability == "payable")
            for fn in ctx.contract.functions
        )
        if not takes_value:
            return
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            if re.search(r"\.call\s*\{[^}]*value\s*:|\.transfer\s*\(|\.send\s*\(|selfdestruct|payable\s*\(", fn.body):
                return
        yield self.make(ctx, None, ctx.contract.offset)


# ---------------------------------------------------------------------------
# BA-019 zero address
# ---------------------------------------------------------------------------

@register
class MissingZeroAddress(Detector):
    id = "BA-019"
    title = "Privileged setter accepts the zero address"
    severity = Severity.LOW
    confidence = Confidence.MEDIUM
    description = "An address parameter is stored in state with no `address(0)` check."
    impact = "A typo or an empty input zeroes the role, which can lock the contract out of its own admin functions."
    recommendation = "Add `require(newValue != address(0), \"zero address\")` before assigning."
    references = ("https://solodit.xyz/issues",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            names = address_params(fn)
            if not names:
                continue
            if re.search(r"address\s*\(\s*0\s*\)", fn.body):
                continue
            for sv in ctx.contract.state_vars:
                if "address" not in sv.type or sv.is_immutable:
                    continue
                for name in names:
                    if re.search(r"\b%s\s*=\s*%s\b" % (re.escape(sv.name), re.escape(name)), fn.body):
                        yield self.make(ctx, fn, fn.offset)
                        return


# ---------------------------------------------------------------------------
# BA-020 pragma hygiene
# ---------------------------------------------------------------------------

@register
class PragmaHygiene(Detector):
    id = "BA-020"
    title = "Pragma or licence header needs attention"
    severity = Severity.INFO
    confidence = Confidence.HIGH
    description = "The file's compiler pragma or SPDX header does not follow the usual production convention."
    impact = "A floating pragma compiles to different bytecode over time; a missing licence header blocks some verification tooling."
    recommendation = "Pin an exact compiler version, keep it at 0.8.x or newer, and add an SPDX identifier."
    references = ("SWC-103", "https://swcregistry.io/docs/SWC-103")
    scope = "file"

    def run_file(self, file: SolFile) -> Iterable[Finding]:
        ctx = Ctx(file=file, contract=(file.contracts[0] if file.contracts else None))
        pragma = file.pragma
        if pragma:
            if re.match(r"^\^|^>=", pragma):
                yield self.make(ctx, None, file.raw.find("pragma"), title="Floating pragma")
            if re.match(r"^\s*(\^?0\.[0-7]\.|\^?0\.[0-7]$)", pragma):
                yield self.make(
                    ctx,
                    None,
                    file.raw.find("pragma"),
                    title="Pre-0.8 compiler: arithmetic does not revert on overflow",
                    severity=Severity.MEDIUM,
                )
        if "SPDX-License-Identifier" not in file.raw[:400]:
            yield self.make(ctx, None, 0, title="Missing SPDX licence identifier")


# ---------------------------------------------------------------------------
# BA-021 centralization surface
# ---------------------------------------------------------------------------

@register
class CentralizationSurface(Detector):
    id = "BA-021"
    title = "Owner can pause, re-price, blacklist or upgrade"
    severity = Severity.INFO
    confidence = Confidence.HIGH
    description = "Privileged functions let one key change behaviour that users rely on."
    impact = "Users trust the owner key, not only the code. That is a design decision worth stating in the docs."
    recommendation = "Document the powers, put them behind a multisig plus a timelock, and emit an event on every change."
    references = ("https://solodit.xyz/issues",)
    scope = "contract"

    SENSITIVE = re.compile(r"(?i)(paused|pause|fee|blacklist|blocklist|oracle|implementation|upgrade|limit|freeze|seize|minter)")
    STANDARD_OWNERSHIP = re.compile(r"(?i)^_?(transferownership|acceptownership|renounceownership|pendingowner)$")

    def run_contract(self, ctx: Ctx) -> Iterable[Finding]:
        if ctx.contract.kind != "contract":
            return
        hits = []
        for fn in ctx.contract.functions:
            if not fn.has_body or not fn.is_externally_callable or fn.kind != "function":
                continue
            if not has_access_modifier(fn) or fn.mutability in ("view", "pure"):
                continue
            if self.STANDARD_OWNERSHIP.match(fn.name):
                continue
            if self.SENSITIVE.search(fn.name) or self.SENSITIVE.search(fn.body):
                hits.append(fn.name)
        if not hits:
            return
        yield self.make(
            ctx,
            None,
            ctx.contract.offset,
            description="Privileged functions: %s." % ", ".join(sorted(set(hits))[:8]),
        )


# ---------------------------------------------------------------------------
# BA-022 upgradeable without storage gap
# ---------------------------------------------------------------------------

@register
class StorageGap(Detector):
    id = "BA-022"
    title = "Upgradeable contract has no storage gap"
    severity = Severity.LOW
    confidence = Confidence.MEDIUM
    description = (
        "The contract is upgradeable (Initializable / UUPS / ERC1967) and declares state variables "
        "without a reserved `__gap`."
    )
    impact = "Adding a variable in a later version shifts every slot below it and corrupts the proxy's state."
    recommendation = "Reserve `uint256[N] private __gap;` sized for future variables, and keep the layout documented."
    references = ("https://docs.openzeppelin.com/upgrades-plugins/1.x/writing-upgradeable",)
    scope = "contract"

    def run_contract(self, ctx: Ctx) -> Iterable[Finding]:
        if not ctx.contract.inherits("Initializable", "UUPSUpgradeable", "ERC1967Upgrade", "ERC1967Utils"):
            return
        if any(re.search(r"(?i)__gap", sv.name) for sv in ctx.contract.state_vars):
            return
        if not [sv for sv in ctx.contract.state_vars if not sv.is_constant and not sv.is_immutable]:
            return
        yield self.make(ctx, None, ctx.contract.offset)


# ---------------------------------------------------------------------------
# BA-023 fixed-gas ETH transfer
# ---------------------------------------------------------------------------

@register
class FixedGasTransfer(Detector):
    id = "BA-023"
    title = "ETH sent with transfer() / send() (2300 gas)"
    severity = Severity.LOW
    confidence = Confidence.MEDIUM
    description = (
        "`transfer` and `send` forward a fixed 2300 gas stipend. A recipient with a smart account or "
        "a multisig wallet cannot receive it, and the transfer reverts or silently fails."
    )
    impact = "On Base smart accounts are common, so payouts to them break."
    recommendation = "Use `(bool ok, ) = to.call{value: amount}(\"\")` plus a reentrancy guard, or Address.sendValue."
    references = ("https://consensys.net/diligence/blog/2019/09/stop-using-soliditys-transfer-now/",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            for match in re.finditer(r"(%s)\s*\.\s*(transfer|send)\s*\(" % _IDENT, fn.body):
                receiver = match.group(1)
                if re.search(r"(?i)(token|erc20|usdc|usdt|dai|asset|underlying|reward|coin|safe)", receiver):
                    continue
                yield self.make(ctx, fn, fn.body_offset + match.start())
                break


# ---------------------------------------------------------------------------
# BA-024 approve race
# ---------------------------------------------------------------------------

@register
class ApproveRace(Detector):
    id = "BA-024"
    title = "ERC20 approve changes a non-zero allowance directly"
    severity = Severity.LOW
    confidence = Confidence.MEDIUM
    description = (
        "Allowance is set to a new non-zero value without resetting it to zero first. The classic "
        "approve/transferFrom race lets the spender use both the old and the new allowance."
    )
    impact = "A spender watching the mempool can take up to the sum of both allowances."
    recommendation = "Use `forceApprove` / `safeIncreaseAllowance`, or set the allowance to zero first."
    references = ("https://docs.openzeppelin.com/contracts/4.x/api/token/erc20#SafeERC20-forceApprove-address-address-uint256-",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            if re.search(r"(?i)(forceapprove|increaseallowance)", fn.body):
                continue
            for match in re.finditer(r"\.\s*approve\s*\(\s*([^,]+),\s*([^)]+)\)", fn.body):
                amount = match.group(2).strip()
                if re.fullmatch(r"0+", amount):
                    continue
                if not re.fullmatch(_IDENT + r"(\s*[+\-*/]\s*\w+)?", amount):
                    continue
                if re.search(r"approve\s*\([^,]+,\s*0\s*\)", fn.body):
                    continue
                yield self.make(ctx, fn, fn.body_offset + match.start())
                break


# ---------------------------------------------------------------------------
# BA-025 swap without deadline
# ---------------------------------------------------------------------------

@register
class MissingDeadline(Detector):
    id = "BA-025"
    title = "Swap has no deadline"
    severity = Severity.LOW
    confidence = Confidence.MEDIUM
    description = "A swap call passes no `deadline`, so a pending transaction stays valid indefinitely."
    impact = "A transaction held by the sequencer can execute hours later at a price the user never saw."
    recommendation = "Pass a caller-supplied deadline (`block.timestamp + 30`) and check it."
    references = ("https://solodit.xyz/issues",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            if not re.search(r"(swapExact\w*|exactInput\w*|\.swap\s*\()", fn.body):
                continue
            if re.search(r"(?i)deadline", fn.body + fn.header):
                continue
            yield self.make(ctx, fn, fn.offset)
            return


# ---------------------------------------------------------------------------
# BA-026 fee-on-transfer assumption
# ---------------------------------------------------------------------------

@register
class FeeOnTransferAssumption(Detector):
    id = "BA-026"
    title = "Assumes the received amount equals the sent amount"
    severity = Severity.LOW
    confidence = Confidence.MEDIUM
    description = (
        "The code compares a balance delta to the requested amount with equality. Fee-on-transfer and "
        "rebasing tokens deliver less than requested, so the check reverts or mis-credits."
    )
    impact = "Deposits with such a token fail, or credit more than arrived."
    recommendation = "Measure the delta and credit that: `uint256 received = balanceAfter - balanceBefore;`."
    references = ("https://solodit.xyz/issues",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            for start, stmt in statements(fn.body):
                if "balanceOf" in stmt and re.search(r"(==|>=)\s*\w*[Aa]mount", stmt):
                    yield self.make(ctx, fn, fn.body_offset + start)
                    break


# ---------------------------------------------------------------------------
# BA-027 share price from token balance
# ---------------------------------------------------------------------------

@register
class BalanceBasedSharePrice(Detector):
    id = "BA-027"
    title = "Share price derived from the contract's token balance"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "Shares are priced from `balanceOf(address(this))`. Anyone can inflate that balance by "
        "transferring tokens in directly, which moves the price without minting shares."
    )
    impact = "First-depositor / donation attack: the attacker donates to skew the ratio and takes the next depositor's funds."
    recommendation = "Track internal accounting instead of the live balance, and mint a small dead share amount on the first deposit."
    references = ("https://docs.openzeppelin.com/contracts/4.x/erc4626#defending-with-virtual-shares",)

    def run(self, ctx: Ctx) -> Iterable[Finding]:
        for fn in ctx.contract.functions:
            if not fn.has_body:
                continue
            match = re.search(r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)", fn.body)
            if not match:
                continue
            if "/" not in fn.body:
                continue
            if not re.search(r"(?i)(totalsupply|totalshares|shares|shareprice|assets)", fn.body):
                continue
            yield self.make(ctx, fn, fn.body_offset + match.start())


# ---------------------------------------------------------------------------
# public helpers
# ---------------------------------------------------------------------------

def detector_metadata() -> List[dict]:
    return [
        {
            "id": det.id,
            "title": det.title,
            "severity": det.severity.label,
            "confidence": det.confidence.label,
            "scope": getattr(det, "scope", "function"),
            "description": det.description,
            "impact": det.impact,
            "recommendation": det.recommendation,
            "references": list(det.references),
        }
        for det in sorted(REGISTRY, key=lambda d: d.id)
    ]
