# base-contract-auditor

A Python script that audits smart contracts on Base mainnet for common vulnerabilities and writes a security report.

Give it an address. It pulls the verified source from Sourcify (no API key) or Basescan/Etherscan, parses it, runs 27 structural detectors, and produces a Markdown report plus machine-readable JSON and SARIF for CI.

```
$ python -m baseaudit audit 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 --follow-proxy
base-contract-auditor 1.0.0
target: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
findings: Medium 1, Low 1, Info 5
risk score: 6/100
report: reports/usdc-20261224-044400.md
report: reports/usdc-20261224-044400.json
gate: pass
```

That run is real: it is Circle's USDC on Base, proxy followed to the implementation, 28 source files. A production token should score low, and it does. The same tool on a contract with planted bugs finds them (see `examples/`).

## Install

Nothing to install. Python 3.8+ standard library only, no network libraries, no API key:

```bash
git clone <this repo> && cd base-contract-auditor
python3 -m baseaudit detectors
```

Optional: `pip install .` gives you a `baseaudit` command.

## Use

```bash
# audit a verified contract on Base (Sourcify, keyless)
python3 -m baseaudit audit 0x4200000000000000000000000000000000000006

# follow an EIP-1967 proxy to its implementation and audit both
python3 -m baseaudit audit 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 --follow-proxy --sources-dir out/usdc

# audit local sources
python3 -m baseaudit scan contracts/ --format md,json,sarif

# run one detector only
python3 -m baseaudit scan contracts/ --only BA-001,BA-004

# CI gate: non-zero exit when anything High or worse is present
python3 -m baseaudit scan contracts/ --fail-on high

# prove the tool works
python3 -m baseaudit selftest
```

| Flag | Meaning |
| --- | --- |
| `--format md,json,sarif` | any combination, all written in one run |
| `--fail-on critical\|high\|medium\|low\|info\|none` | exit code 1 at that threshold (default `high`) |
| `--only BA-001,...` | run a subset of detectors |
| `--provider sourcify\|etherscan` | which explorer to try first; `ETHERSCAN_API_KEY` enables the fallback |
| `--follow-proxy` | also audit the implementation behind an EIP-1967 proxy |
| `--sources-dir DIR` | keep the fetched sources next to the report |

Exit codes: `0` clean at the threshold, `1` findings at the threshold, `2` could not fetch or parse.

## What it reports

Each finding carries a severity, a confidence, a `file:line` location, the offending line, what the pattern is, why it matters, and the fix. Severities are weighted into a 0-100 risk score (Critical 40, High 15, Medium 5, Low 1) and a plain verdict: *do not deploy*, *fix before deploy*, *fix soon*, or *no blocking issue*.

| ID | Check | Default severity |
| --- | --- | --- |
| BA-001 | State updated after an external call (reentrancy) | High |
| BA-002 | Privileged function callable by anyone | High |
| BA-003 | Low-level call return value ignored | Medium |
| BA-004 | `tx.origin` used for authorization | High |
| BA-005 | `delegatecall` into a mutable or caller-supplied target | Critical |
| BA-006 | `selfdestruct` without access control | Critical |
| BA-007 | Unprotected / re-callable initializer | High |
| BA-008 | Weak randomness from block attributes | High |
| BA-009 | Price from AMM spot reserves or current tick | High |
| BA-010 | ERC20 transfer return value ignored | Medium |
| BA-011 | Signature replay (no nonce / domain) | High |
| BA-012 | Swap without a slippage bound | High |
| BA-013 | Loop over a storage array that can grow | Medium |
| BA-014 | Private key or mnemonic in the source | Critical |
| BA-015 | Arbitrary call (target and calldata from the caller) | Critical |
| BA-016 | Unsafe integer downcast | Medium |
| BA-017 | `block.number` used as a clock on Base's 2-second L2 | Medium |
| BA-018 | Payable contract with no way to send ETH out | Medium |
| BA-019 | Privileged setter accepts the zero address | Low |
| BA-020 | Pragma / licence header hygiene | Info |
| BA-021 | Owner can pause, re-price, blacklist or upgrade | Info |
| BA-022 | Upgradeable contract without a storage gap | Low |
| BA-023 | ETH sent with `transfer()`/`send()` (2300 gas) | Low |
| BA-024 | `approve` race (non-zero to non-zero) | Low |
| BA-025 | Swap without a deadline | Low |
| BA-026 | Assumes received amount equals sent amount | Low |
| BA-027 | Share price derived from the token balance | Medium |

Full descriptions, impact and fix for each are in [`docs/DETECTORS.md`](docs/DETECTORS.md).

## How it works

1. **Fetch.** `Sourcify v2` (`/server/v2/contract/8453/<address>?fields=all`) returns every source file, the compiler version, the ABI and the proxy resolution. `Etherscan V2` (`chainid=8453`) is the fallback, including the `{{...}}` standard-JSON source format. Duplicate source paths are collapsed by content hash.
2. **Parse.** `baseaudit/solidity.py` blanks out comments and string bodies while preserving byte offsets and newlines, then builds contracts, functions, modifiers and state variables with real positions. Braces inside strings cannot break the structure, and nothing matches inside a comment.
3. **Detect.** Each detector is a class with a stable id. Checks are structural: call order versus state writes, which modifier guards a function, cast widths against declared types, which arguments a swap receives, whether a recipient comes from the caller. Not keyword lists.
4. **Report.** Markdown for a human, JSON for tooling, SARIF for GitHub code scanning. Findings are deduplicated and sorted by severity then confidence.

## Testing

```bash
python3 -m unittest discover -s tests -t .
# Ran 43 tests ... OK
BASEAUDIT_LIVE=1 python3 -m unittest tests.test_fetch.LiveBaseMainnet   # network check
```

The suite is a precision harness: 23 deliberately vulnerable fixtures, each mapped to the detector that must fire, plus 9 "must not fire" assertions that catch over-reach, and 6 clean contracts that must produce **zero** findings (a vault with checks-effects-interactions and SafeERC20, an ownable registry, a Chainlink price consumer, a slippage-bounded swapper, a VRF raffle, an ERC20).

The detectors were also calibrated against production code, because a scanner that screams at audited contracts is useless:

| Contract on Base | Result |
| --- | --- |
| USDC `0x8335...2913` (proxy followed) | 1 Medium, 1 Low, 5 Info, risk 6/100 |
| WETH `0x4200...0006` | 1 Low, 2 Info, risk 1/100 |
| Uniswap SwapRouter02 `0x2626...e481` | 3 Medium, 9 Low, risk 24/100 |
| Aerodrome Router `0xcF77...4E43` | 3 High, 4 Low, risk 49/100 |

Those runs are checked in under `examples/real/` so you can compare against your own.

## Limits

- Static analysis of verified source. It does not execute, fuzz or prove anything, and a clean report is not a clean bill of health.
- Bytecode-only or unverified contracts are refused, not guessed at.
- Economic and cross-contract invariants are only flagged where the pattern is visible in the audited source.
- Confidence is per finding: High means the pattern is unambiguous, Medium means a reviewer should confirm the surrounding logic.
- Base-specific: L2 block timing, sequencer ordering, USDC's 6 decimals and proxy shape are accounted for where they change a finding's meaning.

## License

MIT.
