# Smart contract security report: aerodrome-router

| Field | Value |
| --- | --- |
| Address | `0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43` |
| Chain | Base (chain id 8453) |
| Source | verified via sourcify |
| Compiler | 0.8.19+commit.7dd6d404 |
| Files analysed | 1 |
| Detectors run | 27 |
| Generated | 2026-12-24T04:44:08Z |
| Tool | base-contract-auditor 1.0.0 |

## Result

**Fix before deploying. At least one High issue is reachable from an external call.**

Risk score **49/100** (weighted: Critical 40, High 15, Medium 5, Low 1).

| Severity | Count |
| --- | --- |
| Critical | 0 |
| High | 3 |
| Medium | 0 |
| Low | 4 |
| Info | 0 |
| **Total** | **7** |

## Findings

### 1. [HIGH] Price taken from AMM spot reserves (BA-009)

`Router.sol:2274` · Router.quoteAddLiquidity · confidence Medium

```solidity
(reserveA, reserveB) = getReserves(tokenA, tokenB, stable, _factory);
```

**What it is.** The contract prices assets from the instantaneous reserves of a pool (getReserves / slot0). Those values are movable inside a single transaction.

**Why it matters.** A flash loan can push the price, hit this function, and unwind in one block.

**Fix.** Use a manipulation-resistant feed: Chainlink on Base, or a TWAP with a meaningful window.

References: https://docs.uniswap.org/contracts/v2/guides/smart-contract-integration/building-an-oracle

### 2. [HIGH] Price taken from AMM spot reserves (BA-009)

`Router.sol:2306` · Router.quoteRemoveLiquidity · confidence Medium

```solidity
(uint256 reserveA, uint256 reserveB) = getReserves(tokenA, tokenB, stable, _factory);
```

**What it is.** The contract prices assets from the instantaneous reserves of a pool (getReserves / slot0). Those values are movable inside a single transaction.

**Why it matters.** A flash loan can push the price, hit this function, and unwind in one block.

**Fix.** Use a manipulation-resistant feed: Chainlink on Base, or a TWAP with a meaningful window.

References: https://docs.uniswap.org/contracts/v2/guides/smart-contract-integration/building-an-oracle

### 3. [HIGH] Swap executed without a slippage bound (BA-012)

`Router.sol:2560` · Router.UNSAFE_swapExactTokensForTokens · confidence Medium

```solidity
_swap(amounts, routes, to);
```

**What it is.** A swap is executed without a minimum-output (or maximum-input) parameter, so the trade accepts any price the pool offers at execution time.

**Why it matters.** A sandwich bot brackets the transaction and takes the difference; on Base this is routine MEV.

**Fix.** Pass a caller-supplied `minAmountOut` (or `sqrtPriceLimitX96`) and check it against a reference price.

References: https://solodit.xyz/issues

### 4. [LOW] ETH sent with transfer() / send() (2300 gas) (BA-023)

`Router.sol:2395` · Router.addLiquidityETH · confidence Medium

```solidity
assert(weth.transfer(pool, amountETH));
```

**What it is.** `transfer` and `send` forward a fixed 2300 gas stipend. A recipient with a smart account or a multisig wallet cannot receive it, and the transfer reverts or silently fails.

**Why it matters.** On Base smart accounts are common, so payouts to them break.

**Fix.** Use `(bool ok, ) = to.call{value: amount}("")` plus a reentrancy guard, or Address.sendValue.

References: https://consensys.net/diligence/blog/2019/09/stop-using-soliditys-transfer-now/

### 5. [LOW] Swap has no deadline (BA-025)

`Router.sol:2475` · Router._swap · confidence Medium

```solidity
function _swap(uint256[] memory amounts, Route[] memory routes, address _to) internal virtual {
```

**What it is.** A swap call passes no `deadline`, so a pending transaction stays valid indefinitely.

**Why it matters.** A transaction held by the sequencer can execute hours later at a price the user never saw.

**Fix.** Pass a caller-supplied deadline (`block.timestamp + 30`) and check it.

References: https://solodit.xyz/issues

### 6. [LOW] ETH sent with transfer() / send() (2300 gas) (BA-023)

`Router.sol:2523` · Router.swapExactETHForTokens · confidence Medium

```solidity
assert(weth.transfer(poolFor(routes[0].from, routes[0].to, routes[0].stable, routes[0].factory), amounts[0]));
```

**What it is.** `transfer` and `send` forward a fixed 2300 gas stipend. A recipient with a smart account or a multisig wallet cannot receive it, and the transfer reverts or silently fails.

**Why it matters.** On Base smart accounts are common, so payouts to them break.

**Fix.** Use `(bool ok, ) = to.call{value: amount}("")` plus a reentrancy guard, or Address.sendValue.

References: https://consensys.net/diligence/blog/2019/09/stop-using-soliditys-transfer-now/

### 7. [LOW] ETH sent with transfer() / send() (2300 gas) (BA-023)

`Router.sol:2619` · Router.swapExactETHForTokensSupportingFeeOnTransferTokens · confidence Medium

```solidity
assert(weth.transfer(poolFor(routes[0].from, routes[0].to, routes[0].stable, routes[0].factory), amountIn));
```

**What it is.** `transfer` and `send` forward a fixed 2300 gas stipend. A recipient with a smart account or a multisig wallet cannot receive it, and the transfer reverts or silently fails.

**Why it matters.** On Base smart accounts are common, so payouts to them break.

**Fix.** Use `(bool ok, ) = to.call{value: amount}("")` plus a reentrancy guard, or Address.sendValue.

References: https://consensys.net/diligence/blog/2019/09/stop-using-soliditys-transfer-now/

## Method

### How this was produced

The source is parsed with an offset-preserving Solidity reader: comments and string bodies are
blanked out before matching, so a hit is real code and every location maps to the original
file:line. Each detector encodes one bug class with a structural check (call order, caller
checks, cast widths, swap arguments), not a keyword list. Detectors are listed in the appendix.

### Limits you should know

- This is static analysis of verified source. It does not execute the contract, fuzz it, or prove
  properties. Absence of findings is not a clean bill of health.
- Unverified or bytecode-only contracts cannot be analysed; the tool stops rather than guessing.
- Cross-contract and economic invariants (oracle design, collateral maths, governance) are only
  flagged when the pattern is visible in the source of the audited contract.
- Base-specific behaviour (2-second L2 blocks, sequencer ordering, USDC's 6 decimals and
  proxy shape) is checked where it changes a finding's meaning, not exhaustively.
- Confidence is stated per finding: High means the pattern is unambiguous in the source, Medium
  means a reviewer should confirm the surrounding logic.

## Appendix: detector set

| ID | Check | Severity |
| --- | --- | --- |
| BA-001 | State updated after an external call (reentrancy) | High |
| BA-002 | Privileged function is callable by anyone | High |
| BA-003 | Return value of a low-level call is ignored | Medium |
| BA-004 | Authorization uses tx.origin | High |
| BA-005 | delegatecall into a target that can change or comes from input | Critical |
| BA-006 | selfdestruct reachable without access control | Critical |
| BA-007 | Initializer can be called by anyone, more than once | High |
| BA-008 | Weak on-chain randomness | High |
| BA-009 | Price taken from AMM spot reserves | High |
| BA-010 | ERC20 transfer return value is ignored | Medium |
| BA-011 | Signature can be replayed (no nonce or domain separation) | High |
| BA-012 | Swap executed without a slippage bound | High |
| BA-013 | Loop bound comes from a storage array that can grow | Medium |
| BA-014 | Secret material is committed in the source | Critical |
| BA-015 | Arbitrary call: target and calldata both come from the caller | Critical |
| BA-016 | Unsafe integer downcast | Medium |
| BA-017 | block.number used as a clock (Base is a 2-second L2) | Medium |
| BA-018 | Contract accepts ETH but has no path to send it out | Medium |
| BA-019 | Privileged setter accepts the zero address | Low |
| BA-020 | Pragma or licence header needs attention | Info |
| BA-021 | Owner can pause, re-price, blacklist or upgrade | Info |
| BA-022 | Upgradeable contract has no storage gap | Low |
| BA-023 | ETH sent with transfer() / send() (2300 gas) | Low |
| BA-024 | ERC20 approve changes a non-zero allowance directly | Low |
| BA-025 | Swap has no deadline | Low |
| BA-026 | Assumes the received amount equals the sent amount | Low |
| BA-027 | Share price derived from the contract's token balance | Medium |

