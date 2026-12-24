# Detector set

Every check below is a structural test over parsed Solidity, not a keyword match.
`27` detectors, sorted by id. Severity is the default; some detectors adjust it per finding.

| ID | Check | Severity | Scope |
| --- | --- | --- | --- |
| BA-001 | State updated after an external call (reentrancy) | High | function |
| BA-002 | Privileged function is callable by anyone | High | function |
| BA-003 | Return value of a low-level call is ignored | Medium | function |
| BA-004 | Authorization uses tx.origin | High | function |
| BA-005 | delegatecall into a target that can change or comes from input | Critical | function |
| BA-006 | selfdestruct reachable without access control | Critical | function |
| BA-007 | Initializer can be called by anyone, more than once | High | function |
| BA-008 | Weak on-chain randomness | High | function |
| BA-009 | Price taken from AMM spot reserves | High | function |
| BA-010 | ERC20 transfer return value is ignored | Medium | function |
| BA-011 | Signature can be replayed (no nonce or domain separation) | High | function |
| BA-012 | Swap executed without a slippage bound | High | function |
| BA-013 | Loop bound comes from a storage array that can grow | Medium | function |
| BA-014 | Secret material is committed in the source | Critical | file |
| BA-015 | Arbitrary call: target and calldata both come from the caller | Critical | function |
| BA-016 | Unsafe integer downcast | Medium | function |
| BA-017 | block.number used as a clock (Base is a 2-second L2) | Medium | function |
| BA-018 | Contract accepts ETH but has no path to send it out | Medium | contract |
| BA-019 | Privileged setter accepts the zero address | Low | function |
| BA-020 | Pragma or licence header needs attention | Info | file |
| BA-021 | Owner can pause, re-price, blacklist or upgrade | Info | contract |
| BA-022 | Upgradeable contract has no storage gap | Low | contract |
| BA-023 | ETH sent with transfer() / send() (2300 gas) | Low | function |
| BA-024 | ERC20 approve changes a non-zero allowance directly | Low | function |
| BA-025 | Swap has no deadline | Low | function |
| BA-026 | Assumes the received amount equals the sent amount | Low | function |
| BA-027 | Share price derived from the contract's token balance | Medium | function |

## Details

### BA-001 — State updated after an external call (reentrancy)

- **Severity:** High (default confidence High)
- **Scope:** function
- **What it is:** The function hands control to another contract before it finishes updating its own state. The callee can call back in and observe the stale state.
- **Why it matters:** An attacker contract can re-enter and withdraw or mint more than it owns. This is the most exploited bug class on EVM chains, including Base.
- **Fix:** Follow checks-effects-interactions: update balances and flags before the external call. Add a nonReentrant guard, and prefer pull-payments over pushing ETH.
- **References:** SWC-107, https://swcregistry.io/docs/SWC-107

### BA-002 — Privileged function is callable by anyone

- **Severity:** High (default confidence Medium)
- **Scope:** function
- **What it is:** A state-changing function with a privileged name (setter, mint, pause, withdraw, upgrade) is public or external and contains no caller check and no access-control modifier.
- **Why it matters:** Any address can take the privileged action: drain funds, mint supply, or brick the contract.
- **Fix:** Guard it with onlyOwner / onlyRole, or an explicit `require(msg.sender == owner)`; for upgrade hooks use `_authorizeUpgrade`.
- **References:** SWC-105, https://swcregistry.io/docs/SWC-105

### BA-003 — Return value of a low-level call is ignored

- **Severity:** Medium (default confidence High)
- **Scope:** function
- **What it is:** `call` / `send` return a success flag instead of reverting. The flag is not checked, so a failed transfer continues as if it had succeeded.
- **Why it matters:** Accounting drifts from reality: users are credited for funds that never moved.
- **Fix:** Wrap the call in `require(success, "...")`, or use Address.sendValue / SafeERC20.
- **References:** SWC-104, https://swcregistry.io/docs/SWC-104

### BA-004 — Authorization uses tx.origin

- **Severity:** High (default confidence High)
- **Scope:** function
- **What it is:** `tx.origin` is the account that started the transaction, not the immediate caller. A phishing contract that calls this one passes the check.
- **Why it matters:** Any contract the owner interacts with can act on their behalf here.
- **Fix:** Use `msg.sender` (or `_msgSender()`), never `tx.origin`, for authorization.
- **References:** SWC-115, https://swcregistry.io/docs/SWC-115

### BA-005 — delegatecall into a target that can change or comes from input

- **Severity:** Critical (default confidence High)
- **Scope:** function
- **What it is:** `delegatecall` runs foreign code in this contract's storage. The target is a function parameter, calldata, or a mutable state variable, so it is not fixed at deploy time.
- **Why it matters:** Whoever controls the target controls this contract's storage, including ownership and balances.
- **Fix:** Delegatecall only into an immutable implementation, and restrict upgrades to a timelock or multisig with `_authorizeUpgrade`.
- **References:** SWC-112, https://swcregistry.io/docs/SWC-112

### BA-006 — selfdestruct reachable without access control

- **Severity:** Critical (default confidence High)
- **Scope:** function
- **What it is:** A function that destroys the contract has no caller restriction.
- **Why it matters:** Anyone can wipe the contract and its code, taking every balance with it.
- **Fix:** Remove selfdestruct, or gate it behind onlyOwner plus a timelock. EIP-6780 limits it to same-tx creation.
- **References:** SWC-106, https://swcregistry.io/docs/SWC-106

### BA-007 — Initializer can be called by anyone, more than once

- **Severity:** High (default confidence Medium)
- **Scope:** function
- **What it is:** An `initialize`-style function is externally callable without the `initializer` modifier and without an `initialized` flag check.
- **Why it matters:** An attacker front-runs deployment or re-initializes later to set themselves as owner.
- **Fix:** Use OpenZeppelin `initializer` / `reinitializer(n)`, and call `_disableInitializers()` in the constructor.
- **References:** https://docs.openzeppelin.com/upgrades-plugins/wizard/writing

### BA-008 — Weak on-chain randomness

- **Severity:** High (default confidence High)
- **Scope:** function
- **What it is:** Randomness is derived from block attributes (timestamp, number, prevrandao, blockhash). Validators and, on Base, the sequencer see these before the transaction lands.
- **Why it matters:** A searcher can predict or bias the draw and win every time.
- **Fix:** Use a VRF (Chainlink VRF on Base) or a commit-reveal scheme.
- **References:** SWC-120, https://swcregistry.io/docs/SWC-120

### BA-009 — Price taken from AMM spot reserves

- **Severity:** High (default confidence Medium)
- **Scope:** function
- **What it is:** The contract prices assets from the instantaneous reserves of a pool (getReserves / slot0). Those values are movable inside a single transaction.
- **Why it matters:** A flash loan can push the price, hit this function, and unwind in one block.
- **Fix:** Use a manipulation-resistant feed: Chainlink on Base, or a TWAP with a meaningful window.
- **References:** https://docs.uniswap.org/contracts/v2/guides/smart-contract-integration/building-an-oracle

### BA-010 — ERC20 transfer return value is ignored

- **Severity:** Medium (default confidence High)
- **Scope:** function
- **What it is:** A token `transfer` / `transferFrom` / `approve` result is discarded. Tokens that return false instead of reverting (USDT-style, several on Base) fail silently.
- **Why it matters:** The contract records a payment that never happened.
- **Fix:** Use OpenZeppelin SafeERC20 (`safeTransfer`, `safeTransferFrom`) or check the boolean.
- **References:** https://docs.openzeppelin.com/contracts/4.x/api/token/erc20#SafeERC20

### BA-011 — Signature can be replayed (no nonce or domain separation)

- **Severity:** High (default confidence Medium)
- **Scope:** function
- **What it is:** The contract recovers a signer with `ecrecover` but the signed payload has no per-signer nonce and no chain/contract binding (EIP-712 domain or block.chainid).
- **Why it matters:** The same signature works twice, and on every fork or sibling deployment of the contract.
- **Fix:** Hash a struct that includes a used nonce, block.chainid and address(this) (EIP-712), mark the nonce used before the external effect, and use ECDSA.recover.
- **References:** SWC-121, https://swcregistry.io/docs/SWC-121

### BA-012 — Swap executed without a slippage bound

- **Severity:** High (default confidence Medium)
- **Scope:** function
- **What it is:** A swap is executed without a minimum-output (or maximum-input) parameter, so the trade accepts any price the pool offers at execution time.
- **Why it matters:** A sandwich bot brackets the transaction and takes the difference; on Base this is routine MEV.
- **Fix:** Pass a caller-supplied `minAmountOut` (or `sqrtPriceLimitX96`) and check it against a reference price.
- **References:** https://solodit.xyz/issues

### BA-013 — Loop bound comes from a storage array that can grow

- **Severity:** Medium (default confidence Medium)
- **Scope:** function
- **What it is:** A loop iterates to the length of a dynamic storage array. Every entry adds gas to the call, and the array only ever grows.
- **Why it matters:** The function stops being callable once the array is large enough (denial of service), which can freeze withdrawals.
- **Fix:** Use a pull-pattern with an index cursor, cap the array size, or bound the loop per call.
- **References:** SWC-128, https://swcregistry.io/docs/SWC-128

### BA-014 — Secret material is committed in the source

- **Severity:** Critical (default confidence High)
- **Scope:** file
- **What it is:** A private key, mnemonic or seed phrase is embedded in the contract source.
- **Why it matters:** Anyone reading the verified source owns that key. If it is also the deployer, every balance is gone.
- **Fix:** Remove the value, rotate the key, and pass secrets in at deploy time from an external signer.
- **References:** SWC-136, https://swcregistry.io/docs/SWC-136

### BA-015 — Arbitrary call: target and calldata both come from the caller

- **Severity:** Critical (default confidence High)
- **Scope:** function
- **What it is:** The function takes an address and a `bytes` payload from its arguments and forwards them with `call`. The caller decides what code runs, from this contract's address.
- **Why it matters:** Anyone can make the contract call any other contract with its own privileges, including token approvals it holds.
- **Fix:** Remove the generic call, or allowlist both the target and the selector, and keep the contract free of value and approvals.
- **References:** SWC-117

### BA-016 — Unsafe integer downcast

- **Severity:** Medium (default confidence Medium)
- **Scope:** function
- **What it is:** A 256-bit value (or an arithmetic expression) is cast to a narrower integer. Solidity truncates silently, so a large value wraps to a small one.
- **Why it matters:** A balance or amount silently changes value, which breaks accounting and can be farmed.
- **Fix:** Use OpenZeppelin SafeCast (`toUint128`, `toUint96`, ...), or check the bound with `require` first.
- **References:** https://docs.openzeppelin.com/contracts/4.x/api/utils#SafeCast

### BA-017 — block.number used as a clock (Base is a 2-second L2)

- **Severity:** Medium (default confidence Medium)
- **Scope:** function
- **What it is:** Timing is derived from `block.number`. On Base the L2 block number advances roughly every two seconds, and the sequencer controls it, so a constant tuned on Ethereum L1 is wrong here by 6x.
- **Why it matters:** Vesting, cooldowns and auction windows fire at the wrong time; the sequencer can also nudge the count.
- **Fix:** Use `block.timestamp` (seconds) for elapsed time, or an oracle clock. Keep block.number only where you mean L1 block arithmetic.
- **References:** https://docs.base.org/base-chain/network-information/network-faucets

### BA-018 — Contract accepts ETH but has no path to send it out

- **Severity:** Medium (default confidence Medium)
- **Scope:** contract
- **What it is:** A payable function or a payable receive/fallback lets ETH in, and no function in the contract ever transfers value out.
- **Why it matters:** ETH sent to the contract is stuck forever unless a selfdestruct or a later upgrade moves it.
- **Fix:** Add an owner-gated withdraw with a reentrancy guard, or make the contract explicitly non-payable.
- **References:** SWC-105

### BA-019 — Privileged setter accepts the zero address

- **Severity:** Low (default confidence Medium)
- **Scope:** function
- **What it is:** An address parameter is stored in state with no `address(0)` check.
- **Why it matters:** A typo or an empty input zeroes the role, which can lock the contract out of its own admin functions.
- **Fix:** Add `require(newValue != address(0), "zero address")` before assigning.
- **References:** https://solodit.xyz/issues

### BA-020 — Pragma or licence header needs attention

- **Severity:** Info (default confidence High)
- **Scope:** file
- **What it is:** The file's compiler pragma or SPDX header does not follow the usual production convention.
- **Why it matters:** A floating pragma compiles to different bytecode over time; a missing licence header blocks some verification tooling.
- **Fix:** Pin an exact compiler version, keep it at 0.8.x or newer, and add an SPDX identifier.
- **References:** SWC-103, https://swcregistry.io/docs/SWC-103

### BA-021 — Owner can pause, re-price, blacklist or upgrade

- **Severity:** Info (default confidence High)
- **Scope:** contract
- **What it is:** Privileged functions let one key change behaviour that users rely on.
- **Why it matters:** Users trust the owner key, not only the code. That is a design decision worth stating in the docs.
- **Fix:** Document the powers, put them behind a multisig plus a timelock, and emit an event on every change.
- **References:** https://solodit.xyz/issues

### BA-022 — Upgradeable contract has no storage gap

- **Severity:** Low (default confidence Medium)
- **Scope:** contract
- **What it is:** The contract is upgradeable (Initializable / UUPS / ERC1967) and declares state variables without a reserved `__gap`.
- **Why it matters:** Adding a variable in a later version shifts every slot below it and corrupts the proxy's state.
- **Fix:** Reserve `uint256[N] private __gap;` sized for future variables, and keep the layout documented.
- **References:** https://docs.openzeppelin.com/upgrades-plugins/1.x/writing-upgradeable

### BA-023 — ETH sent with transfer() / send() (2300 gas)

- **Severity:** Low (default confidence Medium)
- **Scope:** function
- **What it is:** `transfer` and `send` forward a fixed 2300 gas stipend. A recipient with a smart account or a multisig wallet cannot receive it, and the transfer reverts or silently fails.
- **Why it matters:** On Base smart accounts are common, so payouts to them break.
- **Fix:** Use `(bool ok, ) = to.call{value: amount}("")` plus a reentrancy guard, or Address.sendValue.
- **References:** https://consensys.net/diligence/blog/2019/09/stop-using-soliditys-transfer-now/

### BA-024 — ERC20 approve changes a non-zero allowance directly

- **Severity:** Low (default confidence Medium)
- **Scope:** function
- **What it is:** Allowance is set to a new non-zero value without resetting it to zero first. The classic approve/transferFrom race lets the spender use both the old and the new allowance.
- **Why it matters:** A spender watching the mempool can take up to the sum of both allowances.
- **Fix:** Use `forceApprove` / `safeIncreaseAllowance`, or set the allowance to zero first.
- **References:** https://docs.openzeppelin.com/contracts/4.x/api/token/erc20#SafeERC20-forceApprove-address-address-uint256-

### BA-025 — Swap has no deadline

- **Severity:** Low (default confidence Medium)
- **Scope:** function
- **What it is:** A swap call passes no `deadline`, so a pending transaction stays valid indefinitely.
- **Why it matters:** A transaction held by the sequencer can execute hours later at a price the user never saw.
- **Fix:** Pass a caller-supplied deadline (`block.timestamp + 30`) and check it.
- **References:** https://solodit.xyz/issues

### BA-026 — Assumes the received amount equals the sent amount

- **Severity:** Low (default confidence Medium)
- **Scope:** function
- **What it is:** The code compares a balance delta to the requested amount with equality. Fee-on-transfer and rebasing tokens deliver less than requested, so the check reverts or mis-credits.
- **Why it matters:** Deposits with such a token fail, or credit more than arrived.
- **Fix:** Measure the delta and credit that: `uint256 received = balanceAfter - balanceBefore;`.
- **References:** https://solodit.xyz/issues

### BA-027 — Share price derived from the contract's token balance

- **Severity:** Medium (default confidence Medium)
- **Scope:** function
- **What it is:** Shares are priced from `balanceOf(address(this))`. Anyone can inflate that balance by transferring tokens in directly, which moves the price without minting shares.
- **Why it matters:** First-depositor / donation attack: the attacker donates to skew the ratio and takes the next depositor's funds.
- **Fix:** Track internal accounting instead of the live balance, and mint a small dead share amount on the first deposit.
- **References:** https://docs.openzeppelin.com/contracts/4.x/erc4626#defending-with-virtual-shares

