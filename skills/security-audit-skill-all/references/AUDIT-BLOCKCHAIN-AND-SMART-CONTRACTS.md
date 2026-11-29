# AUDIT MODULE: BLOCKCHAIN, SMART CONTRACTS & WEB3 SECURITY
### Defensive AI Agent Audit Manual for EVM (Solidity/Vyper), Solana (Rust/Anchor), Move, Cairo, Bridges, DeFi Protocols & Wallets

> **Audit Scope:** Static AST/source auditing, formal invariant review, Foundry/Slither verification, proxy storage layout checks, and client wallet key-hygiene inspection. Focuses strictly on finding logic defects and proving invariant fixes via read-only static analyzers and isolated local test suites.

---

## 0. TAXONOMY & STATIC ANALYSIS TOOLCHAIN

- **Parent Weakness Classes:** `Business Logic`, `Broken Access Control`, `Arithmetic Error`, `State Desynchronization`, `Cryptographic Failure`, `Insecure Design`.
- **Standard Static Verification Suite (Run on Local Source Tree):**
  ```sh
  slither . --exclude-informational --exclude-low
  forge test --via-ir
  ```

---

## 1. EVM SMART CONTRACT AUDIT (SOLIDITY & VYPER)

### 1.1 Core Vulnerability & Invariant Matrix
| Flaw Class | Vulnerable Code Pattern | Hardened Defensive Pattern | Severity |
| :--- | :--- | :--- | :--- |
| **Single / Cross-Function Reentrancy** | External `.call{value: ...}` / ERC-777/ERC-1155 callback executed BEFORE state balance decrement | Strict **Checks-Effects-Interactions (CEI)** ordering + OpenZeppelin `ReentrancyGuard` (`nonReentrant`) | **CRITICAL** |
| **Read-Only Reentrancy** | External lending/vault contracts reading pool `get_virtual_price()` / `view` getters during unfinalized state transitions | Guard `view` pricing getters against active lock flags or finalize all reserve/supply updates before external hooks | **HIGH** |
| **Flash-Loan Spot Oracle Manipulation** | Reading instant AMM reserves (`getReserves()`, `slot0()`) to calculate collateral LTV or borrow capacity | Use time-weighted Chainlink/Pyth oracles verifying `answer > 0`, `updatedAt` staleness threshold, `roundId`, & L2 sequencer uptime | **CRITICAL** |
| **Arithmetic & Vault Rounding** | Pre-0.8 math without `SafeMath`; critical protocol accounting inside `unchecked {}`; division before multiplication; rounding in user's favor | Solidity `>= 0.8.20`; multiply before divide (`Math.mulDiv`); round withdrawals/mints strictly against caller; guard ERC-4626 inflation with virtual dead shares | **HIGH** |
| **`tx.origin` Authorization** | `require(tx.origin == owner)` | Enforce `msg.sender` exclusively via OpenZeppelin `Ownable` / `AccessControl` / `Ownable2Step` | **HIGH** |
| **Unchecked Low-Level / ERC-20 Returns** | Ignoring `bool ok` on `.send()` / `.call()` or using non-reverting raw `IERC20.transfer()` / `transferFrom()` | Enforce `SafeERC20` (`safeTransfer`, `safeTransferFrom`, `forceApprove`) and require `ok` on low-level calls | **HIGH** |
| **Proxy Storage & Initializers** | Uninitialized UUPS/Transparent implementation (`initialize()` callable directly); mismatched storage slot layout on upgrade | Call `_disableInitializers()` in implementation `constructor()`, guard `initialize` with `initializer`, follow EIP-1967 slots & OpenZeppelin `validateUpgrade` | **CRITICAL** |
| **Signature Replay & `ecrecover`** | Raw `ecrecover()` returning `address(0)` on bad inputs; missing `chainId`, `verifyingContract`, or monotonic user `nonce` | Use OpenZeppelin `ECDSA.recover` + `SignatureChecker` (ERC-1271 smart wallet support) + EIP-712 domain separator + monotonic nonces | **HIGH** |
| **Strict Balance Equality** | `require(address(this).balance == totalDeposits)` | Track deposits explicitly via internal accounting variables and `>=` assertions (`selfdestruct`/coinbase transfers cannot break protocol) | **MEDIUM** |
| **Weak On-Chain Randomness** | Deriving lottery/mint outcomes from `block.timestamp`, `blockhash`, or `block.prevrandao` | Integrate verifiable off-chain randomness (Chainlink VRF) or multi-party commit-reveal schemes | **HIGH** |
| **Slippage & MEV Exposure** | `amountOutMin = 0` or unbounded `deadline = block.timestamp` | Enforce caller-supplied bounded `minAmountOut` slippage protection and strict finite expiration timestamps | **HIGH** |

---

## 2. GOVERNANCE, CROSS-CHAIN BRIDGES & DEFI ACCESS CONTROL

- **Flash-Vote Governance Prevention:** Confirm DAO proposals measure voting weight strictly from historical block checkpoints (`ERC20Votes.getPastVotes(voter, proposalSnapshot)`), enforce non-bypassable `TimelockController` delays prior to execution, and guard cancellation/quorum thresholds (**CRITICAL**).
- **Cross-Chain Bridge Verification:** Inspect bridge relayer/endpoint contracts to ensure every cross-chain message binds `(srcChainId, dstChainId, srcContract, dstContract, uniqueNonce)`, verifies canonical block finality / valid ZK/validator threshold quorum, and marks consumed message hashes atomically before state execution (**CRITICAL**).
- **NFT Metadata Permanence:** Audit `tokenURI` / `baseURI` functions to confirm immutable content addressing (`ipfs://<CID>` / Arweave) for promised static collections and verify administrative metadata setters are restricted/timelocked (**MEDIUM**).

---

## 3. NON-EVM SMART CONTRACT LANGUAGES (SOLANA RUST/ANCHOR, MOVE, CAIRO)

| Ecosystem | Mandatory Audit Checks | Required Anchor / Language Safeguard | Severity |
| :--- | :--- | :--- | :--- |
| **Solana (Rust / Anchor)** | Unchecked `AccountInfo` missing signer proof, missing program owner validation (account confusion), arbitrary Cross-Program Invocation (CPI) program ID, non-canonical PDA bump reuse, account close revival | Require typed `Signer<'info>`, `Account<'info, T>`, `Program<'info, Expected>`, explicit `bump` seed validation, checked integer math, and zeroed closing data | **CRITICAL** |
| **Move (Sui / Aptos)** | Permissive `copy`/`drop` abilities on value/capability structs enabling cloning or bypassing asset conservation | Restrict coin/token/capability structs to `key` / `store` abilities strictly; validate capability witness ownership | **CRITICAL** |
| **Cairo (Starknet)** | `felt252` modular wraparound errors in financial bounds; L1-to-L2 handler missing source L1 contract validation | Enforce bounded `u128`/`u256` types for accounting and validate exact `from_address` on every `#[l1_handler]` | **HIGH–CRITICAL** |

---

## 3B. ENTRY-POINT MAPPING, WEIRD TOKENS, MULTI-PASS AUDIT LOOP & EXTENDED CHAINS

### 3B.1 State-Changing Entry-Point Graph & Weird ERC20 Checks (`entry-point-analyzer` & `token-integration-analyzer`)
1. **Enumerate Mutating Entry Points Only:** Map every state-changing external interface first—skip `view`/`pure` functions cleanly (`Solidity`: non-view/pure; `Solana`: mutable `AccountInfo` / `mut`; `Move`: public & entry functions mutating resources or capabilities, noting Aptos scripts & Sui PTBs call `public fun`; `TON`: non-`get` recv handlers; `CosmWasm`: non-`query` execute/migrate/reply handlers). Classify each into **Permissionless**, **Role-Restricted**, **Admin/Governance**, and **Deploy Script (`script/`, `*.s.sol`)** — **always audit deploy scripts** because constructor/ownership wiring bugs live there!
2. **Weird ERC20 / Vault Token Matrix:** Protocols integrating arbitrary third-party tokens MUST defend against: **fee-on-transfer** (measure actual pre/post balance delta), **rebasing/yield tokens** (never cache stale share balances), **missing boolean `return`** (USDT/BNB -> `SafeERC20`), **ERC777/callback hooks** (reentrancy via `tokensToSend`), **admin blocklists/pausing** (graceful withdrawal fallback preventing frozen escrow), **flash-mintable** governance tokens, and **ERC-4626 first-depositor share inflation** (virtual offset + dead shares + multiplication before division).

### 3B.2 EIP-1967 Upgradeability & Multi-Pass Deterministic Loop (`OpenZeppelin` & `pashov` Offline Loop)
- **OpenZeppelin Library-First Rule:** Verify contracts import audited `@openzeppelin/contracts` primitives (`AccessControl`, `Ownable2Step`, `Pausable`, `ReentrancyGuard`, `ERC20Permit`, `SafeERC20`) rather than copy-pasting or hand-rolling overrides; audit EIP-1967/UUPS upgrades (`_disableInitializers()`, `__gap` storage layout preservation, `_authorizeUpgrade` strict RBAC) across Solidity, Cairo, Rust Stylus, Stellar Soroban, and Sui Move.
- **Multi-Pass Ledger Discipline (Zero External Calls):** Exclude test/mock/node_modules trees cleanly while keeping deploy scripts in scope; execute structured parallel/multi-pass sweeps tracking confidence scores across passes so later passes hunt missed cross-contract chains rather than repeating Pass-1 hits. *(Strictly strip any remote `curl` version-check or unauthorized live mainnet RPC probes.)*

### 3B.3 Extended Chain Vulnerability Checklists (`Algorand`, `Cosmos`, `Substrate`, `TON`, `Stylus`, `Stellar`)
| Chain / Framework | High-Risk Chain-Specific Flaws to Audit | Mandatory Defense | Severity |
| :--- | :--- | :--- | :--- |
| **Algorand (TEAL / PyTeal)** | Unchecked `RekeyTo != ZeroAddress`, missing `CloseRemainderTo == ZeroAddress`, unchecked `AssetCloseTo`, wrong group transaction index lookup, unvalidated fee draining (`Fee > MaxFee`) | Explicitly constrain `RekeyTo`, `CloseRemainderTo`, `AssetCloseTo == Global.zero_address()` and check exact `Txn.group_index()` / `Gtxn` bounds | **CRITICAL** |
| **Cosmos SDK & CosmWasm** | Non-deterministic Go map iteration breaking consensus, panics inside `BeginBlocker`/`EndBlocker` halting chain, unchecked `sdk.Int` overflow / zero coin spend, unauthenticated IBC `OnRecvPacket` source port/channel | Deterministic sorted iteration, safe `errors.Wrap` instead of `panic()`, validate IBC `channel.port_id` + `counterparty` | **CRITICAL** |
| **Substrate / Polkadot FRAME** | Unbounded `Weight` calculation enabling block stuffing, integer overflow/panic in `on_initialize`/`dispatchable`, missing `ensure_signed`/`ensure_root` or `EnsureOrigin`, flawed `ValidateUnsigned` replay | Verified worst-case benchmarks + `checked_*`/`saturating_*` arithmetic, strict origin checks, fail-closed `InvalidTransaction` | **CRITICAL** |
| **TON (FunC / Tact)** | Treating FunC `-1` true as `1` (integer-as-boolean mask trap), missing bounced-message (`0xFFFFFFFF`) state rollback handling, unauthenticated Jetton notification `sender` forwarding, drained forward TON fees | Validate sender against derived Jetton wallet address, handle `op == 0xffffffff` bounces, reserve storage gas (`raw_reserve`) | **HIGH–CRITICAL** |
| **Arbitrum Stylus & Stellar Soroban** | **Stylus:** Reentrancy during cross-contract VM calls, raw storage cache desync after external call; **Soroban:** Missing `address.require_auth()` / `require_auth_for_args`, temporary vs persistent storage TTL expiry bricking state | Flush/reload storage caches across external calls; explicit `require_auth_for_args` & TTL extension (`extend_ttl`) on critical storage keys | **HIGH–CRITICAL** |

---

## 4. WEB3 DAPP FRONTEND & BROWSER WALLET HYGIENE

- **Browser Wallet Extensions:** Audit extension code for CSPRNG usage (`crypto.getRandomValues`, NEVER `Math.random()`), Argon2id/PBKDF2 + AES-GCM encrypted key vaults, absence of plaintext seed phrases/private keys in `localStorage`/`chrome.storage.local`/Redux logs, and strict auto-lock timers (**CRITICAL**).
- **dApp Approval & Signature UX:** Verify dApps render human-readable EIP-712 typed signatures (`siwe` domain binding against phishing origins), limit default token allowances to exact transaction amounts (`amount`) rather than infinite `type(uint256).max`, and validate ABI contract addresses against pinned verified deployments (**MEDIUM–HIGH**).

---

## 5. SAFE VS. UNSAFE SOLIDITY & SOLANA CODE PATTERNS

```solidity
// UNSAFE: External interaction precedes state update; instant reserve spot pricing
function withdraw(uint256 amt) external {
    require(balances[msg.sender] >= amt);
    (bool ok,) = msg.sender.call{value: amt}("");
    require(ok);
    balances[msg.sender] -= amt;
}

// SAFE REPLACEMENT: ReentrancyGuard + Checks-Effects-Interactions ordering
function withdraw(uint256 amt) external nonReentrant {
    require(balances[msg.sender] >= amt, "Insufficient balance");
    balances[msg.sender] -= amt;
    (bool ok,) = msg.sender.call{value: amt}("");
    require(ok, "Transfer failed");
}
```

### Final Smart Contract & Web3 Audit Checklist
- [ ] `slither .` and invariant Foundry test suites pass cleanly with zero high/critical reentrancy or access-control hits.
- [ ] All external value transfers follow Checks-Effects-Interactions + `nonReentrant` and check return values (`SafeERC20`).
- [ ] Price feeds enforce TWAP/Chainlink freshness, positive price, and L2 sequencer uptime guards.
- [ ] Upgradeable proxies call `_disableInitializers()` in constructors and validate EIP-1967 storage layout compatibility.
- [ ] Governance enforces historical `getPastVotes` snapshots + `TimelockController`; bridges verify unique domain-bound nonces.
- [ ] Non-EVM contracts (Anchor/Move/Cairo) explicitly enforce signer/owner constraints, resource abilities, and checked integer types.
