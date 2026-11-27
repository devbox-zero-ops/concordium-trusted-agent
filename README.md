# ConcordTrust x402 Gateway

**Identity-Gated Agentic Payments on Concordium** — combining **CIS-8004** on-chain agent badges, **CIS-8** cross-chain EVM key proofs, **Concordium Web3 ID ZKP** Verify-and-Access policy enforcement, and **`@x402/concordium`** HTTP `402 Payment Required` settlement powered by **Protocol 10 V1 Sponsored Transactions**.

Built by **DevBox Zero Ops** for the **Encode Club · Concordium Trusted Agents Hackathon**.

- **Live Dashboard (GitHub Pages)**: `https://devbox-zero-ops.github.io/concordium-trusted-agent/`
- **Hosted Agent Card (ERC-8004 + A2A v1.0)**: `https://devbox-zero-ops.github.io/concordium-trusted-agent/agent-card.json`
- **Production Roadmap**: [PATH_TO_PRODUCTION.md](./PATH_TO_PRODUCTION.md)

---

## Why ConcordTrust?

Autonomous agents paying for APIs via HTTP `402` face two unsolved problems on legacy chains:

1. **Gas & Key Friction**: Agents must hold native gas tokens just to pay for micro-services, and sponsoring gas blindly exposes facilitators to Sybil/drain attacks.
2. **Identity & Compliance Gap**: Standard HTTP `402` servers cannot verify whether an incoming agent is authorized, tamper-free, linked to a known cross-chain identity, or compliant with age/jurisdiction rules.

**ConcordTrust x402 Gateway** solves both natively on Concordium:

- **Pre-Flight Trust Gate (`src/policy-guard.ts`)**: Before issuing a sponsored payment challenge, the gateway verifies the caller's **CIS-8004** badge liveness (`is_active`), **SHA-256** Agent Card integrity against the on-chain `metadata_hash`, **CIS-8** external EVM key binding (`eip155:1`), rolling per-tx and 24-hour microCCD spend caps, and optional **Concordium Web3 ID ZKP** statements. Revoked or non-compliant agents are rejected with `403 Forbidden` before any gas is sponsored.
- **Gasless Protocol 10 Sponsored x402 (`src/x402-gateway.ts`)**: Compliant agents receive an `@x402/concordium` v2 `402 Payment Required` challenge (`ccd:4221332d34e1694168c2a0c0b3fd0f27`) containing `extra.feePayer`. The agent signs a **Protocol 10 V1 Sponsored Transaction** paying `0 CCD` in gas, and the gateway facilitator validates expiry/amount, co-signs gas, and settles with deterministic ConcordiumBFT finality.

---

## Concordium Components Used

| Component | Usage in ConcordTrust |
| --- | --- |
| **Agent Registry MCP Server** (`https://agent-registry-mcp.concordium.com/mcp`) | Real JSON-RPC 2.0 client (`src/mcp-client.ts`) calling `network_status`, `check_badge`, `agents_by_owner`, `build_agent_card`, `build_register`, `build_cis8_canonical_bytes`, and `build_cis8_register`. |
| **Agent Registry Indexer** (`https://agent-registry-indexer.concordium.com/status`) | Live chain height, sync lag, and registered agent telemetry in CLI and static web dashboard (`docs/index.html`). |
| **CIS-8004 & CIS-8 Contracts** | Testnet `<12802, 0>` (CIS-8004) & `<12801, 0>` (CIS-8); Mainnet `<10082, 0>` & `<10081, 0>` referenced in `docs/agent-card.json` and `PATH_TO_PRODUCTION.md`. |
| **`@x402/concordium` + `@x402/core`** | `ExactConcordiumScheme` server price parsing, `enhancePaymentRequirements` (`extra.feePayer`), CAIP-2 network constants, `MAX_EXPIRY_OFFSET_SECONDS`, and `CCDExplorer` URL helpers. |
| **`@concordium/web-sdk`** | Concordium account addressing and transaction primitives for Protocol 10 V1 sponsored transfers and PLT (`USDR`) settlement. |
| **Concordium Web3 ID (Verify & Access)** | Zero-knowledge attribute statement validation (`over18`, `jurisdictionAllowed`, custom cryptographic verifier hook) in `TrustPolicyGuard`. |

---

## Repository Structure

```text
concordium-trusted-agent/
├── src/
│   ├── mcp-client.ts        # JSON-RPC 2.0 client for agent-registry-mcp.concordium.com
│   ├── policy-guard.ts      # CIS-8004 / SHA-256 / CIS-8 / spend-cap / Web3 ID ZKP engine
│   ├── x402-gateway.ts      # HTTP 402 server & client using @x402/concordium + Protocol 10 sponsored flow
│   └── cli.ts               # Live CLI: status, verify-badge, build-card, simulate-x402
├── tests/
│   └── gateway.test.ts      # Unit + live MCP integration tests (Vitest)
├── docs/
│   ├── index.html           # Interactive GitHub Pages dashboard (live indexer + badge verifier + simulator)
│   └── agent-card.json      # Combined ERC-8004 + A2A v1.0 Agent Card with concordium-badge/v1
├── onchain/                 # Testnet registration & on-chain verification scripts/artifacts
├── PATH_TO_PRODUCTION.md    # Mainnet migration, PLT USDR settlement & Web3 ID compliance plan
├── package.json
├── tsconfig.json
└── LICENSE                  # MIT
```

---

## Quick Start

### Prerequisites
- Node.js `>= 20`
- npm `>= 10`

### Install & Verify

```bash
npm install
npm run typecheck
npm test
```

### Run CLI Commands (Live Against Concordium Testnet)

```bash
# 1. Query live Concordium Agent Registry MCP & Indexer telemetry
npm run cli -- status --network testnet

# 2. Verify a CIS-8004 badge or Concordium account live via MCP
npm run cli -- verify-badge 3XSLuJcXg6xEua6iBPnWacc3iWh93yEDMCqX8FbE3RDSbEnT9P --network testnet

# 3. Build a canonical A2A + concordium-badge/v1 Agent Card via MCP
npm run cli -- build-card --network testnet

# 4. Run end-to-end Protocol 10 Sponsored x402 simulation (with Web3 ID ZKP enabled)
npm run cli -- simulate-x402 --amount 50000 --zkp
```

### Run the Gateway Server Locally

```bash
npm run gateway
# Listening on http://127.0.0.1:4020
# GET  /health
# GET  /.well-known/agent-card.json
# POST /api/v1/trusted-inference
```

---

## License

[MIT](./LICENSE) — Copyright (c) 2026 DevBox Zero Ops.
