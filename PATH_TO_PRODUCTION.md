# Path to Production — ConcordTrust x402 Gateway

This document outlines the technical, security, and operational roadmap to graduate **ConcordTrust x402 Gateway** from Concordium Testnet to Concordium Mainnet production.

---

## 1. Mainnet Contract & Network Migration

| Parameter | Testnet (Hackathon) | Mainnet (Production) |
| --- | --- | --- |
| **CAIP-2 Network ID** | `ccd:4221332d34e1694168c2a0c0b3fd0f27` | `ccd:9dd9ca4d19e9393877d2c44b70f89acb` |
| **CIS-8004 Agent Registry** | `<12802, 0>` | `<10082, 0>` |
| **CIS-8 External Key Registry** | `<12801, 0>` | `<10081, 0>` |
| **gRPC Node Endpoint** | `grpc.testnet.concordium.com:20000` | `grpc.mainnet.concordium.software:20000` (plus redundant self-hosted node) |
| **Block Explorer** | `https://ccdexplorer.io/testnet` | `https://ccdexplorer.io/mainnet` |
| **Default Settlement Asset** | `CCD` (microCCD) | **PLT `USDR`** (StablR USD Protocol-Level Token, 6 decimals) |

### Migration Steps
1. Re-register the gateway's CIS-8 external EVM key on Mainnet `<10081, 0>` using `build_cis8_canonical_bytes` + `build_cis8_register`.
2. Mint the production CIS-8004 badge on Mainnet `<10082, 0>` via `build_register`, re-generate `docs/agent-card.json` with the finalized `token_id` and `tokenAddress`, and pin the SHA-256 `metadata_hash` on-chain via `build_set_agent_uri`.
3. Switch `GatewayConfig.network` to `CONCORDIUM_MAINNET_CAIP2` (`ccd:9dd9ca4d19e9393877d2c44b70f89acb`).

---

## 2. Stablecoin Settlement via Protocol-Level Tokens (PLT `USDR`)

Native CCD is ideal for Testnet prototyping, while production merchants and AI service providers require USD-denominated pricing without FX volatility.

- **Native PLT Integration**: `@x402/concordium` natively resolves USD prices (e.g. `"$0.05"`) to **StablR `USDR`** (`USDR_TOKEN_ID = "USDR"`) via `ExactConcordiumScheme.parsePrice`.
- **On-Chain Decimal Verification**: Clients fetch token metadata directly from the Concordium gRPC node (`getTokenInfo`) rather than trusting server-supplied decimals, preventing decimal-spoofing attacks.
- **Gasless Stablecoin UX**: With Concordium **Protocol 10 V1 Sponsored Transactions**, buyer agents hold only `USDR` (zero CCD balance required). The gateway facilitator co-signs transaction fees in CCD and prices the small gas overhead into the `USDR` API fee.
- **Multi-Currency Expansion**: Register custom `MoneyParser` hooks on `ExactConcordiumScheme` to support `EURR` or enterprise-issued regulated PLTs alongside `USDR`.

---

## 3. Concordium Web3 ID ZKP Compliance (Verify-and-Access)

Production enterprise and regulated endpoints require verifiable compliance without collecting PII:

1. **Cryptographic Statement Verification**: Wire `PolicyConfig.verifyZkpProof` to `@concordium/web-sdk`'s Web3 ID statement verifier, checking proofs against the Concordium Mainnet Identity Providers (IdPs) and credential registry.
2. **Replay-Resistant Challenges**: Issue short-lived, single-use nonce challenges (`TTL <= 120s`) stored in Redis and bound to `(agentBadgeId, requestPath)` so ZKP proofs cannot be replayed across sessions.
3. **Tiered Policy Profiles**:
   - **Public / Micro-API Tier**: Active CIS-8004 badge + SHA-256 card hash match + per-tx/daily spend caps.
   - **Cross-Chain Partner Tier**: Adds mandatory CIS-8 external EVM/Solana key verification (`<10081, 0>`).
   - **Regulated Financial / EU Tier**: Enforces Concordium Web3 ID ZKP statements (`age >= 18`, allowed jurisdiction set, accredited entity credential) with zero PII persisted on gateway servers.

---

## 4. Sponsor Key Custody, Anti-Abuse & Reliability

Sponsoring gas introduces a denial-of-wallet risk if unprotected. Production hardening includes:

- **Pre-Flight Gating Before Sponsoring**: `TrustPolicyGuard` already blocks unverified, revoked, or over-cap agents with `403` before issuing a `402` challenge or co-signing any transaction.
- **HSM / KMS Sponsor Signing**: Move the Protocol 10 sponsor private key into AWS KMS / GCP Cloud HSM or a dedicated signing enclave with strict per-minute CCD gas budgets and circuit breakers.
- **Persistent Spend Ledger**: Replace the in-memory rolling 24h spend map in `TrustPolicyGuard` with PostgreSQL + Redis atomic counters (`INCRBY` with TTL) to support horizontally scaled gateway replicas.
- **Dual-Node Finality & Caching**: Cache active CIS-8004 badge states with short TTL (30–60s) invalidated by Concordium Agent Registry indexer events, and run two independent Mainnet gRPC nodes to meet a 99.95% settlement SLO (~10s ConcordiumBFT deterministic finality).

---

## 5. Rollout Milestones

1. **Phase 1 (Weeks 1–2)**: Deploy Mainnet facilitator with HSM sponsor key, Redis spend ledger, and `USDR` PLT settlement on a closed allowlist of 10 CIS-8004 partner agents.
2. **Phase 2 (Weeks 3–4)**: Enable full Concordium Web3 ID ZKP statement verification via `@concordium/web-sdk`, add Prometheus/Grafana telemetry (402 conversion rate, gas sponsor burn, policy deny breakdown), and complete external security review.
3. **Phase 3 (Month 2+)**: Open self-service onboarding for third-party API providers to drop `ConcordTrustX402Gateway` in front of any MCP server or REST API, applying for the Concordium Grants Program to fund open-source SDK plugins (Express, Fastify, Hono, and Next.js middleware).
