import { createHash } from "node:crypto";
import type {
  BadgeAgentEntry,
  CheckBadgeResult,
  ConcordiumAgentMcpClient,
  ConcordiumNetwork,
} from "./mcp-client.js";

export interface Web3IdZkpProof {
  /** Statement identifier, e.g. "concordium:web3id:age-over-18" or "concordium:web3id:eu-resident" */
  statementId: string;
  /** Cryptographic challenge bound to the session/request */
  challenge: string;
  /** Serialized Concordium Web3 ID proof hex/base64 */
  proofHex: string;
  /** Disclosed attribute assertions proven in zero-knowledge */
  attributes?: {
    over18?: boolean;
    jurisdictionAllowed?: boolean;
    accreditedEntity?: boolean;
    [key: string]: boolean | string | undefined;
  };
  /** Optional ISO timestamp when proof expires */
  expiresAt?: string;
}

export interface PolicyCheckResult {
  passed: boolean;
  detail: string;
}

export interface PolicyConfig {
  /** Maximum microCCD allowed per single x402 request (1 CCD = 1_000_000 microCCD) */
  maxPerTxMicroCcd: bigint;
  /** Rolling 24-hour microCCD spend cap per agent badge */
  maxDailyMicroCcd: bigint;
  /** Require SHA-256 integrity match between off-chain agent card and on-chain metadata_hash */
  requireCardHashMatch: boolean;
  /** Require a CIS-8 external key link (e.g. EVM eip155:1 address) */
  requireCis8EvmLink: boolean;
  /** Optional allowlist of EVM addresses (case-insensitive) */
  allowedEvmAddresses?: string[];
  /** Require Concordium Web3 ID ZKP Verify-and-Access proof */
  requireWeb3IdZkp: boolean;
  /** Required ZKP statement IDs when requireWeb3IdZkp is enabled */
  requiredZkpStatements?: string[];
  /** Custom ZKP proof verifier hook (for live Concordium ID statement verification) */
  verifyZkpProof?: (proof: Web3IdZkpProof) => Promise<boolean> | boolean;
  /** Target Concordium network */
  network?: ConcordiumNetwork;
}

export interface PolicyEvaluationInput {
  /** CIS-8004 badge token address or Concordium account address */
  agentId: string;
  /** Requested payment amount in microCCD */
  amountMicroCcd: bigint;
  /** Optional raw off-chain agent card JSON to hash and verify against on-chain metadata_hash */
  agentCardRawJson?: string;
  /** Optional pre-computed SHA-256 hex digest of the agent card */
  agentCardSha256Hex?: string;
  /** Optional claimed EVM address linked via CIS-8 */
  claimedEvmAddress?: string;
  /** Optional Concordium Web3 ID ZKP proof */
  zkpProof?: Web3IdZkpProof;
  /** Optional pre-fetched badge result (bypasses live MCP call when provided) */
  badgeOverride?: CheckBadgeResult;
  /** Current timestamp override (for deterministic testing) */
  nowMs?: number;
}

export interface PolicyDecision {
  allowed: boolean;
  agentId: string;
  requestedMicroCcd: bigint;
  dailySpentMicroCcd: bigint;
  remainingDailyMicroCcd: bigint;
  reasons: string[];
  checks: {
    badgeActive: PolicyCheckResult;
    cardIntegrity: PolicyCheckResult;
    cis8EvmLink: PolicyCheckResult;
    spendCap: PolicyCheckResult;
    web3IdZkp: PolicyCheckResult;
  };
  evaluatedAt: string;
}

interface SpendRecord {
  amountMicroCcd: bigint;
  timestampMs: number;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const EVM_ADDRESS_REGEX = /^0x[0-9a-fA-F]{40}$/;

export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

function normalizeHex(hex: string | null | undefined): string | null {
  if (!hex) return null;
  return hex.replace(/^0x/i, "").trim().toLowerCase();
}

function extractPrimaryAgent(badge: CheckBadgeResult): BadgeAgentEntry | null {
  if (Array.isArray(badge.agents) && badge.agents.length > 0) {
    const active = badge.agents.find(
      (a) =>
        a.is_active === true ||
        a.status?.toLowerCase() === "active" ||
        a.on_chain?.status?.toLowerCase() === "active" ||
        a.checks?.status_active === true ||
        a.badge_valid === true ||
        a.valid === true,
    );
    return active ?? badge.agents[0] ?? null;
  }
  return null;
}

function resolveBadgeActive(badge: CheckBadgeResult): boolean {
  if (typeof badge.is_active === "boolean") {
    return badge.is_active;
  }
  if (typeof badge.status === "string") {
    return badge.status.toLowerCase() === "active";
  }
  if (typeof badge.on_chain?.status === "string") {
    return badge.on_chain.status.toLowerCase() === "active";
  }
  if (typeof badge.checks?.status_active === "boolean") {
    return badge.checks.status_active;
  }
  if (typeof badge.badge_valid === "boolean") {
    return badge.badge_valid;
  }
  if (typeof badge.valid === "boolean") {
    return badge.valid;
  }
  if (badge.summary && badge.summary.valid > 0) {
    return true;
  }
  const primary = extractPrimaryAgent(badge);
  if (primary) {
    if (typeof primary.is_active === "boolean") return primary.is_active;
    if (typeof primary.status === "string") return primary.status.toLowerCase() === "active";
    if (typeof primary.on_chain?.status === "string") {
      return primary.on_chain.status.toLowerCase() === "active";
    }
    if (typeof primary.checks?.status_active === "boolean") return primary.checks.status_active;
    if (typeof primary.badge_valid === "boolean") return primary.badge_valid;
    if (typeof primary.valid === "boolean") return primary.valid;
  }
  return false;
}

function resolveOnChainHash(badge: CheckBadgeResult): string | null {
  const primary = extractPrimaryAgent(badge);
  return normalizeHex(
    badge.metadata_hash_hex ??
      badge.metadata_hash ??
      badge.on_chain?.metadata_hash_hex ??
      primary?.metadata_hash_hex ??
      primary?.metadata_hash ??
      primary?.on_chain?.metadata_hash_hex ??
      null,
  );
}

function resolveCis8EvmAddress(badge: CheckBadgeResult): {
  kind: string | null;
  namespace: string | null;
  identifier: string | null;
} {
  const primary = extractPrimaryAgent(badge);
  const ext = badge.external_reference ?? primary?.external_reference ?? null;
  if (!ext) {
    return { kind: null, namespace: null, identifier: null };
  }
  return {
    kind: ext.kind ?? null,
    namespace: ext.namespace ?? null,
    identifier: ext.identifier ?? null,
  };
}

/**
 * Trust & ZKP Verify-and-Access Policy Guard for ConcordTrust x402 Gateway.
 * Enforces CIS-8004 badge liveness, SHA-256 card anchoring, CIS-8 external EVM key linkage,
 * per-tx/daily microCCD spend caps, and optional Concordium Web3 ID ZKP proofs.
 */
export class TrustPolicyGuard {
  private readonly config: PolicyConfig;
  private readonly mcpClient?: ConcordiumAgentMcpClient;
  private readonly spendLedger = new Map<string, SpendRecord[]>();

  constructor(config: PolicyConfig, mcpClient?: ConcordiumAgentMcpClient) {
    this.config = config;
    this.mcpClient = mcpClient;
  }

  getConfig(): Readonly<PolicyConfig> {
    return this.config;
  }

  getDailySpend(agentId: string, nowMs = Date.now()): bigint {
    const records = this.pruneLedger(agentId, nowMs);
    return records.reduce((sum, rec) => sum + rec.amountMicroCcd, 0n);
  }

  recordSpend(agentId: string, amountMicroCcd: bigint, nowMs = Date.now()): bigint {
    if (amountMicroCcd < 0n) {
      throw new Error("Spend amount cannot be negative");
    }
    const records = this.pruneLedger(agentId, nowMs);
    records.push({ amountMicroCcd, timestampMs: nowMs });
    this.spendLedger.set(agentId, records);
    return records.reduce((sum, rec) => sum + rec.amountMicroCcd, 0n);
  }

  resetSpend(agentId?: string): void {
    if (agentId) {
      this.spendLedger.delete(agentId);
    } else {
      this.spendLedger.clear();
    }
  }

  private pruneLedger(agentId: string, nowMs: number): SpendRecord[] {
    const cutoff = nowMs - DAY_MS;
    const existing = this.spendLedger.get(agentId) ?? [];
    const active = existing.filter((entry) => entry.timestampMs > cutoff);
    this.spendLedger.set(agentId, active);
    return active;
  }

  async evaluate(input: PolicyEvaluationInput): Promise<PolicyDecision> {
    const nowMs = input.nowMs ?? Date.now();
    const reasons: string[] = [];

    let badge: CheckBadgeResult | null = input.badgeOverride ?? null;
    if (!badge) {
      if (!this.mcpClient) {
        throw new Error("TrustPolicyGuard requires either badgeOverride or an MCP client");
      }
      badge = await this.mcpClient.checkBadge(
        input.agentId,
        this.config.network ?? this.mcpClient.defaultNetwork,
      );
    }

    // 1. CIS-8004 badge liveness check
    const isActive = resolveBadgeActive(badge);
    const badgeActive: PolicyCheckResult = isActive
      ? { passed: true, detail: "CIS-8004 badge is active on-chain" }
      : { passed: false, detail: `CIS-8004 badge '${input.agentId}' is inactive, revoked, or unregistered` };
    if (!badgeActive.passed) reasons.push(badgeActive.detail);

    // 2. SHA-256 Agent Card integrity check
    const cardIntegrity = this.evaluateCardIntegrity(badge, input);
    if (!cardIntegrity.passed) reasons.push(cardIntegrity.detail);

    // 3. CIS-8 external EVM key link check
    const cis8EvmLink = this.evaluateCis8Link(badge, input);
    if (!cis8EvmLink.passed) reasons.push(cis8EvmLink.detail);

    // 4. Per-tx and rolling 24h microCCD spend cap check
    const dailySpent = this.getDailySpend(input.agentId, nowMs);
    const spendCap = this.evaluateSpendCap(input.amountMicroCcd, dailySpent);
    if (!spendCap.passed) reasons.push(spendCap.detail);

    // 5. Optional Concordium Web3 ID ZKP Verify-and-Access check
    const web3IdZkp = await this.evaluateWeb3IdZkp(input.zkpProof, nowMs);
    if (!web3IdZkp.passed) reasons.push(web3IdZkp.detail);

    const remainingDailyMicroCcd =
      this.config.maxDailyMicroCcd > dailySpent
        ? this.config.maxDailyMicroCcd - dailySpent
        : 0n;

    return {
      allowed: reasons.length === 0,
      agentId: input.agentId,
      requestedMicroCcd: input.amountMicroCcd,
      dailySpentMicroCcd: dailySpent,
      remainingDailyMicroCcd,
      reasons,
      checks: {
        badgeActive,
        cardIntegrity,
        cis8EvmLink,
        spendCap,
        web3IdZkp,
      },
      evaluatedAt: new Date(nowMs).toISOString(),
    };
  }

  private evaluateCardIntegrity(
    badge: CheckBadgeResult,
    input: PolicyEvaluationInput,
  ): PolicyCheckResult {
    const onChainHash = resolveOnChainHash(badge);
    const primary = extractPrimaryAgent(badge);
    const preVerifiedMatch =
      badge.card_hash_match ??
      badge.checks?.hash_matches_on_chain ??
      primary?.card_hash_match ??
      primary?.checks?.hash_matches_on_chain ??
      null;

    const computedHash = input.agentCardRawJson
      ? sha256Hex(input.agentCardRawJson)
      : normalizeHex(input.agentCardSha256Hex);

    if (onChainHash && computedHash) {
      if (onChainHash === computedHash) {
        return { passed: true, detail: `Card SHA-256 matches on-chain anchor (${onChainHash.slice(0, 12)}...)` };
      }
      return {
        passed: false,
        detail: `Card SHA-256 mismatch: expected ${onChainHash}, got ${computedHash}`,
      };
    }

    if (preVerifiedMatch === true) {
      return { passed: true, detail: "Card SHA-256 verified by Concordium Agent Registry MCP" };
    }

    if (!this.config.requireCardHashMatch) {
      return { passed: true, detail: "Card hash enforcement disabled by policy" };
    }

    if (preVerifiedMatch === false) {
      return { passed: false, detail: "Card SHA-256 mismatch reported by Concordium Agent Registry MCP" };
    }

    return {
      passed: false,
      detail: "Missing on-chain metadata_hash or off-chain agent card digest for SHA-256 verification",
    };
  }

  private evaluateCis8Link(
    badge: CheckBadgeResult,
    input: PolicyEvaluationInput,
  ): PolicyCheckResult {
    const ext = resolveCis8EvmAddress(badge);
    const hasValidEvm =
      ext.kind === "Cis8" &&
      typeof ext.namespace === "string" &&
      ext.namespace.startsWith("eip155:") &&
      typeof ext.identifier === "string" &&
      EVM_ADDRESS_REGEX.test(ext.identifier);

    if (!this.config.requireCis8EvmLink && !input.claimedEvmAddress) {
      return {
        passed: true,
        detail: hasValidEvm
          ? `Optional CIS-8 EVM link verified (${ext.identifier})`
          : "CIS-8 EVM link not required by policy",
      };
    }

    if (!hasValidEvm || !ext.identifier) {
      return {
        passed: false,
        detail: "Missing valid CIS-8 eip155 external EVM key link on agent badge",
      };
    }

    if (
      input.claimedEvmAddress &&
      ext.identifier.toLowerCase() !== input.claimedEvmAddress.toLowerCase()
    ) {
      return {
        passed: false,
        detail: `CIS-8 EVM key mismatch: badge links ${ext.identifier}, request claimed ${input.claimedEvmAddress}`,
      };
    }

    if (this.config.allowedEvmAddresses && this.config.allowedEvmAddresses.length > 0) {
      const allowed = this.config.allowedEvmAddresses.some(
        (addr) => addr.toLowerCase() === ext.identifier!.toLowerCase(),
      );
      if (!allowed) {
        return {
          passed: false,
          detail: `CIS-8 EVM address ${ext.identifier} is not on the gateway allowlist`,
        };
      }
    }

    return {
      passed: true,
      detail: `CIS-8 EVM key verified (${ext.namespace} / ${ext.identifier})`,
    };
  }

  private evaluateSpendCap(
    requestedMicroCcd: bigint,
    dailySpentMicroCcd: bigint,
  ): PolicyCheckResult {
    if (requestedMicroCcd < 0n) {
      return { passed: false, detail: "Requested microCCD amount cannot be negative" };
    }
    if (requestedMicroCcd > this.config.maxPerTxMicroCcd) {
      return {
        passed: false,
        detail: `Per-tx cap exceeded: requested ${requestedMicroCcd} microCCD > max ${this.config.maxPerTxMicroCcd} microCCD`,
      };
    }
    if (dailySpentMicroCcd + requestedMicroCcd > this.config.maxDailyMicroCcd) {
      return {
        passed: false,
        detail: `Daily cap exceeded: ${dailySpentMicroCcd} + ${requestedMicroCcd} microCCD > max ${this.config.maxDailyMicroCcd} microCCD`,
      };
    }
    return {
      passed: true,
      detail: `Within spend caps (${requestedMicroCcd} microCCD tx, ${dailySpentMicroCcd + requestedMicroCcd}/${this.config.maxDailyMicroCcd} daily)`,
    };
  }

  private async evaluateWeb3IdZkp(
    proof: Web3IdZkpProof | undefined,
    nowMs: number,
  ): Promise<PolicyCheckResult> {
    if (!this.config.requireWeb3IdZkp && !proof) {
      return { passed: true, detail: "Web3 ID ZKP verification not required for this route" };
    }

    if (!proof) {
      return {
        passed: false,
        detail: "Concordium Web3 ID ZKP proof is required (Verify-and-Access policy)",
      };
    }

    if (!proof.statementId || !proof.challenge || !proof.proofHex || proof.proofHex.length < 16) {
      return {
        passed: false,
        detail: "Malformed Concordium Web3 ID ZKP proof payload",
      };
    }

    if (proof.expiresAt && Date.parse(proof.expiresAt) <= nowMs) {
      return {
        passed: false,
        detail: `Web3 ID ZKP proof expired at ${proof.expiresAt}`,
      };
    }

    if (
      this.config.requiredZkpStatements &&
      this.config.requiredZkpStatements.length > 0 &&
      !this.config.requiredZkpStatements.includes(proof.statementId)
    ) {
      return {
        passed: false,
        detail: `ZKP statement '${proof.statementId}' does not satisfy required statements`,
      };
    }

    if (proof.attributes?.over18 === false || proof.attributes?.jurisdictionAllowed === false) {
      return {
        passed: false,
        detail: "Web3 ID ZKP disclosed attribute policy failed (age/jurisdiction check)",
      };
    }

    if (this.config.verifyZkpProof) {
      const valid = await this.config.verifyZkpProof(proof);
      if (!valid) {
        return {
          passed: false,
          detail: "Web3 ID ZKP cryptographic verification failed",
        };
      }
    }

    return {
      passed: true,
      detail: `Concordium Web3 ID ZKP verified (${proof.statementId})`,
    };
  }
}
