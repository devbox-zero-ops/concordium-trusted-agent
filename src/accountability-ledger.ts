import { createHash } from "node:crypto";
import type { Network } from "@x402/core/types";
import type { PolicyDecision } from "./policy-guard.js";

export type AccountabilityEventType =
  | "policy_denied"
  | "x402_challenge_issued"
  | "x402_payment_settled";

export interface AccountabilityEntryPayload {
  seq: number;
  timestamp: string;
  eventType: AccountabilityEventType;
  /**
   * Explicitly separates post-hoc regulatory evidence (EU AI Act Art. 12 record-keeping)
   * from pre-flight enforcement guardrails (TrustPolicyGuard).
   */
  controlPlaneLayer: "post-hoc-audit-evidence";
  regulationReference: "EU-AI-Act-Art-12";
  network: Network;
  agentId: string;
  httpStatus: number;
  requestedMicroCcd: string;
  policyAllowed: boolean;
  policyReasons: string[];
  checksSummary?: Record<string, boolean>;
  settlementTxHash?: string;
  explorerUrl?: string;
  gasSponsored?: boolean;
  prevHash: string;
}

export interface AccountabilityEntry extends AccountabilityEntryPayload {
  entryHash: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  count: number;
  headHash: string;
  brokenAtSeq?: number;
  reason?: string;
}

const GENESIS_HASH = "0".repeat(64);

function canonicalizePayload(payload: AccountabilityEntryPayload): string {
  return JSON.stringify({
    seq: payload.seq,
    timestamp: payload.timestamp,
    eventType: payload.eventType,
    controlPlaneLayer: payload.controlPlaneLayer,
    regulationReference: payload.regulationReference,
    network: payload.network,
    agentId: payload.agentId,
    httpStatus: payload.httpStatus,
    requestedMicroCcd: payload.requestedMicroCcd,
    policyAllowed: payload.policyAllowed,
    policyReasons: payload.policyReasons,
    checksSummary: payload.checksSummary ?? null,
    settlementTxHash: payload.settlementTxHash ?? null,
    explorerUrl: payload.explorerUrl ?? null,
    gasSponsored: payload.gasSponsored ?? null,
    prevHash: payload.prevHash,
  });
}

function hashPayload(payload: AccountabilityEntryPayload): string {
  return createHash("sha256").update(canonicalizePayload(payload)).digest("hex");
}

/**
 * Tamper-evident SHA-256 hash-chained accountability ledger for ConcordTrust x402 Gateway.
 * Produces post-hoc audit records aligned with EU AI Act Article 12 record-keeping requirements.
 */
export class AccountabilityLedger {
  private readonly entries: AccountabilityEntry[] = [];

  record(input: {
    eventType: AccountabilityEventType;
    network: Network;
    agentId: string;
    httpStatus: number;
    requestedMicroCcd: bigint | string;
    policyDecision?: PolicyDecision;
    policyAllowed?: boolean;
    policyReasons?: string[];
    settlementTxHash?: string;
    explorerUrl?: string;
    gasSponsored?: boolean;
    timestamp?: string;
  }): AccountabilityEntry {
    const prevHash =
      this.entries.length > 0 ? this.entries[this.entries.length - 1]!.entryHash : GENESIS_HASH;
    const seq = this.entries.length + 1;

    const checksSummary = input.policyDecision
      ? {
          badgeActive: input.policyDecision.checks.badgeActive.passed,
          cardIntegrity: input.policyDecision.checks.cardIntegrity.passed,
          cis8EvmLink: input.policyDecision.checks.cis8EvmLink.passed,
          spendCap: input.policyDecision.checks.spendCap.passed,
          web3IdZkp: input.policyDecision.checks.web3IdZkp.passed,
        }
      : undefined;

    const payload: AccountabilityEntryPayload = {
      seq,
      timestamp: input.timestamp ?? new Date().toISOString(),
      eventType: input.eventType,
      controlPlaneLayer: "post-hoc-audit-evidence",
      regulationReference: "EU-AI-Act-Art-12",
      network: input.network,
      agentId: input.agentId,
      httpStatus: input.httpStatus,
      requestedMicroCcd: String(input.requestedMicroCcd),
      policyAllowed: input.policyDecision ? input.policyDecision.allowed : Boolean(input.policyAllowed),
      policyReasons: input.policyDecision
        ? [...input.policyDecision.reasons]
        : [...(input.policyReasons ?? [])],
      ...(checksSummary ? { checksSummary } : {}),
      ...(input.settlementTxHash ? { settlementTxHash: input.settlementTxHash } : {}),
      ...(input.explorerUrl ? { explorerUrl: input.explorerUrl } : {}),
      ...(typeof input.gasSponsored === "boolean" ? { gasSponsored: input.gasSponsored } : {}),
      prevHash,
    };

    const entry: AccountabilityEntry = {
      ...payload,
      entryHash: hashPayload(payload),
    };
    this.entries.push(entry);
    return entry;
  }

  getEntries(): AccountabilityEntry[] {
    return this.entries.map((entry) => ({
      ...entry,
      policyReasons: [...entry.policyReasons],
      ...(entry.checksSummary ? { checksSummary: { ...entry.checksSummary } } : {}),
    }));
  }

  getHeadHash(): string {
    return this.entries.length > 0 ? this.entries[this.entries.length - 1]!.entryHash : GENESIS_HASH;
  }

  verifyChain(entriesToCheck: AccountabilityEntry[] = this.entries): ChainVerificationResult {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < entriesToCheck.length; i += 1) {
      const entry = entriesToCheck[i]!;
      const expectedSeq = i + 1;
      if (entry.seq !== expectedSeq) {
        return {
          valid: false,
          count: entriesToCheck.length,
          headHash: expectedPrev,
          brokenAtSeq: expectedSeq,
          reason: `Sequence mismatch at index ${i}: expected seq=${expectedSeq}, got ${entry.seq}`,
        };
      }
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          count: entriesToCheck.length,
          headHash: expectedPrev,
          brokenAtSeq: entry.seq,
          reason: `Previous hash mismatch at seq=${entry.seq}`,
        };
      }
      const { entryHash, ...payload } = entry;
      const recomputed = hashPayload(payload);
      if (entryHash !== recomputed) {
        return {
          valid: false,
          count: entriesToCheck.length,
          headHash: expectedPrev,
          brokenAtSeq: entry.seq,
          reason: `Tampered payload detected at seq=${entry.seq}`,
        };
      }
      expectedPrev = entryHash;
    }

    return {
      valid: true,
      count: entriesToCheck.length,
      headHash: expectedPrev,
    };
  }

  exportAuditBundle(): {
    schema: "concordtrust-eu-ai-act-audit/v1";
    generatedAt: string;
    integrity: ChainVerificationResult;
    entries: AccountabilityEntry[];
  } {
    const entries = this.getEntries();
    return {
      schema: "concordtrust-eu-ai-act-audit/v1",
      generatedAt: new Date().toISOString(),
      integrity: this.verifyChain(entries),
      entries,
    };
  }

  exportJsonl(): string {
    return this.entries.map((entry) => JSON.stringify(entry)).join("\n");
  }
}
