import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { CONCORDIUM_TESTNET_CAIP2 } from "@x402/concordium";
import {
  ConcordiumAgentMcpClient,
  McpRpcError,
  type CheckBadgeResult,
} from "../src/mcp-client.js";
import { TrustPolicyGuard, sha256Hex, type Web3IdZkpProof } from "../src/policy-guard.js";
import {
  ConcordTrustX402Client,
  ConcordTrustX402Gateway,
  encodeBase64Json,
  type SponsoredV1Payload,
} from "../src/x402-gateway.js";

const TEST_ACCOUNT = "3XSLuJcXg6xEua6iBPnWacc3iWh93yEDMCqX8FbE3RDSbEnT9P";
const TEST_SPONSOR = "2zqgdLU9hpajqS5W1CWkRLoqCoUnLSt3YGNCaig6LGBbv2usqs";
const TEST_EVM = "0xe4c8739bCC488bD98978CE976511735e0499d432";

function makeActiveBadge(cardHash: string, evmAddress = TEST_EVM): CheckBadgeResult {
  return {
    network: "testnet",
    account: TEST_ACCOUNT,
    is_active: true,
    status: "Active",
    metadata_hash_hex: cardHash,
    card_hash_match: true,
    external_reference: {
      kind: "Cis8",
      namespace: "eip155:1",
      identifier: evmAddress,
    },
  };
}

function makeValidZkpProof(): Web3IdZkpProof {
  return {
    statementId: "concordium:web3id:age-over-18",
    challenge: "challenge-2026-concordtrust",
    proofHex: "0123456789abcdef0123456789abcdef",
    attributes: {
      over18: true,
      jurisdictionAllowed: true,
    },
    expiresAt: new Date(Date.now() + 300_000).toISOString(),
  };
}

describe("ConcordiumAgentMcpClient", () => {
  it("sends JSON-RPC 2.0 tool calls and parses JSON + SSE envelopes", async () => {
    const calls: Array<{ method: string; body: Record<string, unknown> }> = [];
    const mockFetch: typeof fetch = async (_url, init) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      calls.push({ method: String(init?.method ?? "GET"), body: parsed });

      const params = parsed.params as { name?: string };
      if (params?.name === "network_status") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: parsed.id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    network: "testnet",
                    node_url: "https://grpc.testnet.concordium.com:20000",
                    latest_block_height: 51373581,
                    latest_block_hash: "2265551dd4e1fad55f207e4b29e93462",
                  }),
                },
              ],
              isError: false,
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      // Return SSE stream for check_badge to verify Streamable HTTP parsing
      const sseBody =
        "event: message\n" +
        `data: ${JSON.stringify({
          jsonrpc: "2.0",
          id: parsed.id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({ network: "testnet", is_active: true, account: TEST_ACCOUNT }),
              },
            ],
            isError: false,
          },
        })}\n\n`;

      return new Response(sseBody, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    };

    const client = new ConcordiumAgentMcpClient({ fetchImpl: mockFetch, defaultNetwork: "testnet" });
    const status = await client.networkStatus("testnet");
    expect(status.network).toBe("testnet");
    expect(status.latest_block_height).toBe(51373581);

    const badge = await client.checkBadge(TEST_ACCOUNT, "testnet");
    expect(badge.is_active).toBe(true);
    expect(calls).toHaveLength(2);
  });

  it("raises McpRpcError on JSON-RPC error responses", async () => {
    const errorFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          error: { code: -32602, message: "Invalid params" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );

    const client = new ConcordiumAgentMcpClient({ fetchImpl: errorFetch });
    await expect(client.networkStatus("testnet")).rejects.toThrow(McpRpcError);
  });

  it("connects live to Concordium Agent Registry MCP network_status", async () => {
    const liveClient = new ConcordiumAgentMcpClient({ defaultNetwork: "testnet", timeoutMs: 12_000 });
    const status = await liveClient.networkStatus("testnet");
    expect(status.network).toBe("testnet");
    expect(status.latest_block_height).toBeGreaterThan(1_000_000);
    expect(status.latest_block_hash).toMatch(/^[0-9a-f]{64}$/i);
  });
});

describe("TrustPolicyGuard", () => {
  it("allows an active CIS-8004 badge with matching card SHA-256, CIS-8 EVM link, and Web3 ID ZKP", async () => {
    const cardJson = JSON.stringify({ name: "Trusted Agent", x402Support: true });
    const cardHash = sha256Hex(cardJson);

    const guard = new TrustPolicyGuard({
      maxPerTxMicroCcd: 500_000n,
      maxDailyMicroCcd: 2_000_000n,
      requireCardHashMatch: true,
      requireCis8EvmLink: true,
      allowedEvmAddresses: [TEST_EVM],
      requireWeb3IdZkp: true,
      requiredZkpStatements: ["concordium:web3id:age-over-18"],
    });

    const decision = await guard.evaluate({
      agentId: TEST_ACCOUNT,
      amountMicroCcd: 100_000n,
      agentCardRawJson: cardJson,
      claimedEvmAddress: TEST_EVM,
      zkpProof: makeValidZkpProof(),
      badgeOverride: makeActiveBadge(cardHash),
    });

    expect(decision.allowed).toBe(true);
    expect(decision.reasons).toHaveLength(0);
    expect(decision.checks.badgeActive.passed).toBe(true);
    expect(decision.checks.cardIntegrity.passed).toBe(true);
    expect(decision.checks.cis8EvmLink.passed).toBe(true);
    expect(decision.checks.spendCap.passed).toBe(true);
    expect(decision.checks.web3IdZkp.passed).toBe(true);
  });

  it("denies revoked badges, tampered card hashes, mismatched CIS-8 keys, and missing ZKP proofs", async () => {
    const cardHash = sha256Hex("original-card");

    const guard = new TrustPolicyGuard({
      maxPerTxMicroCcd: 500_000n,
      maxDailyMicroCcd: 2_000_000n,
      requireCardHashMatch: true,
      requireCis8EvmLink: true,
      requireWeb3IdZkp: true,
    });

    const decision = await guard.evaluate({
      agentId: TEST_ACCOUNT,
      amountMicroCcd: 50_000n,
      agentCardRawJson: "tampered-card-body",
      claimedEvmAddress: "0x000000000000000000000000000000000000dEaD",
      badgeOverride: {
        network: "testnet",
        is_active: false,
        status: "Revoked",
        metadata_hash_hex: cardHash,
        external_reference: {
          kind: "Cis8",
          namespace: "eip155:1",
          identifier: TEST_EVM,
        },
      },
    });

    expect(decision.allowed).toBe(false);
    expect(decision.checks.badgeActive.passed).toBe(false);
    expect(decision.checks.cardIntegrity.passed).toBe(false);
    expect(decision.checks.cis8EvmLink.passed).toBe(false);
    expect(decision.checks.web3IdZkp.passed).toBe(false);
    expect(decision.reasons.length).toBeGreaterThanOrEqual(4);
  });

  it("enforces per-tx and rolling 24-hour daily microCCD spend caps", async () => {
    const cardHash = sha256Hex("cap-test");
    const guard = new TrustPolicyGuard({
      maxPerTxMicroCcd: 300_000n,
      maxDailyMicroCcd: 500_000n,
      requireCardHashMatch: true,
      requireCis8EvmLink: false,
      requireWeb3IdZkp: false,
    });

    const now = Date.now();
    // Per-tx cap violation (400k > 300k)
    const tooLarge = await guard.evaluate({
      agentId: TEST_ACCOUNT,
      amountMicroCcd: 400_000n,
      agentCardSha256Hex: cardHash,
      badgeOverride: makeActiveBadge(cardHash),
      nowMs: now,
    });
    expect(tooLarge.allowed).toBe(false);
    expect(tooLarge.checks.spendCap.detail).toContain("Per-tx cap exceeded");

    // First valid spend of 300k recorded
    guard.recordSpend(TEST_ACCOUNT, 300_000n, now);
    expect(guard.getDailySpend(TEST_ACCOUNT, now)).toBe(300_000n);

    // Second spend of 250k exceeds 500k daily cap (300k + 250k = 550k)
    const dailyExceeded = await guard.evaluate({
      agentId: TEST_ACCOUNT,
      amountMicroCcd: 250_000n,
      agentCardSha256Hex: cardHash,
      badgeOverride: makeActiveBadge(cardHash),
      nowMs: now + 1000,
    });
    expect(dailyExceeded.allowed).toBe(false);
    expect(dailyExceeded.checks.spendCap.detail).toContain("Daily cap exceeded");

    // Spend of 200k fits within remaining 200k daily allowance
    const withinCap = await guard.evaluate({
      agentId: TEST_ACCOUNT,
      amountMicroCcd: 200_000n,
      agentCardSha256Hex: cardHash,
      badgeOverride: makeActiveBadge(cardHash),
      nowMs: now + 2000,
    });
    expect(withinCap.allowed).toBe(true);
    expect(withinCap.remainingDailyMicroCcd).toBe(200_000n);
  });
});

describe("ConcordTrustX402Gateway & ConcordTrustX402Client", () => {
  it("runs the full HTTP 402 -> Protocol 10 V1 Sponsored Tx -> 200 OK settlement flow", async () => {
    const cardHash = sha256Hex("gateway-card");
    const guard = new TrustPolicyGuard({
      maxPerTxMicroCcd: 500_000n,
      maxDailyMicroCcd: 1_000_000n,
      requireCardHashMatch: true,
      requireCis8EvmLink: true,
      requireWeb3IdZkp: true,
      requiredZkpStatements: ["concordium:web3id:age-over-18"],
    });

    const gateway = new ConcordTrustX402Gateway({
      network: CONCORDIUM_TESTNET_CAIP2,
      payTo: TEST_ACCOUNT,
      feePayer: TEST_SPONSOR,
      priceAtomic: "75000",
      policyGuard: guard,
      resolveBadge: async () => makeActiveBadge(cardHash),
    });

    await gateway.start(0);
    try {
      const client = new ConcordTrustX402Client({
        senderAccount: TEST_ACCOUNT,
        agentBadgeId: "ccd:4221332d34e1694168c2a0c0b3fd0f27/cis-2:test-badge-1",
        agentCardSha256Hex: cardHash,
        claimedEvmAddress: TEST_EVM,
        zkpProof: makeValidZkpProof(),
      });

      const res = await client.requestPaidResource(
        `${gateway.getBaseUrl()}/api/v1/trusted-inference`,
        { prompt: "run trusted x402 query" },
      );

      expect(res.challengeStatus).toBe(402);
      expect(res.requirements?.network).toBe(CONCORDIUM_TESTNET_CAIP2);
      expect(res.requirements?.extra?.feePayer).toBe(TEST_SPONSOR);
      expect(res.finalStatus).toBe(200);
      expect(res.settlement?.settled).toBe(true);
      expect(res.settlement?.gasSponsored).toBe(true);
      expect(res.settlement?.protocolVersion).toBe(10);
      expect(res.settlement?.txHash).toMatch(/^[0-9a-f]{64}$/);
      expect(res.settlement?.explorerUrl).toContain("ccdexplorer.io/testnet");
    } finally {
      await gateway.stop();
    }
  });

  it("blocks untrusted agents with 403 Policy Denied and rejects invalid sponsored payloads", async () => {
    const cardHash = sha256Hex("strict-card");
    const guard = new TrustPolicyGuard({
      maxPerTxMicroCcd: 500_000n,
      maxDailyMicroCcd: 1_000_000n,
      requireCardHashMatch: true,
      requireCis8EvmLink: false,
      requireWeb3IdZkp: false,
    });

    const gateway = new ConcordTrustX402Gateway({
      network: CONCORDIUM_TESTNET_CAIP2,
      payTo: TEST_ACCOUNT,
      feePayer: TEST_SPONSOR,
      priceAtomic: "50000",
      policyGuard: guard,
      resolveBadge: async (id) =>
        id === "revoked-agent"
          ? { network: "testnet", is_active: false, status: "Revoked" }
          : makeActiveBadge(cardHash),
    });

    await gateway.start(0);
    try {
      // 1. Revoked agent receives 403 before any 402 challenge or gas sponsorship
      const deniedClient = new ConcordTrustX402Client({
        senderAccount: TEST_ACCOUNT,
        agentBadgeId: "revoked-agent",
        agentCardSha256Hex: cardHash,
      });
      const denied = await deniedClient.requestPaidResource(
        `${gateway.getBaseUrl()}/api/v1/trusted-inference`,
      );
      expect(denied.challengeStatus).toBe(403);
      expect(denied.finalStatus).toBe(403);

      // 2. Expired / underpaid sponsored payload is rejected with 402
      const badPayload: SponsoredV1Payload = {
        x402Version: 2,
        scheme: "exact",
        network: CONCORDIUM_TESTNET_CAIP2,
        protocolVersion: 10,
        sponsored: true,
        transaction: {
          version: 1,
          sender: TEST_ACCOUNT,
          sponsor: TEST_SPONSOR,
          payTo: TEST_ACCOUNT,
          amount: "1", // underpaid (< 50000)
          asset: "CCD",
          nonce: 1,
          expiryUnixSeconds: Math.floor(Date.now() / 1000) + 120,
        },
        senderSignatureHex: "a".repeat(64),
      };

      const rawResp = await fetch(`${gateway.getBaseUrl()}/api/v1/trusted-inference`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Agent-Badge-Id": "valid-agent",
          "X-Agent-Card-Sha256": cardHash,
          "PAYMENT-SIGNATURE": encodeBase64Json(badPayload),
        },
        body: JSON.stringify({ prompt: "underpaid attempt" }),
      });
      expect(rawResp.status).toBe(402);
      const errBody = (await rawResp.json()) as { reason?: string };
      expect(errBody.reason).toContain("Insufficient payment amount");
    } finally {
      await gateway.stop();
    }
  });
});

describe("docs/agent-card.json schema validation", () => {
  it("conforms to combined ERC-8004 + A2A v1.0 with x402Support and concordium-badge/v1", () => {
    const cardPath = resolve(process.cwd(), "docs", "agent-card.json");
    const raw = readFileSync(cardPath, "utf8");
    const card = JSON.parse(raw) as {
      type: string;
      name: string;
      url: string;
      version: string;
      active: boolean;
      x402Support: boolean;
      skills: Array<{ id: string; name: string }>;
      capabilities: {
        extensions: Array<{
          uri: string;
          params: {
            contracts: { cis8004: string; cis8: string };
            externalReference: { kind: string; namespace: string; identifier: string };
          };
        }>;
      };
      registrations: Array<{ agentId: number; agentRegistry: string }>;
    };

    expect(card.type).toBe("https://eips.ethereum.org/EIPS/eip-8004#registration-v1");
    expect(card.name).toBe("ConcordTrust x402 Gateway");
    expect(card.active).toBe(true);
    expect(card.x402Support).toBe(true);
    expect(card.skills.length).toBeGreaterThanOrEqual(3);

    const badgeExt = card.capabilities.extensions.find(
      (ext) => ext.uri === "https://docs.concordium.com/a2a-extensions/concordium-badge/v1",
    );
    expect(badgeExt).toBeDefined();
    expect(badgeExt?.params.contracts.cis8004).toContain("12802.0");
    expect(badgeExt?.params.contracts.cis8).toContain("12801.0");
    expect(badgeExt?.params.externalReference.kind).toBe("Cis8");
    expect(badgeExt?.params.externalReference.namespace).toBe("eip155:1");
    expect(badgeExt?.params.externalReference.identifier).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(card.registrations[0]?.agentId).toBe(10157);
  });
});
