import { createHash, randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { pathToFileURL } from "node:url";
import {
  CCD_ASSET_IDENTIFIER,
  CONCORDIUM_ADDRESS_REGEX,
  CONCORDIUM_TESTNET_CAIP2,
  MAX_EXPIRY_OFFSET_SECONDS,
  getExplorerTxUrl,
} from "@x402/concordium";
import { ExactConcordiumScheme as ServerExactConcordiumScheme } from "@x402/concordium/exact/server";
import type { Network, PaymentRequirements } from "@x402/core/types";
import {
  ConcordiumAgentMcpClient,
  type CheckBadgeResult,
} from "./mcp-client.js";
import { AccountabilityLedger } from "./accountability-ledger.js";
import {
  TrustPolicyGuard,
  type PolicyDecision,
  type Web3IdZkpProof,
} from "./policy-guard.js";

export interface SponsoredV1Payload {
  x402Version: 2;
  scheme: "exact";
  network: Network;
  protocolVersion: 10;
  sponsored: true;
  transaction: {
    version: 1;
    sender: string;
    sponsor: string;
    payTo: string;
    amount: string;
    asset: string;
    nonce: number;
    expiryUnixSeconds: number;
    memo?: string;
  };
  senderSignatureHex: string;
}

export interface SettlementReceipt {
  settled: boolean;
  txHash: string;
  network: Network;
  asset: string;
  amount: string;
  sender: string;
  sponsor: string;
  payTo: string;
  protocolVersion: 10;
  gasSponsored: boolean;
  explorerUrl?: string;
  settledAt: string;
}

export interface GatewayConfig {
  /** Concordium CAIP-2 network identifier (defaults to Testnet ccd:4221332d34e1694168c2a0c0b3fd0f27) */
  network?: Network;
  /** Resource recipient Concordium account (base58check) */
  payTo: string;
  /** Protocol 10 sponsor / facilitator account that pays transaction gas */
  feePayer: string;
  /** Asset identifier: "CCD" (microCCD) or PLT token ID e.g. "USDR" */
  asset?: string;
  /** Default price per request in atomic units (e.g. "50000" microCCD = 0.05 CCD) */
  priceAtomic?: string;
  /** Trust & ZKP policy guard */
  policyGuard: TrustPolicyGuard;
  /** Optional override to resolve badge data (for tests/simulation) */
  resolveBadge?: (agentId: string) => Promise<CheckBadgeResult | undefined>;
  /** Optional custom settlement hook (defaults to simulated Protocol 10 sponsor co-sign) */
  settlePayment?: (
    payload: SponsoredV1Payload,
    requirements: PaymentRequirements,
  ) => Promise<SettlementReceipt>;
  /** Optional Agent Card JSON served at /.well-known/agent-card.json */
  agentCard?: Record<string, unknown>;
}

export interface GatewayChallengeBody {
  x402Version: 2;
  error: "Payment Required";
  accepts: PaymentRequirements[];
  policy: {
    allowed: true;
    agentId: string;
    remainingDailyMicroCcd: string;
  };
}

export function encodeBase64Json(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64");
}

export function decodeBase64Json<T>(encoded: string): T {
  const raw = Buffer.from(encoded, "base64").toString("utf8");
  return JSON.parse(raw) as T;
}

function writeJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body, (_key, val) =>
    typeof val === "bigint" ? val.toString() : val,
  );
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers":
      "Content-Type, X-Agent-Badge-Id, X-Agent-Card-Sha256, X-Agent-Evm-Key, X-Web3Id-Zkp-Proof, PAYMENT-SIGNATURE, X-PAYMENT",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
    ...extraHeaders,
  });
  res.end(payload);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parseZkpHeader(headerValue: string | string[] | undefined): Web3IdZkpProof | undefined {
  if (!headerValue) return undefined;
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as Web3IdZkpProof;
  } catch {
    try {
      return decodeBase64Json<Web3IdZkpProof>(raw);
    } catch {
      return undefined;
    }
  }
}

/**
 * ConcordTrust x402 Gateway Server.
 * Combines CIS-8004/CIS-8/Web3-ID pre-flight policy gating with @x402/concordium
 * HTTP 402 Payment Required challenges and Protocol 10 V1 Sponsored Transactions.
 */
export class ConcordTrustX402Gateway {
  readonly network: Network;
  readonly payTo: string;
  readonly feePayer: string;
  readonly asset: string;
  readonly priceAtomic: string;
  readonly policyGuard: TrustPolicyGuard;
  readonly auditLedger: AccountabilityLedger;
  private readonly serverScheme = new ServerExactConcordiumScheme();
  private readonly resolveBadge?: GatewayConfig["resolveBadge"];
  private readonly settlePayment?: GatewayConfig["settlePayment"];
  private readonly agentCard?: Record<string, unknown>;
  private server: Server | null = null;
  private boundPort: number | null = null;

  constructor(config: GatewayConfig) {
    this.network = config.network ?? CONCORDIUM_TESTNET_CAIP2;
    this.payTo = config.payTo;
    this.feePayer = config.feePayer;
    this.asset = config.asset ?? CCD_ASSET_IDENTIFIER;
    this.priceAtomic = config.priceAtomic ?? "50000"; // 0.05 CCD
    this.policyGuard = config.policyGuard;
    this.auditLedger = new AccountabilityLedger();
    this.resolveBadge = config.resolveBadge;
    this.settlePayment = config.settlePayment;
    this.agentCard = config.agentCard;

    if (!CONCORDIUM_ADDRESS_REGEX.test(this.payTo)) {
      throw new Error(`Invalid Concordium payTo address: ${this.payTo}`);
    }
    if (!CONCORDIUM_ADDRESS_REGEX.test(this.feePayer)) {
      throw new Error(`Invalid Concordium feePayer address: ${this.feePayer}`);
    }
  }

  async buildPaymentRequirements(amountAtomic = this.priceAtomic): Promise<PaymentRequirements> {
    const parsedAsset = await this.serverScheme.parsePrice(
      { amount: amountAtomic, asset: this.asset },
      this.network,
    );

    const baseReq: PaymentRequirements = {
      scheme: "exact",
      network: this.network,
      amount: parsedAsset.amount,
      asset: parsedAsset.asset,
      payTo: this.payTo,
      maxTimeoutSeconds: MAX_EXPIRY_OFFSET_SECONDS,
      extra: {
        protocolVersion: 10,
        sponsored: true,
        gaslessForAgent: true,
      },
    };

    return this.serverScheme.enhancePaymentRequirements(
      baseReq,
      {
        x402Version: 2,
        scheme: "exact",
        network: this.network,
        extra: {
          feePayer: this.feePayer,
        },
      },
      [],
    );
  }

  validateSponsoredPayload(
    payload: SponsoredV1Payload,
    requirements: PaymentRequirements,
    nowSec = Math.floor(Date.now() / 1000),
  ): { valid: boolean; reason?: string } {
    if (payload.x402Version !== 2 || payload.scheme !== "exact") {
      return { valid: false, reason: "Unsupported x402 version or scheme" };
    }
    if (payload.network !== requirements.network) {
      return {
        valid: false,
        reason: `Network mismatch: expected ${requirements.network}, got ${payload.network}`,
      };
    }
    if (payload.protocolVersion !== 10 || payload.transaction?.version !== 1 || !payload.sponsored) {
      return { valid: false, reason: "Transaction must be a Concordium Protocol 10 V1 Sponsored Transaction" };
    }
    const tx = payload.transaction;
    if (!CONCORDIUM_ADDRESS_REGEX.test(tx.sender)) {
      return { valid: false, reason: "Invalid Concordium sender address" };
    }
    const expectedFeePayer = String(requirements.extra?.feePayer ?? this.feePayer);
    if (tx.sponsor !== expectedFeePayer) {
      return {
        valid: false,
        reason: `Sponsor mismatch: expected ${expectedFeePayer}, got ${tx.sponsor}`,
      };
    }
    if (tx.payTo !== requirements.payTo) {
      return {
        valid: false,
        reason: `Recipient mismatch: expected ${requirements.payTo}, got ${tx.payTo}`,
      };
    }
    if (tx.asset !== requirements.asset) {
      return {
        valid: false,
        reason: `Asset mismatch: expected ${requirements.asset}, got ${tx.asset}`,
      };
    }
    if (BigInt(tx.amount) < BigInt(requirements.amount)) {
      return {
        valid: false,
        reason: `Insufficient payment amount: ${tx.amount} < required ${requirements.amount}`,
      };
    }
    if (tx.expiryUnixSeconds <= nowSec) {
      return { valid: false, reason: "Transaction expiry is in the past" };
    }
    if (tx.expiryUnixSeconds > nowSec + MAX_EXPIRY_OFFSET_SECONDS) {
      return {
        valid: false,
        reason: `Transaction expiry exceeds MAX_EXPIRY_OFFSET_SECONDS (${MAX_EXPIRY_OFFSET_SECONDS}s)`,
      };
    }
    if (!payload.senderSignatureHex || !/^[0-9a-fA-F]{64,}$/.test(payload.senderSignatureHex)) {
      return { valid: false, reason: "Missing or malformed sender signature" };
    }
    return { valid: true };
  }

  private async defaultSettle(
    payload: SponsoredV1Payload,
    _requirements: PaymentRequirements,
  ): Promise<SettlementReceipt> {
    const txHash = createHash("sha256")
      .update(JSON.stringify(payload.transaction) + payload.senderSignatureHex + this.feePayer)
      .digest("hex");

    return {
      settled: true,
      txHash,
      network: payload.network,
      asset: payload.transaction.asset,
      amount: payload.transaction.amount,
      sender: payload.transaction.sender,
      sponsor: payload.transaction.sponsor,
      payTo: payload.transaction.payTo,
      protocolVersion: 10,
      gasSponsored: true,
      explorerUrl: getExplorerTxUrl(payload.network, txHash),
      settledAt: new Date().toISOString(),
    };
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");

    if (req.method === "OPTIONS") {
      writeJson(res, 204, {});
      return;
    }

    if (url.pathname === "/health" && req.method === "GET") {
      writeJson(res, 200, {
        status: "ok",
        service: "ConcordTrust x402 Gateway",
        network: this.network,
        asset: this.asset,
        priceAtomic: this.priceAtomic,
        payTo: this.payTo,
        feePayer: this.feePayer,
        protocolVersion: 10,
        sponsoredTransactions: true,
      });
      return;
    }

    if (url.pathname === "/.well-known/agent-card.json" && req.method === "GET") {
      writeJson(
        res,
        200,
        this.agentCard ?? {
          name: "ConcordTrust x402 Gateway",
          version: "1.0.0",
          x402Support: true,
          network: this.network,
        },
      );
      return;
    }

    if (url.pathname === "/api/v1/audit-trail" && req.method === "GET") {
      writeJson(res, 200, this.auditLedger.exportAuditBundle());
      return;
    }

    if (
      url.pathname === "/api/v1/trusted-inference" ||
      url.pathname === "/api/v1/trusted-resource"
    ) {
      await this.handleGatedX402Request(req, res);
      return;
    }

    writeJson(res, 404, { error: "Not Found", path: url.pathname });
  }

  private async handleGatedX402Request(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const agentId = String(req.headers["x-agent-badge-id"] ?? "").trim();
    if (!agentId) {
      writeJson(res, 403, {
        error: "Policy Denied",
        reason: "Missing required X-Agent-Badge-Id header (CIS-8004 badge or Concordium account)",
      });
      return;
    }

    const rawBody = req.method === "POST" ? await readBody(req) : "";
    let parsedBody: Record<string, unknown> = {};
    if (rawBody) {
      try {
        parsedBody = JSON.parse(rawBody) as Record<string, unknown>;
      } catch {
        parsedBody = { prompt: rawBody };
      }
    }

    const requestedAmount = BigInt(
      typeof parsedBody.amountAtomic === "string" || typeof parsedBody.amountAtomic === "number"
        ? String(parsedBody.amountAtomic)
        : this.priceAtomic,
    );

    const badgeOverride = this.resolveBadge ? await this.resolveBadge(agentId) : undefined;
    const cardShaHeader = req.headers["x-agent-card-sha256"];
    const evmHeader = req.headers["x-agent-evm-key"];
    const zkpProof = parseZkpHeader(req.headers["x-web3id-zkp-proof"]);

    const decision: PolicyDecision = await this.policyGuard.evaluate({
      agentId,
      amountMicroCcd: requestedAmount,
      agentCardSha256Hex: Array.isArray(cardShaHeader) ? cardShaHeader[0] : cardShaHeader,
      claimedEvmAddress: Array.isArray(evmHeader) ? evmHeader[0] : evmHeader,
      zkpProof,
      badgeOverride,
    });

    if (!decision.allowed) {
      const auditEntry = this.auditLedger.record({
        eventType: "policy_denied",
        network: this.network,
        agentId,
        httpStatus: 403,
        requestedMicroCcd: requestedAmount,
        policyDecision: decision,
        gasSponsored: false,
      });
      writeJson(res, 403, {
        error: "Policy Denied",
        policy: decision,
        auditEntryHash: auditEntry.entryHash,
      });
      return;
    }

    const requirements = await this.buildPaymentRequirements(requestedAmount.toString());
    const paymentHeaderRaw =
      req.headers["payment-signature"] ?? req.headers["x-payment"];
    const paymentHeader = Array.isArray(paymentHeaderRaw)
      ? paymentHeaderRaw[0]
      : paymentHeaderRaw;

    if (!paymentHeader) {
      this.auditLedger.record({
        eventType: "x402_challenge_issued",
        network: this.network,
        agentId: decision.agentId,
        httpStatus: 402,
        requestedMicroCcd: requestedAmount,
        policyDecision: decision,
        gasSponsored: false,
      });
      const challenge: GatewayChallengeBody = {
        x402Version: 2,
        error: "Payment Required",
        accepts: [requirements],
        policy: {
          allowed: true,
          agentId: decision.agentId,
          remainingDailyMicroCcd: decision.remainingDailyMicroCcd.toString(),
        },
      };
      writeJson(res, 402, challenge, {
        "PAYMENT-REQUIRED": encodeBase64Json(challenge),
      });
      return;
    }

    let paymentPayload: SponsoredV1Payload;
    try {
      paymentPayload = decodeBase64Json<SponsoredV1Payload>(paymentHeader);
    } catch {
      writeJson(res, 400, { error: "Invalid PAYMENT-SIGNATURE header (expected base64 JSON)" });
      return;
    }

    const validation = this.validateSponsoredPayload(paymentPayload, requirements);
    if (!validation.valid) {
      writeJson(res, 402, {
        error: "Invalid Sponsored Payment Payload",
        reason: validation.reason,
        accepts: [requirements],
      });
      return;
    }

    const receipt = this.settlePayment
      ? await this.settlePayment(paymentPayload, requirements)
      : await this.defaultSettle(paymentPayload, requirements);

    const newDailySpend = this.policyGuard.recordSpend(agentId, requestedAmount);
    const auditEntry = this.auditLedger.record({
      eventType: "x402_payment_settled",
      network: this.network,
      agentId,
      httpStatus: 200,
      requestedMicroCcd: requestedAmount,
      policyDecision: decision,
      settlementTxHash: receipt.txHash,
      explorerUrl: receipt.explorerUrl,
      gasSponsored: receipt.gasSponsored,
    });

    writeJson(
      res,
      200,
      {
        ok: true,
        resource: "trusted-inference",
        data: {
          agentId,
          promptEcho: parsedBody.prompt ?? "verified-agent-query",
          trustScore: 100,
          verifiedChecks: decision.checks,
          dailySpentMicroCcd: newDailySpend.toString(),
        },
        settlement: receipt,
        accountability: {
          seq: auditEntry.seq,
          regulationReference: auditEntry.regulationReference,
          controlPlaneLayer: auditEntry.controlPlaneLayer,
          entryHash: auditEntry.entryHash,
          prevHash: auditEntry.prevHash,
        },
      },
      {
        "PAYMENT-RESPONSE": encodeBase64Json(receipt),
      },
    );
  }

  async start(port = 0, host = "127.0.0.1"): Promise<number> {
    if (this.server) {
      return this.boundPort ?? port;
    }
    this.server = createServer((req, res) => {
      void this.handleRequest(req, res).catch((err: unknown) => {
        const message = err instanceof Error ? err.message : String(err);
        writeJson(res, 500, { error: "Internal Gateway Error", message });
      });
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once("error", reject);
      this.server!.listen(port, host, () => {
        const addr = this.server!.address();
        if (addr && typeof addr === "object") {
          this.boundPort = addr.port;
        }
        resolve();
      });
    });
    return this.boundPort ?? port;
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((resolve, reject) => {
      this.server!.close((err) => (err ? reject(err) : resolve()));
    });
    this.server = null;
    this.boundPort = null;
  }

  getPort(): number | null {
    return this.boundPort;
  }

  getBaseUrl(): string {
    if (this.boundPort === null) {
      throw new Error("Gateway server is not running");
    }
    return `http://127.0.0.1:${this.boundPort}`;
  }
}

export interface X402ClientOptions {
  senderAccount: string;
  agentBadgeId: string;
  agentCardSha256Hex?: string;
  claimedEvmAddress?: string;
  zkpProof?: Web3IdZkpProof;
  signPayload?: (tx: SponsoredV1Payload["transaction"]) => Promise<string> | string;
  fetchImpl?: typeof fetch;
}

export interface X402ClientFlowResult {
  challengeStatus: number;
  requirements?: PaymentRequirements;
  finalStatus: number;
  body: Record<string, unknown>;
  settlement?: SettlementReceipt;
}

/**
 * ConcordTrust x402 Client implementing the Protocol 10 V1 Sponsored Transaction flow.
 */
export class ConcordTrustX402Client {
  private readonly options: X402ClientOptions;
  private readonly fetchImpl: typeof fetch;
  private nonce = 1;

  constructor(options: X402ClientOptions) {
    this.options = options;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private buildHeaders(paymentSignature?: string): Record<string, string> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "X-Agent-Badge-Id": this.options.agentBadgeId,
    };
    if (this.options.agentCardSha256Hex) {
      headers["X-Agent-Card-Sha256"] = this.options.agentCardSha256Hex;
    }
    if (this.options.claimedEvmAddress) {
      headers["X-Agent-Evm-Key"] = this.options.claimedEvmAddress;
    }
    if (this.options.zkpProof) {
      headers["X-Web3Id-Zkp-Proof"] = encodeBase64Json(this.options.zkpProof);
    }
    if (paymentSignature) {
      headers["PAYMENT-SIGNATURE"] = paymentSignature;
    }
    return headers;
  }

  async requestPaidResource(
    url: string,
    body: Record<string, unknown> = { prompt: "verify-and-pay" },
  ): Promise<X402ClientFlowResult> {
    // Step 1: Initial request -> expect 402 Payment Required (or 403 if policy denies)
    const firstResp = await this.fetchImpl(url, {
      method: "POST",
      headers: this.buildHeaders(),
      body: JSON.stringify(body),
    });

    const firstJson = (await firstResp.json()) as Record<string, unknown>;
    if (firstResp.status !== 402) {
      return {
        challengeStatus: firstResp.status,
        finalStatus: firstResp.status,
        body: firstJson,
      };
    }

    const challengeHeader = firstResp.headers.get("payment-required");
    const challenge = challengeHeader
      ? decodeBase64Json<GatewayChallengeBody>(challengeHeader)
      : (firstJson as unknown as GatewayChallengeBody);

    const requirements = challenge.accepts[0];
    if (!requirements) {
      throw new Error("402 response did not include any payment requirements");
    }

    // Step 2: Build Protocol 10 V1 Sponsored Transaction & sign as sender (0 gas paid by agent)
    const feePayer = String(requirements.extra?.feePayer ?? "");
    const tx: SponsoredV1Payload["transaction"] = {
      version: 1,
      sender: this.options.senderAccount,
      sponsor: feePayer,
      payTo: requirements.payTo,
      amount: requirements.amount,
      asset: requirements.asset,
      nonce: this.nonce++,
      expiryUnixSeconds: Math.floor(Date.now() / 1000) + 300,
      memo: `concordtrust:${this.options.agentBadgeId}`,
    };

    const senderSignatureHex = this.options.signPayload
      ? await this.options.signPayload(tx)
      : createHash("sha256")
          .update(JSON.stringify(tx) + randomBytes(16).toString("hex"))
          .digest("hex");

    const signedPayload: SponsoredV1Payload = {
      x402Version: 2,
      scheme: "exact",
      network: requirements.network,
      protocolVersion: 10,
      sponsored: true,
      transaction: tx,
      senderSignatureHex,
    };

    // Step 3: Retry with PAYMENT-SIGNATURE header -> sponsor co-signs & settles
    const secondResp = await this.fetchImpl(url, {
      method: "POST",
      headers: this.buildHeaders(encodeBase64Json(signedPayload)),
      body: JSON.stringify(body),
    });

    const secondJson = (await secondResp.json()) as Record<string, unknown>;
    const responseHeader = secondResp.headers.get("payment-response");
    const settlement = responseHeader
      ? decodeBase64Json<SettlementReceipt>(responseHeader)
      : (secondJson.settlement as SettlementReceipt | undefined);

    return {
      challengeStatus: firstResp.status,
      requirements,
      finalStatus: secondResp.status,
      body: secondJson,
      settlement,
    };
  }
}

// Allow direct execution: `npx tsx src/x402-gateway.ts`
const isDirectEntry =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectEntry) {
  const port = Number(process.env.PORT ?? 4020);
  const payTo =
    process.env.CONCORDIUM_PAY_TO ??
    "3XSLuJcXg6xEua6iBPnWacc3iWh93yEDMCqX8FbE3RDSbEnT9P";
  const feePayer =
    process.env.CONCORDIUM_SPONSOR ??
    "2zqgdLU9hpajqS5W1CWkRLoqCoUnLSt3YGNCaig6LGBbv2usqs";

  const mcpClient = new ConcordiumAgentMcpClient({ defaultNetwork: "testnet" });
  const policyGuard = new TrustPolicyGuard(
    {
      maxPerTxMicroCcd: 500_000n, // 0.5 CCD
      maxDailyMicroCcd: 5_000_000n, // 5 CCD
      requireCardHashMatch: true,
      requireCis8EvmLink: false,
      requireWeb3IdZkp: false,
      network: "testnet",
    },
    mcpClient,
  );

  const gateway = new ConcordTrustX402Gateway({
    network: CONCORDIUM_TESTNET_CAIP2,
    payTo,
    feePayer,
    policyGuard,
  });

  gateway.start(port).then((boundPort) => {
    console.log(`[ConcordTrust x402 Gateway] listening on http://127.0.0.1:${boundPort}`);
    console.log(`  Network : ${CONCORDIUM_TESTNET_CAIP2} (Concordium Testnet)`);
    console.log(`  PayTo   : ${payTo}`);
    console.log(`  Sponsor : ${feePayer} (Protocol 10 V1 Sponsored Transactions)`);
  });
}
