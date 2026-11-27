#!/usr/bin/env node
import { CONCORDIUM_TESTNET_CAIP2 } from "@x402/concordium";
import {
  ConcordiumAgentMcpClient,
  type CheckBadgeResult,
  type ConcordiumNetwork,
} from "./mcp-client.js";
import { TrustPolicyGuard, sha256Hex } from "./policy-guard.js";
import { ConcordTrustX402Client, ConcordTrustX402Gateway } from "./x402-gateway.js";

const DEFAULT_DEMO_ACCOUNT = "3XSLuJcXg6xEua6iBPnWacc3iWh93yEDMCqX8FbE3RDSbEnT9P";
const DEFAULT_SPONSOR_ACCOUNT = "2zqgdLU9hpajqS5W1CWkRLoqCoUnLSt3YGNCaig6LGBbv2usqs";
const DEFAULT_EVM_ADDRESS = "0xe4c8739bCC488bD98978CE976511735e0499d432";
const DEFAULT_AGENT_URI =
  "https://devbox-zero-ops.github.io/concordium-trusted-agent/agent-card.json";

function getArgFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function parseNetwork(args: string[]): ConcordiumNetwork {
  const raw = getArgFlag(args, "--network") ?? "testnet";
  if (raw === "mainnet" || raw === "testnet" || raw === "devnet") {
    return raw;
  }
  throw new Error(`Unsupported network '${raw}'. Use devnet, testnet, or mainnet.`);
}

function printHelp(): void {
  console.log(`ConcordTrust x402 Gateway CLI

Usage:
  tsx src/cli.ts status [--network testnet|mainnet|devnet]
  tsx src/cli.ts verify-badge <badge-or-account> [--network testnet|mainnet|devnet]
  tsx src/cli.ts build-card [--name ...] [--owner ...] [--uri ...] [--evm ...] [--network testnet]
  tsx src/cli.ts simulate-x402 [--amount 50000] [--zkp]
`);
}

async function cmdStatus(args: string[]): Promise<void> {
  const network = parseNetwork(args);
  const client = new ConcordiumAgentMcpClient({ defaultNetwork: network });
  const [mcpStatus, indexerStatus] = await Promise.all([
    client.networkStatus(network),
    client.getIndexerStatus(),
  ]);

  console.log("=== Concordium Agent Registry MCP (Live) ===");
  console.log(JSON.stringify(mcpStatus, null, 2));
  console.log("\n=== Concordium Agent Registry Indexer (Live) ===");
  console.log(JSON.stringify(indexerStatus.networks[network], null, 2));
}

async function cmdVerifyBadge(args: string[]): Promise<void> {
  const id = args.find((a) => !a.startsWith("--"));
  if (!id) {
    throw new Error("Missing <id>. Usage: tsx src/cli.ts verify-badge <badge-or-account>");
  }
  const network = parseNetwork(args);
  const client = new ConcordiumAgentMcpClient({ defaultNetwork: network });
  const badge = await client.checkBadge(id, network);

  const guard = new TrustPolicyGuard(
    {
      maxPerTxMicroCcd: 500_000n,
      maxDailyMicroCcd: 5_000_000n,
      requireCardHashMatch: false,
      requireCis8EvmLink: false,
      requireWeb3IdZkp: false,
      network,
    },
    client,
  );

  const decision = await guard.evaluate({
    agentId: id,
    amountMicroCcd: 50_000n,
    badgeOverride: badge,
  });

  console.log("=== Live CIS-8004 Badge Lookup ===");
  console.log(JSON.stringify(badge, null, 2));
  console.log("\n=== ConcordTrust Policy Evaluation ===");
  console.log(
    JSON.stringify(decision, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2),
  );
}

async function cmdBuildCard(args: string[]): Promise<void> {
  const network = parseNetwork(args);
  const name = getArgFlag(args, "--name") ?? "ConcordTrust x402 Gateway";
  const owner = getArgFlag(args, "--owner") ?? DEFAULT_DEMO_ACCOUNT;
  const uri = getArgFlag(args, "--uri") ?? DEFAULT_AGENT_URI;
  const evm = getArgFlag(args, "--evm") ?? DEFAULT_EVM_ADDRESS;

  const client = new ConcordiumAgentMcpClient({ defaultNetwork: network });
  const result = await client.buildAgentCard({
    network,
    name,
    description:
      "CIS-8004 and CIS-8 identity-gated x402 payment gateway with Protocol 10 sponsored transactions and Concordium Web3 ID ZKP policy enforcement.",
    agent_uri: uri,
    owner_account: owner,
    version: "1.0.0",
    provider: {
      organization: "DevBox Zero Ops",
      url: "https://github.com/devbox-zero-ops/concordium-trusted-agent",
    },
    documentation_url: "https://devbox-zero-ops.github.io/concordium-trusted-agent/",
    external_reference: {
      kind: "Cis8",
      namespace: "eip155:1",
      identifier: evm,
    },
    services: {
      x402Gateway: "https://devbox-zero-ops.github.io/concordium-trusted-agent/",
      agentRegistryMcp: "https://agent-registry-mcp.concordium.com/mcp",
    },
  });

  console.log("=== Built Agent Card (via Concordium MCP) ===");
  console.log(`metadata_hash_hex: ${result.metadata_hash_hex}`);
  console.log(`agent_uri        : ${result.agent_uri}`);
  console.log(`owner_account    : ${result.owner_account}`);
  console.log("\n--- agent_card_json ---");
  console.log(result.agent_card_json);
}

async function cmdSimulateX402(args: string[]): Promise<void> {
  const amountAtomic = getArgFlag(args, "--amount") ?? "50000";
  const requireZkp = hasFlag(args, "--zkp");

  const sampleCardJson = JSON.stringify({
    name: "ConcordTrust Demo Agent",
    version: "1.0.0",
    x402Support: true,
  });
  const cardHash = sha256Hex(sampleCardJson);

  const verifiedBadge: CheckBadgeResult = {
    network: "testnet",
    account: DEFAULT_DEMO_ACCOUNT,
    is_active: true,
    status: "Active",
    metadata_hash_hex: cardHash,
    card_hash_match: true,
    external_reference: {
      kind: "Cis8",
      namespace: "eip155:1",
      identifier: DEFAULT_EVM_ADDRESS,
    },
  };

  const guard = new TrustPolicyGuard({
    maxPerTxMicroCcd: 500_000n,
    maxDailyMicroCcd: 2_000_000n,
    requireCardHashMatch: true,
    requireCis8EvmLink: true,
    requireWeb3IdZkp: requireZkp,
    requiredZkpStatements: requireZkp ? ["concordium:web3id:age-over-18"] : undefined,
    network: "testnet",
  });

  const gateway = new ConcordTrustX402Gateway({
    network: CONCORDIUM_TESTNET_CAIP2,
    payTo: DEFAULT_DEMO_ACCOUNT,
    feePayer: DEFAULT_SPONSOR_ACCOUNT,
    priceAtomic: amountAtomic,
    policyGuard: guard,
    resolveBadge: async () => verifiedBadge,
  });

  const port = await gateway.start(0);
  try {
    const client = new ConcordTrustX402Client({
      senderAccount: DEFAULT_DEMO_ACCOUNT,
      agentBadgeId: "ccd:4221332d34e1694168c2a0c0b3fd0f27/cis-2:demo-agent-badge",
      agentCardSha256Hex: cardHash,
      claimedEvmAddress: DEFAULT_EVM_ADDRESS,
      zkpProof: requireZkp
        ? {
            statementId: "concordium:web3id:age-over-18",
            challenge: "concordtrust-demo-challenge-001",
            proofHex: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
            attributes: { over18: true, jurisdictionAllowed: true },
          }
        : undefined,
    });

    const result = await client.requestPaidResource(
      `http://127.0.0.1:${port}/api/v1/trusted-inference`,
      { prompt: "Execute CIS-8004 gated x402 Protocol 10 sponsored call" },
    );

    console.log("=== ConcordTrust x402 Protocol 10 Sponsored Simulation ===");
    console.log(`1. Policy Guard + Challenge HTTP Status : ${result.challengeStatus}`);
    console.log(`2. x402 Network (CAIP-2)                : ${result.requirements?.network}`);
    console.log(`3. Fee Sponsor (gasless for agent)      : ${result.requirements?.extra?.feePayer}`);
    console.log(`4. Settlement HTTP Status               : ${result.finalStatus}`);
    console.log(`5. Sponsored Tx Hash                    : ${result.settlement?.txHash}`);
    console.log(`6. Explorer Link                        : ${result.settlement?.explorerUrl}`);
  } finally {
    await gateway.stop();
  }
}

async function main(): Promise<void> {
  const [, , command, ...rest] = process.argv;
  switch (command) {
    case "status":
      await cmdStatus(rest);
      break;
    case "verify-badge":
      await cmdVerifyBadge(rest);
      break;
    case "build-card":
      await cmdBuildCard(rest);
      break;
    case "simulate-x402":
      await cmdSimulateX402(rest);
      break;
    case "--help":
    case "-h":
    case undefined:
      printHelp();
      break;
    default:
      throw new Error(`Unknown command '${command}'. Run with --help for usage.`);
  }
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`[ConcordTrust CLI Error] ${msg}`);
  process.exitCode = 1;
});
