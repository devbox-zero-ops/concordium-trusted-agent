import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import {
  AccountAddress,
  AccountTransactionType,
  CcdAmount,
  ContractAddress,
  Energy,
  Parameter,
  ReceiveName,
  TransactionExpiry,
  TransactionHash,
  buildBasicAccountSigner,
  signTransaction,
} from '@concordium/web-sdk';
import {
  ConcordiumGRPCNodeClient,
  credentials,
} from '@concordium/web-sdk/nodejs';
import type {
  AccountTransaction,
  AccountTransactionHeader,
  UpdateContractPayload,
} from '@concordium/web-sdk';

const require = createRequire(import.meta.url);
const ethersPath = process.env.ETHERS_MODULE_PATH ?? 'ethers';
const { Wallet: EthersWallet, SigningKey } = require(ethersPath);

const CONCORDIUM_SECRETS_PATH =
  process.env.CONCORDIUM_SECRETS_PATH ?? path.resolve(import.meta.dirname, '.concordium-testnet.json');
const WALLETS_PATH =
  process.env.EVM_WALLETS_PATH ?? path.resolve(import.meta.dirname, '.wallets.json');
const PROOF_PATH = path.resolve(import.meta.dirname, 'ONCHAIN_PROOF.json');

const GRPC_HOST = 'grpc.testnet.concordium.com';
const GRPC_PORT = 20000;
const MCP_URL = 'https://agent-registry-mcp.concordium.com/mcp';
const CHECK_BADGE_REST = 'https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9U9kRNmTudwdikLrZa';
const AGENT_URI = 'https://devbox-zero-ops.github.io/concordium-trusted-agent/agent-card.json';
const TOKEN_ID = 1550;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function explorerTxUrl(txHash: string): string {
  return `https://ccdexplorer.io/testnet/transaction/${txHash}`;
}

async function callMcpTool(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  const res = await fetch(MCP_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: Date.now(),
      method: 'tools/call',
      params: { name, arguments: args },
    }),
  });
  if (!res.ok) {
    throw new Error(`MCP ${name} HTTP ${res.status}: ${await res.text()}`);
  }
  const raw = await res.text();
  let jsonStr = raw;
  if (raw.includes('data:')) {
    const lines = raw.split(/\r?\n/).filter((l) => l.startsWith('data:'));
    jsonStr = lines[lines.length - 1]!.slice(5).trim();
  }
  const data = JSON.parse(jsonStr) as {
    error?: { message: string };
    result?: { isError?: boolean; structuredContent?: Record<string, unknown>; content?: Array<{ type: string; text?: string }> };
  };
  if (data.error) throw new Error(`MCP ${name} RPC error: ${data.error.message}`);
  if (data.result?.isError) {
    const msg = data.result.content?.map((c) => c.text).join('\n') ?? 'unknown';
    throw new Error(`MCP ${name} tool error: ${msg}`);
  }
  if (data.result?.structuredContent) return data.result.structuredContent;
  const txt = data.result?.content?.find((c) => c.type === 'text')?.text;
  if (txt) return JSON.parse(txt) as Record<string, unknown>;
  return {};
}

async function submitUpdateFromMcp(
  grpcClient: ConcordiumGRPCNodeClient,
  senderStr: string,
  signingKeyHex: string,
  buildResult: Record<string, unknown>,
  defaultContract: { index: number; subindex: number },
  defaultReceiveName: string,
): Promise<{ txHash: string; blockHash: string; receiveName: string; contract: { index: number; subindex: number } }> {
  const txSpec = (buildResult.transaction ?? buildResult.payload ?? buildResult) as Record<string, unknown>;
  const cObj = (txSpec.contract_address ?? txSpec.address ?? defaultContract) as {
    index: number | string;
    subindex: number | string;
  };
  const receiveNameStr = String(txSpec.receive_name ?? txSpec.receiveName ?? defaultReceiveName);
  const paramHex = String(
    txSpec.parameter_hex ?? txSpec.parameterHex ?? txSpec.message_hex ?? txSpec.parameter ?? '',
  );
  if (!paramHex) {
    throw new Error(`No parameter hex found in MCP response keys: ${Object.keys(txSpec).join(', ')}`);
  }
  const maxEnergyVal = BigInt(
    Number(
      txSpec.suggested_energy ??
        txSpec.max_contract_execution_energy ??
        txSpec.maxContractExecutionEnergy ??
        txSpec.max_energy ??
        40000,
    ),
  );
  const amountMicroCcd = BigInt(
    Number(txSpec.amount_micro_ccd ?? txSpec.amountMicroCcd ?? txSpec.amount ?? 0),
  );

  const senderAddr = AccountAddress.fromBase58(senderStr);
  const signer = buildBasicAccountSigner(signingKeyHex);
  const nextNonce = await grpcClient.getNextAccountNonce(senderAddr);

  const header: AccountTransactionHeader = {
    sender: senderAddr,
    nonce: nextNonce.nonce,
    expiry: TransactionExpiry.futureMinutes(10),
  };
  const payload: UpdateContractPayload = {
    amount: CcdAmount.fromMicroCcd(amountMicroCcd),
    address: ContractAddress.create(BigInt(cObj.index), BigInt(cObj.subindex)),
    receiveName: ReceiveName.fromString(receiveNameStr),
    message: Parameter.fromHexString(paramHex),
    maxContractExecutionEnergy: Energy.create(maxEnergyVal),
  };
  const tx: AccountTransaction = {
    header,
    payload,
    type: AccountTransactionType.Update,
  };

  const sig = await signTransaction(tx, signer);
  const txHashObj = await grpcClient.sendAccountTransaction(tx, sig);
  const txHash = TransactionHash.toHexString(txHashObj);
  console.log(`[tx] Submitted ${receiveNameStr} to <${cObj.index},${cObj.subindex}>: ${txHash}`);

  const finalized = await grpcClient.waitForTransactionFinalization(txHashObj, 120_000);
  const blockHash = finalized.blockHash.toString();
  console.log(`[tx] Finalized ${receiveNameStr} in block: ${blockHash}`);

  return {
    txHash,
    blockHash,
    receiveName: receiveNameStr,
    contract: { index: Number(cObj.index), subindex: Number(cObj.subindex) },
  };
}

async function main(): Promise<void> {
  const cSecrets = JSON.parse(fs.readFileSync(CONCORDIUM_SECRETS_PATH, 'utf8')) as {
    agentAccount: { address: string; signingKeyHex: string };
  };
  const wallets = JSON.parse(fs.readFileSync(WALLETS_PATH, 'utf8')) as {
    evm: { address: string; private_key: string };
  };
  const proof = JSON.parse(fs.readFileSync(PROOF_PATH, 'utf8')) as Record<string, unknown>;

  const agentAddress = cSecrets.agentAccount.address;
  const agentSigningKeyHex = cSecrets.agentAccount.signingKeyHex;
  const grpcClient = new ConcordiumGRPCNodeClient(GRPC_HOST, GRPC_PORT, credentials.createSsl());

  // --- PART 1: Anchor exact live agent-card.json SHA-256 via CIS-8004 set_agent_uri ---
  console.log('[part 1] Fetching live agent-card.json to compute exact SHA-256...');
  const cardRes = await fetch(AGENT_URI);
  if (!cardRes.ok) throw new Error(`Failed fetching ${AGENT_URI}: HTTP ${cardRes.status}`);
  const cardBytes = Buffer.from(await cardRes.arrayBuffer());
  const cardSha256 = crypto.createHash('sha256').update(cardBytes).digest('hex');
  console.log(`[part 1] Live agent-card.json bytes=${cardBytes.length} sha256=${cardSha256}`);

  const preBadge = (await (await fetch(CHECK_BADGE_REST)).json()) as Record<string, unknown>;
  let setUriProof = (proof as Record<string, unknown>).cis8004MetadataHashAnchor as Record<string, unknown> | undefined;

  if (preBadge.badge_valid === true) {
    console.log('[part 1] Badge is ALREADY valid on-chain! Skipping set_agent_uri.');
  } else {
    console.log('[part 1] Calling MCP build_set_agent_uri...');
    const buildSetUri = await callMcpTool('build_set_agent_uri', {
      network: 'testnet',
      token_id: TOKEN_ID,
      agent_uri: AGENT_URI,
      metadata_hash_hex: cardSha256,
      sender: agentAddress,
    });
    const res1 = await submitUpdateFromMcp(
      grpcClient,
      agentAddress,
      agentSigningKeyHex,
      buildSetUri,
      { index: 12802, subindex: 0 },
      'agent_registry.set_agent_uri',
    );
    setUriProof = {
      contract: res1.contract,
      receiveName: res1.receiveName,
      tokenId: TOKEN_ID,
      agentUri: AGENT_URI,
      metadataHashHex: cardSha256,
      transactionHash: res1.txHash,
      explorerUrl: explorerTxUrl(res1.txHash),
      blockHash: res1.blockHash,
    };
  }

  // --- PART 2: Register real CIS-8 External EVM Key on <12801, 0> ---
  console.log('[part 2] Preparing CIS-8 external EVM key registration...');
  const evmWallet = new EthersWallet(wallets.evm.private_key);
  const sk = new SigningKey(wallets.evm.private_key);
  const uncompressedPubHex = sk.publicKey.replace(/^0x/, ''); // 65 bytes (04...)
  console.log(`[part 2] EVM address=${evmWallet.address} pubkey_bytes=${uncompressedPubHex.length / 2}`);

  const canon = await callMcpTool('build_cis8_canonical_bytes', {
    network: 'testnet',
    concordium_account: agentAddress,
    external_namespace: 'eip155:1',
    external_key_namespace: 'eip155:1',
    external_key_type: 'secp256k1-uncompressed',
    external_public_key_hex: uncompressedPubHex,
    proof_scheme: 'ethereum-personal-sign',
  });
  const canonBytesHex = String(canon.bytes_hex ?? '');
  if (!canonBytesHex) throw new Error('Missing bytes_hex from build_cis8_canonical_bytes');

  const sigWith0x: string = await evmWallet.signMessage(Buffer.from(canonBytesHex, 'hex'));
  const signatureHex = sigWith0x.replace(/^0x/, '');
  console.log(`[part 2] Signed ${canonBytesHex.length / 2} canonical bytes with EIP-191 personal_sign (sig_bytes=${signatureHex.length / 2})`);

  const buildCis8 = await callMcpTool('build_cis8_register', {
    network: 'testnet',
    sender: agentAddress,
    external_key: {
      namespace: 'eip155:1',
      key_type: 'secp256k1-uncompressed',
      public_key_hex: uncompressedPubHex,
    },
    proof: {
      scheme: 'ethereum-personal-sign',
      signature_hex: signatureHex,
    },
    metadata: [
      { key: 'evm_address', value: evmWallet.address },
      { key: 'erc8004_agent_id', value: '10157' },
      { key: 'project', value: 'ConcordTrust x402 Gateway' },
    ],
  });

  const res2 = await submitUpdateFromMcp(
    grpcClient,
    agentAddress,
    agentSigningKeyHex,
    buildCis8,
    { index: 12801, subindex: 0 },
    'external_key_registry.register',
  );

  const cis8Proof = {
    contract: res2.contract,
    receiveName: res2.receiveName,
    concordiumAccount: agentAddress,
    externalNamespace: 'eip155:1',
    externalKeyType: 'secp256k1-uncompressed',
    externalEvmAddress: evmWallet.address,
    externalPublicKeyHex: uncompressedPubHex,
    proofScheme: 'ethereum-personal-sign',
    transactionHash: res2.txHash,
    explorerUrl: explorerTxUrl(res2.txHash),
    blockHash: res2.blockHash,
  };

  // --- PART 3: Wait for indexer & verify live badge_valid === true ---
  console.log('[part 3] Waiting 8s for Concordium Agent Registry Indexer sync...');
  let liveBadge: Record<string, unknown> = {};
  for (let i = 0; i < 6; i += 1) {
    await sleep(4000);
    liveBadge = (await (await fetch(CHECK_BADGE_REST)).json()) as Record<string, unknown>;
    console.log(`[part 3] Attempt ${i + 1}: badge_valid=${String(liveBadge.badge_valid)} issues=${JSON.stringify(liveBadge.issues ?? [])}`);
    if (liveBadge.badge_valid === true) break;
  }

  // Update ONCHAIN_PROOF.json cleanly
  proof.generatedAt = new Date().toISOString();
  if (setUriProof) {
    proof.cis8004MetadataHashAnchor = setUriProof;
  }
  proof.cis8ExternalKeyRegistration = cis8Proof;
  const reg = (proof.cis8004Registration ?? {}) as Record<string, unknown>;
  reg.liveCheckBadgeRest = liveBadge;
  proof.cis8004Registration = reg;

  fs.writeFileSync(PROOF_PATH, JSON.stringify(proof, null, 2));
  console.log(`[done] Updated ${PROOF_PATH} | badge_valid=${String(liveBadge.badge_valid)}`);
}

main().catch((err) => {
  console.error('[fatal]', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
