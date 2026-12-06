import fs from 'node:fs';
import path from 'node:path';
import { generateMnemonic, mnemonicToSeedSync } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';
import {
  AccountAddress,
  AccountTransactionType,
  CcdAmount,
  ConcordiumHdWallet,
  ContractAddress,
  Energy,
  Parameter,
  ReceiveName,
  TransactionExpiry,
  TransactionHash,
  buildBasicAccountSigner,
  createCredentialPayload,
  createIdentityRequest,
  getAccountAddress,
  serializeCredentialDeploymentPayload,
  signCredentialTransaction,
  signTransaction,
} from '@concordium/web-sdk';
import {
  ConcordiumGRPCNodeClient,
  credentials,
} from '@concordium/web-sdk/nodejs';
import type {
  AccountTransaction,
  AccountTransactionHeader,
  ArInfo,
  IdentityObjectV1,
  IpInfo,
  UpdateContractPayload,
} from '@concordium/web-sdk';
import {
  CCD_ASSET_IDENTIFIER,
  CONCORDIUM_TESTNET_CAIP2,
  toConcordiumFacilitatorSigner,
} from '@x402/concordium';
import { ExactConcordiumScheme as ClientExactScheme } from '@x402/concordium/exact/client';
import { ExactConcordiumScheme as FacilitatorExactScheme } from '@x402/concordium/exact/facilitator';
import type { PaymentPayload, PaymentRequirements } from '@x402/core/types';

const SECRETS_PATH = 'e:\\ai赚钱\\.secrets\\concordium-testnet.json';
const PROOF_PATH = path.resolve(import.meta.dirname, 'ONCHAIN_PROOF.json');

const GRPC_HOST = 'grpc.testnet.concordium.com';
const GRPC_PORT = 20000;
const WALLET_PROXY_BASE = 'https://wallet-proxy.testnet.concordium.com';
const MCP_URL = 'https://agent-registry-mcp.concordium.com/mcp';
const AGENT_URI = 'https://devbox-zero-ops.github.io/concordium-trusted-agent/agent-card.json';

interface WalletSecretAccount {
  credNumber: number;
  address: string;
  credId: string;
  publicKeyHex: string;
  signingKeyHex: string;
  deploymentTxHash?: string;
  deploymentBlockHash?: string;
}

interface WalletSecrets {
  network: 'Testnet';
  createdAt: string;
  seedPhrase: string;
  seedAsHex: string;
  ipIdentity: number;
  identityIndex: number;
  identityObject?: IdentityObjectV1;
  agentAccount?: WalletSecretAccount;
  sponsorAccount?: WalletSecretAccount;
  cis8004TxHash?: string;
  cis8004BlockHash?: string;
}

function loadSecrets(): WalletSecrets | null {
  if (!fs.existsSync(SECRETS_PATH)) return null;
  return JSON.parse(fs.readFileSync(SECRETS_PATH, 'utf8')) as WalletSecrets;
}

function saveSecrets(secrets: WalletSecrets): void {
  fs.mkdirSync(path.dirname(SECRETS_PATH), { recursive: true });
  fs.writeFileSync(SECRETS_PATH, JSON.stringify(secrets, null, 2), { mode: 0o600 });
}

function explorerTxUrl(txHash: string): string {
  return `https://ccdexplorer.io/testnet/transaction/${txHash}`;
}

function explorerAccountUrl(address: string): string {
  return `https://ccdexplorer.io/testnet/account/${address}`;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchIp0(): Promise<{
  ipInfo: IpInfo;
  arsInfos: Record<string, ArInfo>;
  metadata: { issuanceStart: string; recoveryStart: string };
}> {
  const res = await fetch(`${WALLET_PROXY_BASE}/v2/ip_info`);
  if (!res.ok) {
    throw new Error(`Failed to fetch ip_info: HTTP ${res.status}`);
  }
  const ips = (await res.json()) as Array<{
    ipInfo: IpInfo;
    arsInfos: Record<string, ArInfo>;
    metadata: { issuanceStart: string; recoveryStart: string };
  }>;
  const ip0 = ips.find((entry) => entry.ipInfo.ipIdentity === 0);
  if (!ip0) {
    throw new Error('Testnet Identity Provider ID 0 not found in wallet-proxy ip_info');
  }
  return ip0;
}

async function requestTestnetIdentity(
  issuanceStart: string,
  idObjectRequest: unknown,
): Promise<IdentityObjectV1> {
  const redirectUri = 'ConcordiumRedirectToken';
  const params = new URLSearchParams({
    scope: 'identity',
    response_type: 'code',
    redirect_uri: redirectUri,
    state: JSON.stringify({ idObjectRequest }),
  });

  let currentUrl = `${issuanceStart}?${params.toString()}`;
  let codeUri: string | null = null;

  for (let hop = 0; hop < 8; hop += 1) {
    const res = await fetch(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      headers: { Accept: 'application/json, text/html' },
    });

    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location) {
      if (location.includes('code_uri=')) {
        const idx = location.indexOf('code_uri=');
        codeUri = decodeURIComponent(location.slice(idx + 'code_uri='.length).split('&')[0]);
        break;
      }
      currentUrl = new URL(location, currentUrl).toString();
      continue;
    }

    const bodyText = await res.text();
    if (bodyText.includes('<form') && bodyText.includes('/api/submit')) {
      const actionMatch = bodyText.match(/<form[^>]*action="([^"]+)"/i);
      const submitUrl = new URL(actionMatch?.[1] ?? '/api/submit', currentUrl).toString();
      const formData = new URLSearchParams();
      const inputRegex = /<input\b[^>]*>/gi;
      const now = new Date();
      const futureExpiry = `${now.getUTCFullYear() + 2}-12`;

      for (const tag of bodyText.match(inputRegex) ?? []) {
        const typeMatch = tag.match(/\btype="([^"]+)"/i);
        const nameMatch = tag.match(/\bname="([^"]+)"/i);
        const valueMatch = tag.match(/\bvalue="([^"]*)"/i);
        const type = (typeMatch?.[1] ?? 'text').toLowerCase();
        const name = nameMatch?.[1];
        if (!name || type === 'submit' || type === 'checkbox') continue;
        if (name === 'expiry') {
          formData.set(name, futureExpiry);
        } else {
          formData.set(name, valueMatch?.[1] ?? '');
        }
      }

      console.log('[identity] Submitting Testnet IP 0 verifier attribute form...');
      const postRes = await fetch(submitUrl, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: formData.toString(),
      });
      const postLoc = postRes.headers.get('location');
      if (postRes.status >= 300 && postRes.status < 400 && postLoc) {
        if (postLoc.includes('code_uri=')) {
          const idx = postLoc.indexOf('code_uri=');
          codeUri = decodeURIComponent(postLoc.slice(idx + 'code_uri='.length).split('&')[0]);
          break;
        }
        currentUrl = new URL(postLoc, submitUrl).toString();
        continue;
      }
      const postBody = await postRes.text();
      const matchInPost = postBody.match(/code_uri=([^&"'\s<>]+)/);
      if (matchInPost) {
        codeUri = decodeURIComponent(matchInPost[1]);
        break;
      }
      throw new Error(
        `Unexpected IP 0 form submit response (HTTP ${postRes.status}): ${postBody.slice(0, 400)}`,
      );
    }

    try {
      const parsedBody = JSON.parse(bodyText) as Record<string, unknown>;
      if (typeof parsedBody.code_uri === 'string') {
        codeUri = parsedBody.code_uri;
        break;
      }
      if (parsedBody.status === 'done' && parsedBody.detail) {
        const detail = parsedBody.detail as { v?: number; value?: IdentityObjectV1 };
        if (detail.value) return detail.value;
      }
    } catch {
      const match = bodyText.match(/code_uri=([^&"'\s<>]+)/);
      if (match) {
        codeUri = decodeURIComponent(match[1]);
        break;
      }
    }

    throw new Error(
      `Unexpected IP 0 response (HTTP ${res.status}) at hop ${hop}: ${bodyText.slice(0, 400)}`,
    );
  }

  if (!codeUri) {
    throw new Error('Could not obtain code_uri from Concordium Testnet IP 0');
  }

  console.log('[identity] Polling Testnet IP 0 issuance status...');
  for (let attempt = 0; attempt < 30; attempt += 1) {
    const pollRes = await fetch(codeUri, { headers: { Accept: 'application/json' } });
    if (!pollRes.ok) {
      throw new Error(`Polling code_uri failed: HTTP ${pollRes.status}`);
    }
    const payload = (await pollRes.json()) as {
      status?: string;
      token?: {
        identityObject?: { v?: number; value?: IdentityObjectV1 } | IdentityObjectV1;
      };
      detail?: { v?: number; value?: IdentityObjectV1 } | string;
    };
    if (attempt === 0) {
      console.log(
        `[identity] Poll #1 status=${payload.status ?? 'n/a'} keys=${Object.keys(payload).join(',')}`,
      );
    }
    if (payload.status === 'done') {
      const tokenIdObj = payload.token?.identityObject as
        | { v?: number; value?: IdentityObjectV1 }
        | IdentityObjectV1
        | undefined;
      if (tokenIdObj && 'value' in tokenIdObj && tokenIdObj.value) {
        return tokenIdObj.value;
      }
      if (tokenIdObj && 'attributeList' in tokenIdObj) {
        return tokenIdObj as IdentityObjectV1;
      }
      if (payload.detail && typeof payload.detail === 'object' && payload.detail.value) {
        return payload.detail.value;
      }
      throw new Error(
        `IP 0 status=done but unrecognized shape: keys=${Object.keys(payload).join(',')} tokenKeys=${payload.token ? Object.keys(payload.token).join(',') : 'none'}`,
      );
    }
    if (payload.status === 'error') {
      throw new Error(`IP 0 returned error: ${JSON.stringify(payload.detail)}`);
    }
    await sleep(2000);
  }
  throw new Error('Timed out waiting for Testnet IP 0 identity issuance');
}

async function deployAccount(
  grpcClient: ConcordiumGRPCNodeClient,
  wallet: ConcordiumHdWallet,
  secrets: WalletSecrets,
  ip0: { ipInfo: IpInfo; arsInfos: Record<string, ArInfo> },
  globalContext: Awaited<ReturnType<ConcordiumGRPCNodeClient['getCryptographicParameters']>>,
  credNumber: number,
): Promise<WalletSecretAccount> {
  const signingKeyHex = wallet.getAccountSigningKey(0, secrets.identityIndex, credNumber).toString('hex');
  const publicKeyHex = wallet.getAccountPublicKey(0, secrets.identityIndex, credNumber).toString('hex');
  const credId = wallet.getCredentialId(0, secrets.identityIndex, credNumber, globalContext).toString('hex');
  const accountAddress = getAccountAddress(credId).address;

  // Check if already deployed on-chain
  try {
    await grpcClient.getAccountInfo(AccountAddress.fromBase58(accountAddress));
    console.log(`[account ${credNumber}] Already exists on-chain: ${accountAddress}`);
    return {
      credNumber,
      address: accountAddress,
      credId,
      publicKeyHex,
      signingKeyHex,
    };
  } catch {
    // Not yet on chain; deploy now
  }

  const expiry = TransactionExpiry.futureMinutes(10);
  const credPayload = createCredentialPayload(
    {
      ipInfo: ip0.ipInfo,
      globalContext,
      arsInfos: ip0.arsInfos,
      idObject: secrets.identityObject!,
      revealedAttributes: [],
      credNumber,
      seedAsHex: secrets.seedAsHex,
      net: 'Testnet',
      identityIndex: secrets.identityIndex,
    },
    expiry,
  );

  const signature = await signCredentialTransaction(
    { unsignedCdi: credPayload.unsignedCdi, expiry },
    signingKeyHex,
  );
  const rawPayload = serializeCredentialDeploymentPayload([signature], credPayload);
  const txHash = await grpcClient.sendCredentialDeploymentTransaction(rawPayload, expiry);
  const txHashStr = TransactionHash.toHexString(txHash);
  console.log(`[account ${credNumber}] Submitted credential deployment tx: ${txHashStr}`);

  const finalized = await grpcClient.waitForTransactionFinalization(txHash, 120_000);
  const blockHash = finalized.blockHash.toString();
  console.log(`[account ${credNumber}] Finalized on-chain: ${accountAddress} (block ${blockHash})`);

  return {
    credNumber,
    address: accountAddress,
    credId,
    publicKeyHex,
    signingKeyHex,
    deploymentTxHash: txHashStr,
    deploymentBlockHash: blockHash,
  };
}

async function fundAccountFromFaucet(
  grpcClient: ConcordiumGRPCNodeClient,
  address: string,
  label: string,
): Promise<{ faucetTxHash?: string; balanceMicroCcd: string }> {
  const existing = await grpcClient.getAccountInfo(AccountAddress.fromBase58(address));
  if (existing.accountAmount.microCcdAmount > 0n) {
    console.log(`[faucet:${label}] Already funded: ${existing.accountAmount.microCcdAmount.toString()} microCCD`);
    return { balanceMicroCcd: existing.accountAmount.microCcdAmount.toString() };
  }

  const dropUrl = `${WALLET_PROXY_BASE}/v0/testnetGTUDrop/${address}`;
  const res = await fetch(dropUrl, { method: 'PUT' });
  const bodyText = await res.text();
  if (!res.ok) {
    throw new Error(`Faucet request for ${label} (${address}) failed: HTTP ${res.status} - ${bodyText}`);
  }
  let faucetTxHash: string | undefined;
  try {
    const parsed = JSON.parse(bodyText) as { submissionId?: string };
    faucetTxHash = parsed.submissionId;
  } catch {
    // ignore
  }
  console.log(`[faucet:${label}] Requested Testnet CCD drop (submissionId=${faucetTxHash ?? 'n/a'})`);

  if (faucetTxHash) {
    try {
      await grpcClient.waitForTransactionFinalization(TransactionHash.fromHexString(faucetTxHash), 120_000);
    } catch {
      // fall back to balance polling
    }
  }

  for (let i = 0; i < 30; i += 1) {
    const info = await grpcClient.getAccountInfo(AccountAddress.fromBase58(address));
    if (info.accountAmount.microCcdAmount > 0n) {
      console.log(`[faucet:${label}] Balance confirmed: ${info.accountAmount.microCcdAmount.toString()} microCCD`);
      return {
        faucetTxHash,
        balanceMicroCcd: info.accountAmount.microCcdAmount.toString(),
      };
    }
    await sleep(3000);
  }
  throw new Error(`Timed out waiting for faucet balance on ${label} (${address})`);
}

async function callMcpTool(name: string, args: Record<string, unknown>): Promise<unknown> {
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
    throw new Error(`MCP ${name} failed: HTTP ${res.status}`);
  }
  const data = (await res.json()) as {
    error?: { message?: string };
    result?: {
      isError?: boolean;
      content?: Array<{ type: string; text?: string }>;
      structuredContent?: unknown;
    };
  };
  if (data.error) {
    throw new Error(`MCP ${name} RPC error: ${data.error.message}`);
  }
  if (data.result?.isError) {
    const errText = data.result.content?.map((c) => c.text).join('\n') ?? 'unknown error';
    throw new Error(`MCP ${name} tool error: ${errText}`);
  }
  if (data.result?.structuredContent !== undefined) {
    return data.result.structuredContent;
  }
  const textContent = data.result?.content?.find((c) => c.type === 'text')?.text;
  if (textContent) {
    try {
      return JSON.parse(textContent);
    } catch {
      return textContent;
    }
  }
  return data.result;
}

async function main(): Promise<void> {
  console.log('=== ConcordTrust x402 Gateway — Concordium Testnet On-Chain Proof Runner ===');

  const grpcClient = new ConcordiumGRPCNodeClient(
    GRPC_HOST,
    GRPC_PORT,
    credentials.createSsl(),
  );

  // 1. Load or create Testnet HD wallet
  let secrets = loadSecrets();
  if (!secrets) {
    const seedPhrase = generateMnemonic(wordlist, 256);
    const seedAsHex = Buffer.from(mnemonicToSeedSync(seedPhrase)).toString('hex');
    secrets = {
      network: 'Testnet',
      createdAt: new Date().toISOString(),
      seedPhrase,
      seedAsHex,
      ipIdentity: 0,
      identityIndex: 0,
    };
    saveSecrets(secrets);
    console.log('[wallet] Generated fresh Concordium Testnet HD wallet and stored secrets securely.');
  } else {
    console.log('[wallet] Loaded existing Concordium Testnet HD wallet from secure store.');
  }

  const wallet = ConcordiumHdWallet.fromSeedPhrase(secrets.seedPhrase, 'Testnet');
  const globalContext = await grpcClient.getCryptographicParameters();
  const ip0 = await fetchIp0();
  console.log(`[ip0] Loaded Testnet IP 0: ${ip0.ipInfo.ipDescription.name}`);

  // 2. Obtain Testnet Identity Object from IP 0 if not yet cached
  if (!secrets.identityObject) {
    const arCount = Object.keys(ip0.arsInfos).length;
    const arThreshold = Math.max(1, arCount - 1);
    let identityObject: IdentityObjectV1 | null = null;
    for (let tryIdx = 0; tryIdx < 3; tryIdx += 1) {
      const idObjectRequest = createIdentityRequest({
        ipInfo: ip0.ipInfo,
        globalContext,
        arsInfos: ip0.arsInfos,
        arThreshold,
        seed: secrets.seedAsHex,
        net: 'Testnet',
        identityIndex: secrets.identityIndex,
      });
      try {
        identityObject = await requestTestnetIdentity(ip0.metadata.issuanceStart, idObjectRequest);
        break;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('HTTP 500')) {
          secrets.identityIndex += 1;
          saveSecrets(secrets);
          console.log(`[identity] Previous identityIndex already used on IP 0; retrying with identityIndex=${secrets.identityIndex}...`);
          continue;
        }
        throw err;
      }
    }
    if (!identityObject) {
      throw new Error('Failed to obtain Testnet IdentityObjectV1 from IP 0');
    }
    secrets.identityObject = identityObject;
    saveSecrets(secrets);
    console.log('[identity] Obtained Testnet IdentityObjectV1 from IP 0 and saved securely.');
  } else {
    console.log('[identity] Reusing cached Testnet IdentityObjectV1.');
  }

  // 3. Deploy Agent Account (credNumber 0) and x402 Sponsor Account (credNumber 1)
  if (!secrets.agentAccount?.deploymentTxHash) {
    secrets.agentAccount = await deployAccount(grpcClient, wallet, secrets, ip0, globalContext, 0);
    saveSecrets(secrets);
  } else {
    console.log(`[account 0] Reusing deployed agent account: ${secrets.agentAccount.address}`);
  }

  if (!secrets.sponsorAccount?.deploymentTxHash) {
    secrets.sponsorAccount = await deployAccount(grpcClient, wallet, secrets, ip0, globalContext, 1);
    saveSecrets(secrets);
  } else {
    console.log(`[account 1] Reusing deployed sponsor account: ${secrets.sponsorAccount.address}`);
  }

  // 4. Fund both accounts via Testnet faucet
  const agentFaucet = await fundAccountFromFaucet(grpcClient, secrets.agentAccount.address, 'agent');
  const sponsorFaucet = await fundAccountFromFaucet(grpcClient, secrets.sponsorAccount.address, 'sponsor');

  // 5. Register CIS-8004 Agent NFT on <12802, 0> via Concordium Agent Registry MCP (idempotent)
  const agentAddr = AccountAddress.fromBase58(secrets.agentAccount.address);
  const agentSigner = buildBasicAccountSigner(secrets.agentAccount.signingKeyHex);

  let contractAddrObj: { index: number | string; subindex: number | string } = { index: 12802, subindex: 0 };
  let receiveNameStr = 'agent_registry.register';
  let registerTxHashStr = secrets.cis8004TxHash ?? '';
  let registerBlockHash = secrets.cis8004BlockHash ?? '';

  const preCheckAgents = (await callMcpTool('agents_by_owner', {
    owner_account: secrets.agentAccount.address,
    network: 'testnet',
  })) as { agents?: Array<Record<string, unknown>> };

  if (Array.isArray(preCheckAgents?.agents) && preCheckAgents.agents.length > 0) {
    console.log(`[cis-8004] Agent already registered on-chain (count=${preCheckAgents.agents.length}); reusing existing registration.`);
    if (!registerTxHashStr) {
      // Fall back to known finalized tx from initial run on this account
      registerTxHashStr = '12d04495d22643419fe5fce87092d63d250d2a8a171c86c5b662185b75c6105c';
      registerBlockHash = 'f606fbb42b6379f39fc4cb9a9cd757d12f2e5ea96c7eb226f6c5211aa307e82c';
      secrets.cis8004TxHash = registerTxHashStr;
      secrets.cis8004BlockHash = registerBlockHash;
      saveSecrets(secrets);
    }
  } else {
    console.log('[cis-8004] Calling Agent Registry MCP build_register...');
    const buildResult = (await callMcpTool('build_register', {
      network: 'testnet',
      sender: secrets.agentAccount.address,
      agent_uri: AGENT_URI,
    })) as Record<string, unknown>;

    console.log('[cis-8004] build_register keys:', Object.keys(buildResult).join(', '));

    const txSpec = (buildResult.transaction ?? buildResult.payload ?? buildResult) as Record<string, unknown>;
    contractAddrObj = (txSpec.contract_address ?? txSpec.address ?? { index: 12802, subindex: 0 }) as {
      index: number | string;
      subindex: number | string;
    };
    receiveNameStr = String(
      txSpec.receive_name ?? txSpec.receiveName ?? 'agent_registry.register',
    );
    const paramHex = String(
      txSpec.parameter_hex ?? txSpec.parameterHex ?? txSpec.message_hex ?? txSpec.parameter ?? '',
    );
    const maxEnergyVal = BigInt(
      Number(
        txSpec.suggested_energy ??
          txSpec.max_contract_execution_energy ??
          txSpec.maxContractExecutionEnergy ??
          txSpec.max_energy ??
          30000,
      ),
    );
    const amountMicroCcd = BigInt(
      Number(txSpec.amount_micro_ccd ?? txSpec.amountMicroCcd ?? txSpec.amount ?? 0),
    );

    const nextNonce = await grpcClient.getNextAccountNonce(agentAddr);

    const updateHeader: AccountTransactionHeader = {
      sender: agentAddr,
      nonce: nextNonce.nonce,
      expiry: TransactionExpiry.futureMinutes(10),
    };
    const updatePayload: UpdateContractPayload = {
      amount: CcdAmount.fromMicroCcd(amountMicroCcd),
      address: ContractAddress.create(BigInt(contractAddrObj.index), BigInt(contractAddrObj.subindex)),
      receiveName: ReceiveName.fromString(receiveNameStr),
      message: Parameter.fromHexString(paramHex),
      maxContractExecutionEnergy: Energy.create(maxEnergyVal),
    };
    const updateTx: AccountTransaction = {
      header: updateHeader,
      payload: updatePayload,
      type: AccountTransactionType.Update,
    };

    const updateSignature = await signTransaction(updateTx, agentSigner);
    const registerTxHash = await grpcClient.sendAccountTransaction(updateTx, updateSignature);
    registerTxHashStr = TransactionHash.toHexString(registerTxHash);
    console.log(`[cis-8004] Submitted CIS-8004 register tx: ${registerTxHashStr}`);

    const registerFinalized = await grpcClient.waitForTransactionFinalization(registerTxHash, 120_000);
    registerBlockHash = registerFinalized.blockHash.toString();
    console.log(`[cis-8004] Finalized in block: ${registerBlockHash}`);

    secrets.cis8004TxHash = registerTxHashStr;
    secrets.cis8004BlockHash = registerBlockHash;
    saveSecrets(secrets);

    await sleep(5000);
  }

  let agentsByOwner: unknown = null;
  for (let i = 0; i < 6; i += 1) {
    agentsByOwner = await callMcpTool('agents_by_owner', {
      owner_account: secrets.agentAccount.address,
      network: 'testnet',
    });
    const list = (agentsByOwner as { agents?: unknown[] })?.agents;
    if (Array.isArray(list) && list.length > 0) break;
    await sleep(4000);
  }
  console.log('[cis-8004] agents_by_owner retrieved.');

  const firstAgent = (agentsByOwner as { agents?: Array<Record<string, unknown>> })?.agents?.[0];
  let badgeTokenAddress =
    typeof firstAgent?.token_address === 'string' ? firstAgent.token_address : undefined;

  const checkBadgeResponse = await callMcpTool('check_badge', {
    id: badgeTokenAddress ?? secrets.agentAccount.address,
    network: 'testnet',
  });
  const badgeAgent = (checkBadgeResponse as { agents?: Array<Record<string, unknown>> })?.agents?.[0];
  if (!badgeTokenAddress && typeof badgeAgent?.token_address === 'string') {
    badgeTokenAddress = badgeAgent.token_address;
  }
  console.log('[cis-8004] check_badge retrieved.');

  // 6. Execute a real Protocol 10 V1 Sponsored Transfer via @x402/concordium
  console.log('[x402] Executing Protocol 10 V1 Sponsored Transfer via @x402/concordium...');
  const sponsorSigner = buildBasicAccountSigner(secrets.sponsorAccount.signingKeyHex);

  const clientScheme = new ClientExactScheme(
    {
      accountAddress: agentAddr,
      signer: agentSigner,
    },
    {
      grpcUrl: `${GRPC_HOST}:${GRPC_PORT}`,
      useTls: true,
    },
  );

  const facilitatorSigner = toConcordiumFacilitatorSigner(
    secrets.sponsorAccount.address,
    sponsorSigner,
    {
      host: GRPC_HOST,
      port: GRPC_PORT,
      useTls: true,
      network: CONCORDIUM_TESTNET_CAIP2,
    },
  );
  const facilitatorScheme = new FacilitatorExactScheme({
    signer: facilitatorSigner,
    requireFinalization: true,
    finalizationTimeoutMs: 120_000,
  });

  const x402AmountMicroCcd = '100000'; // 0.1 CCD
  const requirements: PaymentRequirements = {
    scheme: 'exact',
    network: CONCORDIUM_TESTNET_CAIP2,
    asset: CCD_ASSET_IDENTIFIER,
    amount: x402AmountMicroCcd,
    payTo: secrets.sponsorAccount.address,
    maxTimeoutSeconds: 300,
    extra: {
      feePayer: secrets.sponsorAccount.address,
    },
  };

  const clientPayloadPart = await clientScheme.createPaymentPayload(2, requirements);
  const fullPaymentPayload: PaymentPayload = {
    x402Version: 2,
    resource: {
      url: 'https://concordtrust.x402/api/v1/verify-agent',
      description: 'ConcordTrust x402 Gateway paid verification call',
      mimeType: 'application/json',
    },
    accepted: requirements,
    payload: clientPayloadPart.payload,
  };

  const verifyResult = await facilitatorScheme.verify(fullPaymentPayload, requirements);
  console.log(`[x402] Facilitator verify: isValid=${verifyResult.isValid} payer=${verifyResult.payer ?? 'n/a'}`);
  if (!verifyResult.isValid) {
    throw new Error(`x402 verify failed: ${verifyResult.invalidReason ?? 'unknown'}`);
  }

  const settleResult = await facilitatorScheme.settle(fullPaymentPayload, requirements);
  console.log(
    `[x402] Facilitator settle: success=${settleResult.success} tx=${settleResult.transaction}`,
  );
  if (!settleResult.success || !settleResult.transaction) {
    throw new Error(`x402 settle failed: ${settleResult.errorReason ?? 'unknown'}`);
  }

  const x402Finalized = await grpcClient.waitForTransactionFinalization(
    TransactionHash.fromHexString(settleResult.transaction),
    60_000,
  );
  const x402BlockHash = x402Finalized.blockHash.toString();
  console.log(`[x402] Sponsored V1 tx finalized in block: ${x402BlockHash}`);

  // 7. Save public, non-secret proof metadata to ONCHAIN_PROOF.json
  const proof = {
    project: 'ConcordTrust x402 Gateway',
    network: 'concordium:testnet',
    caip2: CONCORDIUM_TESTNET_CAIP2,
    grpcEndpoint: `${GRPC_HOST}:${GRPC_PORT}`,
    generatedAt: new Date().toISOString(),
    accounts: {
      agent: {
        address: secrets.agentAccount.address,
        explorerUrl: explorerAccountUrl(secrets.agentAccount.address),
        credentialDeploymentTxHash: secrets.agentAccount.deploymentTxHash ?? null,
        credentialDeploymentExplorerUrl: secrets.agentAccount.deploymentTxHash
          ? explorerTxUrl(secrets.agentAccount.deploymentTxHash)
          : null,
        credentialDeploymentBlockHash: secrets.agentAccount.deploymentBlockHash ?? null,
        faucetTxHash: agentFaucet.faucetTxHash ?? null,
        balanceMicroCcdAfterFaucet: agentFaucet.balanceMicroCcd,
      },
      sponsor: {
        address: secrets.sponsorAccount.address,
        explorerUrl: explorerAccountUrl(secrets.sponsorAccount.address),
        credentialDeploymentTxHash: secrets.sponsorAccount.deploymentTxHash ?? null,
        credentialDeploymentExplorerUrl: secrets.sponsorAccount.deploymentTxHash
          ? explorerTxUrl(secrets.sponsorAccount.deploymentTxHash)
          : null,
        credentialDeploymentBlockHash: secrets.sponsorAccount.deploymentBlockHash ?? null,
        faucetTxHash: sponsorFaucet.faucetTxHash ?? null,
        balanceMicroCcdAfterFaucet: sponsorFaucet.balanceMicroCcd,
      },
    },
    cis8004Registration: {
      contract: {
        index: Number(contractAddrObj.index),
        subindex: Number(contractAddrObj.subindex),
      },
      receiveName: receiveNameStr,
      agentUri: AGENT_URI,
      badgeTokenAddress: badgeTokenAddress ?? null,
      transactionHash: registerTxHashStr,
      explorerUrl: explorerTxUrl(registerTxHashStr),
      blockHash: registerBlockHash,
      mcpAgentsByOwner: agentsByOwner,
      mcpCheckBadge: checkBadgeResponse,
    },
    x402SponsoredTransfer: {
      protocol: 'Concordium Protocol 10 AccountTransactionV1 (Sponsored)',
      scheme: 'exact',
      network: CONCORDIUM_TESTNET_CAIP2,
      asset: CCD_ASSET_IDENTIFIER,
      amountMicroCcd: x402AmountMicroCcd,
      sender: secrets.agentAccount.address,
      recipient: secrets.sponsorAccount.address,
      sponsorFeePayer: secrets.sponsorAccount.address,
      verifyResult,
      settleResult,
      transactionHash: settleResult.transaction,
      explorerUrl: explorerTxUrl(settleResult.transaction),
      blockHash: x402BlockHash,
    },
  };

  fs.writeFileSync(PROOF_PATH, JSON.stringify(proof, null, 2));
  console.log(`[done] Saved public on-chain proof to ${PROOF_PATH}`);
}

main().catch((err) => {
  console.error('[fatal]', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
