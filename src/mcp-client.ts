export type ConcordiumNetwork = "devnet" | "testnet" | "mainnet";

export const DEFAULT_MCP_URL = "https://agent-registry-mcp.concordium.com/mcp";
export const DEFAULT_INDEXER_URL = "https://agent-registry-indexer.concordium.com";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: number | string;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse<T = unknown> {
  jsonrpc: "2.0";
  id: number | string | null;
  result?: T;
  error?: JsonRpcError;
}

export interface McpToolContent {
  type: string;
  text?: string;
}

export interface McpToolCallResult {
  content: McpToolContent[];
  isError?: boolean;
  structuredContent?: unknown;
}

export interface NetworkStatusResult {
  network: ConcordiumNetwork;
  node_url: string;
  latest_block_height: number;
  latest_block_hash: string;
  indexer_url?: string;
}

export interface BadgeOnChainInfo {
  owner_account?: string;
  status?: string;
  agent_uri?: string | null;
  metadata_hash_hex?: string | null;
  [key: string]: unknown;
}

export interface BadgeChecksInfo {
  on_chain_agent_found?: boolean;
  status_active?: boolean;
  has_agent_uri?: boolean;
  card_fetched?: boolean;
  hash_matches_on_chain?: boolean;
  [key: string]: unknown;
}

export interface BadgeAgentEntry {
  token_id?: string | number;
  token_address?: string;
  owner?: string;
  status?: string;
  is_active?: boolean;
  badge_valid?: boolean;
  agent_uri?: string | null;
  metadata_hash?: string | null;
  metadata_hash_hex?: string | null;
  card_hash_match?: boolean | null;
  valid?: boolean;
  on_chain?: BadgeOnChainInfo;
  checks?: BadgeChecksInfo;
  external_reference?: {
    kind?: string;
    namespace?: string;
    identifier?: string;
    contract_address?: string;
    key?: Record<string, unknown>;
  } | null;
  [key: string]: unknown;
}

export interface CheckBadgeResult {
  network: ConcordiumNetwork;
  account?: string;
  token_address?: string;
  agent_count?: number;
  summary?: {
    valid: number;
    invalid: number;
  };
  is_active?: boolean;
  status?: string;
  valid?: boolean;
  badge_valid?: boolean;
  metadata_hash?: string | null;
  metadata_hash_hex?: string | null;
  card_hash_match?: boolean | null;
  on_chain?: BadgeOnChainInfo;
  checks?: BadgeChecksInfo;
  external_reference?: BadgeAgentEntry["external_reference"];
  agents?: BadgeAgentEntry[];
  expected?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface AgentsByOwnerResult {
  network: ConcordiumNetwork;
  owner_account: string;
  count?: number;
  agents: BadgeAgentEntry[];
  [key: string]: unknown;
}

export interface BuildAgentCardParams {
  network: ConcordiumNetwork;
  name: string;
  description: string;
  agent_uri: string;
  owner_account: string;
  agent_wallet?: string | null;
  token_id?: number | string | null;
  version?: string;
  skills?: Array<{
    id: string;
    name: string;
    description: string;
    tags?: string[];
  }>;
  provider?: {
    organization: string;
    url?: string;
  } | null;
  documentation_url?: string | null;
  external_reference?: {
    kind: "Cis8";
    namespace: string;
    identifier: string;
  } | null;
  services?: Record<string, string> | null;
}

export interface BuildAgentCardResult {
  network: ConcordiumNetwork;
  agent_card_json: string;
  metadata_hash_hex: string;
  token_address: string | null;
  agent_uri: string;
  owner_account: string;
  notes?: string[];
}

export interface BuildRegisterParams {
  network: ConcordiumNetwork;
  sender: string;
  agent_uri?: string | null;
  metadata_hash_hex?: string | null;
  external_reference?: Record<string, unknown> | null;
  initial_metadata?: Array<{ key: string; value: string }> | null;
}

export interface BuildCis8CanonicalBytesParams {
  network: ConcordiumNetwork;
  concordium_account: string;
  external_namespace: string;
  external_key_namespace: string;
  external_key_type: string;
  external_public_key_hex: string;
  proof_scheme:
    | "ethereum-personal-sign"
    | "solana-ed25519"
    | "cosmos-secp256k1"
    | "fetch-ai-ed25519";
}

export interface BuildCis8RegisterParams {
  network: ConcordiumNetwork;
  sender: string;
  external_key: {
    namespace: string;
    key_type: string;
    public_key_hex: string;
  };
  proof: {
    scheme: string;
    signature_hex: string;
  };
  metadata?: Array<{ key: string; value: string }> | null;
}

export interface IndexerNetworkInfo {
  sync_height: number;
  chain_height: number;
  chain_block_hash: string;
  lag_blocks: number;
  last_synced_at: string;
  agents: number;
  agent_events: number;
}

export interface IndexerStatusResult {
  version: string;
  default_network: ConcordiumNetwork;
  networks: Record<ConcordiumNetwork, IndexerNetworkInfo>;
}

export interface McpClientOptions {
  endpoint?: string;
  indexerUrl?: string;
  defaultNetwork?: ConcordiumNetwork;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export class McpRpcError extends Error {
  readonly code: number;
  readonly data?: unknown;

  constructor(message: string, code = -32000, data?: unknown) {
    super(message);
    this.name = "McpRpcError";
    this.code = code;
    this.data = data;
  }
}

/**
 * JSON-RPC 2.0 client for Concordium's Hosted Agent Registry MCP Server.
 */
export class ConcordiumAgentMcpClient {
  readonly endpoint: string;
  readonly indexerUrl: string;
  readonly defaultNetwork: ConcordiumNetwork;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private nextId = 1;

  constructor(options: McpClientOptions = {}) {
    this.endpoint = options.endpoint ?? DEFAULT_MCP_URL;
    this.indexerUrl = options.indexerUrl ?? DEFAULT_INDEXER_URL;
    this.defaultNetwork = options.defaultNetwork ?? "testnet";
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = options.timeoutMs ?? 15_000;
  }

  private async rpc<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    const payload: JsonRpcRequest = {
      jsonrpc: "2.0",
      id,
      method,
      params,
    };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(this.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      if (!response.ok) {
        const bodyText = await response.text().catch(() => "");
        throw new McpRpcError(
          `MCP HTTP ${response.status}: ${bodyText || response.statusText}`,
          response.status,
        );
      }

      const contentType = response.headers.get("content-type") ?? "";
      const rawText = await response.text();
      const parsed = this.parseRpcEnvelope<T>(rawText, contentType);

      if (parsed.error) {
        throw new McpRpcError(
          parsed.error.message,
          parsed.error.code,
          parsed.error.data,
        );
      }

      if (parsed.result === undefined) {
        throw new McpRpcError("MCP JSON-RPC response missing result field");
      }

      return parsed.result;
    } finally {
      clearTimeout(timer);
    }
  }

  private parseRpcEnvelope<T>(rawText: string, contentType: string): JsonRpcResponse<T> {
    if (contentType.includes("text/event-stream")) {
      const dataLines = rawText
        .split(/\r?\n/)
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trim())
        .filter(Boolean);
      const lastData = dataLines[dataLines.length - 1];
      if (!lastData) {
        throw new McpRpcError("Empty SSE payload from MCP server");
      }
      return JSON.parse(lastData) as JsonRpcResponse<T>;
    }
    return JSON.parse(rawText) as JsonRpcResponse<T>;
  }

  async listTools(): Promise<{ tools: Array<{ name: string; description?: string }> }> {
    return this.rpc("tools/list", {});
  }

  async callTool<T = Record<string, unknown>>(
    name: string,
    args: Record<string, unknown> = {},
  ): Promise<T> {
    const result = await this.rpc<McpToolCallResult>("tools/call", {
      name,
      arguments: args,
    });

    if (result.isError) {
      const errText = result.content?.[0]?.text ?? `MCP tool '${name}' failed`;
      throw new McpRpcError(errText, -32001, result);
    }

    if (result.structuredContent !== undefined) {
      return result.structuredContent as T;
    }

    const textBlock = result.content?.find((item) => typeof item.text === "string")?.text;
    if (!textBlock) {
      return {} as T;
    }

    try {
      return JSON.parse(textBlock) as T;
    } catch {
      return { raw: textBlock } as unknown as T;
    }
  }

  async networkStatus(network: ConcordiumNetwork = this.defaultNetwork): Promise<NetworkStatusResult> {
    return this.callTool<NetworkStatusResult>("network_status", { network });
  }

  async checkBadge(
    id: string,
    network: ConcordiumNetwork = this.defaultNetwork,
  ): Promise<CheckBadgeResult> {
    return this.callTool<CheckBadgeResult>("check_badge", { id, network });
  }

  async agentsByOwner(
    ownerAccount: string,
    options: { limit?: number; network?: ConcordiumNetwork } = {},
  ): Promise<AgentsByOwnerResult> {
    return this.callTool<AgentsByOwnerResult>("agents_by_owner", {
      owner_account: ownerAccount,
      limit: options.limit ?? 100,
      network: options.network ?? this.defaultNetwork,
    });
  }

  async buildAgentCard(params: BuildAgentCardParams): Promise<BuildAgentCardResult> {
    return this.callTool<BuildAgentCardResult>(
      "build_agent_card",
      params as unknown as Record<string, unknown>,
    );
  }

  async buildRegister(params: BuildRegisterParams): Promise<Record<string, unknown>> {
    return this.callTool<Record<string, unknown>>(
      "build_register",
      params as unknown as Record<string, unknown>,
    );
  }

  async buildCis8CanonicalBytes(
    params: BuildCis8CanonicalBytesParams,
  ): Promise<Record<string, unknown>> {
    return this.callTool<Record<string, unknown>>(
      "build_cis8_canonical_bytes",
      params as unknown as Record<string, unknown>,
    );
  }

  async buildCis8Register(params: BuildCis8RegisterParams): Promise<Record<string, unknown>> {
    return this.callTool<Record<string, unknown>>(
      "build_cis8_register",
      params as unknown as Record<string, unknown>,
    );
  }

  async getIndexerStatus(): Promise<IndexerStatusResult> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(`${this.indexerUrl.replace(/\/$/, "")}/status`, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new McpRpcError(`Indexer HTTP ${response.status}`, response.status);
      }
      return (await response.json()) as IndexerStatusResult;
    } finally {
      clearTimeout(timer);
    }
  }
}
