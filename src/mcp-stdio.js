import { pathToFileURL } from "node:url";
import {
  BASE_MAINNET_CAIP2,
  BASE_USDC_ADDRESS,
  CELO_MAINNET_CAIP2,
  CELO_USDC_ADDRESS,
  loadConfig,
} from "./config.js";
import { synthesizeJson } from "./gemini.js";
import { analyzeSolidity } from "./analyzers/solidity.js";
import { analyzeTokenRisk } from "./analyzers/token.js";
import { buildStoryboardPlan } from "./analyzers/storyboard.js";

export const STDIO_SERVER_NAME = "novacraft-x402-api";
export const STDIO_SERVER_VERSION = "1.0.0";
export const PRODUCTION_SERVICE_ORIGIN =
  "https://novacraft-x402-api-981337528602.us-central1.run.app";

export const STDIO_INSTRUCTIONS =
  "NovaCraft x402 API & MCP bridge for dual-network Base Mainnet (eip155:8453) and Celo Mainnet (eip155:42220) USDC pay-per-call AI security triage, live DEX/GoPlus token risk briefs, and 4-scene Google Flow (Veo 3) launch storyboards. Call x402_service_catalog or read x402://discovery/well-known-manifest first to inspect live Base + Celo USDC settlement rails, facilitator endpoints, and deterministic analyzers.";

const TOOL_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

export const STDIO_MCP_TOOLS = [
  {
    name: "x402_service_catalog",
    description:
      "Inspect the NovaCraft x402 v2 service catalog, Base Mainnet (eip155:8453) and Celo Mainnet (eip155:42220) USDC pricing, facilitator URLs, and payout recipient metadata.",
    annotations: {
      title: "NovaCraft x402 Dual-Network Service Catalog",
      ...TOOL_ANNOTATIONS,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        networkFilter: {
          type: "string",
          enum: ["all", "eip155:8453", "eip155:42220"],
          description:
            "Optional CAIP-2 network filter for Base Mainnet (eip155:8453), Celo Mainnet (eip155:42220), or all supported networks.",
        },
      },
    },
  },
  {
    name: "solidity_triage",
    description:
      "Run deterministic + Vertex AI Gemini Solidity smart contract static security triage ($0.05 USDC on Base or Celo) detecting reentrancy, tx.origin auth, delegatecall, stale Chainlink oracles, and unchecked calls.",
    annotations: {
      title: "Solidity Smart Contract Static & AI Security Triage",
      ...TOOL_ANNOTATIONS,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["sourceCode"],
      properties: {
        contractName: {
          type: "string",
          description:
            "Optional Solidity contract identifier to label findings in the security triage report (e.g., VaultSample).",
        },
        sourceCode: {
          type: "string",
          minLength: 10,
          description:
            "Solidity smart contract source code string (minimum 10 characters) to audit for EVM vulnerability patterns.",
        },
      },
    },
  },
  {
    name: "token_risk_brief",
    description:
      "Generate a live Base, Celo, EVM, or Solana token DEX liquidity, GoPlus honeypot, trading tax, and holder concentration risk brief ($0.02 USDC on Base or Celo) with deterministic risk scoring.",
    annotations: {
      title: "Live Multi-Chain Token Liquidity & Honeypot Risk Brief",
      ...TOOL_ANNOTATIONS,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["address"],
      properties: {
        chain: {
          type: "string",
          description:
            "Target chain slug supported by DexScreener and GoPlus (base, celo, ethereum, arbitrum, optimism, polygon, bsc, avalanche, solana).",
        },
        address: {
          type: "string",
          description:
            "0x-prefixed 40-hex EVM token contract address or Base58 Solana mint address to evaluate.",
        },
      },
    },
  },
  {
    name: "video_storyboard",
    description:
      "Build a structured 4-scene Google Flow (Veo 3) and MiniMax-H3 Web3 product launch video storyboard with camera framing, visual prompts, and a Flow Music score ($0.03 USDC on Base or Celo).",
    annotations: {
      title: "4-Scene Google Flow (Veo 3) Launch Video Storyboard Builder",
      ...TOOL_ANNOTATIONS,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["productName", "tagline"],
      properties: {
        productName: {
          type: "string",
          description:
            "Product or protocol name featured in the 4-scene launch storyboard (minimum 2 characters).",
        },
        tagline: {
          type: "string",
          description: "Concise one-line value proposition or launch hook (minimum 5 characters).",
        },
        features: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of key product features to highlight across scenes 2 and 3.",
        },
        targetAudience: {
          type: "string",
          description: "Optional target audience persona for visual and narrative framing.",
        },
        durationSeconds: {
          type: "number",
          description:
            "Optional total video duration in seconds clamped between 24 and 60 (defaults to 32).",
        },
        platform: {
          type: "string",
          description:
            "Optional target video generation platform or distribution channel (e.g., Google Flow Veo 3).",
        },
      },
    },
  },
];

export const STDIO_PROMPTS = [
  {
    name: "solidity-predeploy-security-triage",
    description:
      "Audit Solidity contract source code for reentrancy, tx.origin authorization, delegatecall exposure, stale Chainlink oracles, and unchecked calls.",
    arguments: [
      {
        name: "contractName",
        description: "Name of the Solidity contract under review.",
        required: false,
      },
      {
        name: "sourceCode",
        description: "Raw Solidity source code to audit.",
        required: true,
      },
    ],
  },
  {
    name: "dual-network-token-due-diligence",
    description:
      "Evaluate an on-chain Base, Celo, EVM, or Solana token for DEX pool depth, FDV/liquidity ratio, honeypot traps, and holder concentration.",
    arguments: [
      {
        name: "chain",
        description: "Chain slug such as base, celo, ethereum, or solana.",
        required: false,
      },
      {
        name: "address",
        description: "Token contract or mint address.",
        required: true,
      },
    ],
  },
  {
    name: "veo3-web3-launch-storyboard",
    description:
      "Draft a 4-scene Google Flow (Veo 3) product launch storyboard and Flow Music score for a Web3 or fintech launch.",
    arguments: [
      {
        name: "productName",
        description: "Name of the product or protocol.",
        required: true,
      },
      {
        name: "tagline",
        description: "Core one-line value proposition.",
        required: true,
      },
    ],
  },
];

export function buildWellKnownX402Spec(configOverrides = {}) {
  const config = loadConfig(configOverrides);
  const origin = config.serviceBaseUrl || PRODUCTION_SERVICE_ORIGIN;
  const configuredNetworks =
    Array.isArray(config.networks) && config.networks.length > 0
      ? config.networks
      : [config.network];

  const networkMetadata = {
    [BASE_MAINNET_CAIP2]: {
      name: "Base Mainnet",
      asset: BASE_USDC_ADDRESS,
      symbol: "USDC",
      decimals: 6,
      assetTransferMethod: "eip3009",
      extra: { name: "USD Coin", version: "2" },
      facilitator: config.facilitatorUrl,
    },
    [CELO_MAINNET_CAIP2]: {
      name: "Celo Mainnet",
      asset: CELO_USDC_ADDRESS,
      symbol: "USDC",
      decimals: 6,
      assetTransferMethod: "eip3009",
      extra: { name: "USDC", version: "2" },
      facilitator: config.celoFacilitatorUrl,
    },
  };

  const facilitators = {};
  const supportedNetworks = configuredNetworks.map((network) => {
    const meta = networkMetadata[network];
    const facilitator =
      meta?.facilitator ??
      (network === config.celoNetwork ? config.celoFacilitatorUrl : config.facilitatorUrl);
    facilitators[network] = facilitator;
    return {
      network,
      name: meta?.name ?? network,
      scheme: "exact",
      asset: meta?.asset ?? "",
      symbol: meta?.symbol ?? "USDC",
      decimals: meta?.decimals ?? 6,
      assetTransferMethod: meta?.assetTransferMethod ?? "eip3009",
      payTo: config.payTo,
      facilitator,
    };
  });

  const endpointsCatalog = [
    {
      toolName: "solidity_triage",
      method: "POST",
      path: "/api/v1/solidity-triage",
      mcpPath: "/mcp/solidity_triage",
      priceUsd: "$0.05",
      amountAtomic: "50000",
      network: config.network,
      networks: configuredNetworks,
      description: "Solidity vulnerability triage & remediation plan",
    },
    {
      toolName: "token_risk_brief",
      method: "POST",
      path: "/api/v1/token-risk-brief",
      mcpPath: "/mcp/token_risk_brief",
      priceUsd: "$0.02",
      amountAtomic: "20000",
      network: config.network,
      networks: configuredNetworks,
      description: "DEX liquidity + GoPlus honeypot/tax token risk brief",
    },
    {
      toolName: "video_storyboard",
      method: "POST",
      path: "/api/v1/video-storyboard",
      mcpPath: "/mcp/video_storyboard",
      priceUsd: "$0.03",
      amountAtomic: "30000",
      network: config.network,
      networks: configuredNetworks,
      description: "4-scene Veo 3 / Flow launch video storyboard & music prompt",
    },
  ];

  return {
    x402Version: 2,
    service: "NovaCraft x402 API",
    payTo: config.payTo,
    network: config.network,
    networks: configuredNetworks,
    facilitator: config.facilitatorUrl,
    facilitators,
    supportedNetworks,
    mcpEndpoint: `${origin}/mcp`,
    wellKnownUrl: `${origin}/.well-known/x402`,
    resources: endpointsCatalog.map((ep) => ({
      ...ep,
      url: `${origin}${ep.path}`,
      accepts: configuredNetworks.map((network) => {
        const meta = networkMetadata[network];
        return {
          scheme: "exact",
          network,
          amount: ep.amountAtomic,
          asset: meta?.asset ?? "",
          payTo: config.payTo,
          maxTimeoutSeconds: 300,
          extra: meta ? { ...meta.extra } : {},
        };
      }),
    })),
  };
}

export const STDIO_RESOURCES = [
  {
    uri: "x402://discovery/well-known-manifest",
    name: "NovaCraft .well-known/x402 Dual-Network Discovery Spec",
    description:
      "Canonical x402 v2 JSON service manifest advertising Base Mainnet (eip155:8453) and Celo Mainnet (eip155:42220) USDC exact eip3009 payment requirements, facilitators, and endpoints.",
    mimeType: "application/json",
  },
  {
    uri: "x402://pricing/dual-network-usdc",
    name: "Base & Celo Mainnet USDC x402 Pricing & Settlement Reference",
    description:
      "Markdown reference table of per-tool atomic USDC pricing, EIP-3009 transfer assets, facilitator endpoints, and HTTP 402 PAYMENT-SIGNATURE headers.",
    mimeType: "text/markdown",
  },
];

function buildPricingMarkdown(spec) {
  return [
    "# NovaCraft x402 Dual-Network USDC Pricing & Settlement Reference",
    "",
    `- **Protocol**: x402 v2 (\`exact\` scheme via EIP-3009 \`transferWithAuthorization\`)`,
    `- **Payout Recipient (\`payTo\`)**: \`${spec.payTo}\``,
    `- **Remote Streamable HTTP MCP**: \`${spec.mcpEndpoint}\``,
    `- **Discovery Spec**: \`${spec.wellKnownUrl}\` (\`/.well-known/x402\` & \`/.well-known/x402.json\`)`,
    "",
    "## Supported Settlement Networks",
    "",
    "| Network | CAIP-2 | USDC Asset | Decimals | Facilitator |",
    "| :--- | :--- | :--- | :--- | :--- |",
    `| Base Mainnet | \`${BASE_MAINNET_CAIP2}\` | \`${BASE_USDC_ADDRESS}\` | 6 | \`${spec.facilitators[BASE_MAINNET_CAIP2] || spec.facilitator}\` |`,
    `| Celo Mainnet | \`${CELO_MAINNET_CAIP2}\` | \`${CELO_USDC_ADDRESS}\` | 6 | \`${spec.facilitators[CELO_MAINNET_CAIP2] || "https://api.x402.celo.org"}\` |`,
    "",
    "## Tool & Endpoint Pricing",
    "",
    "| MCP Tool | HTTP Route | Price (USDC) | Atomic Units (6 decimals) |",
    "| :--- | :--- | :--- | :--- |",
    "| `x402_service_catalog` | `GET /.well-known/x402` | Free (`$0.00`) | `0` |",
    "| `solidity_triage` | `POST /api/v1/solidity-triage` | `$0.05` | `50000` |",
    "| `token_risk_brief` | `POST /api/v1/token-risk-brief` | `$0.02` | `20000` |",
    "| `video_storyboard` | `POST /api/v1/video-storyboard` | `$0.03` | `30000` |",
  ].join("\n");
}

export async function executeStdioTool(toolName, rawArgs = {}, options = {}) {
  const args = rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs) ? rawArgs : {};
  const config = loadConfig(options.config || {});

  if (toolName === "x402_service_catalog") {
    const spec = buildWellKnownX402Spec(options.config || {});
    const filter = args.networkFilter || "all";
    if (filter === "all") {
      return { ok: true, mode: "stdio_inspection_bridge", catalog: spec };
    }
    return {
      ok: true,
      mode: "stdio_inspection_bridge",
      catalog: {
        ...spec,
        supportedNetworks: spec.supportedNetworks.filter((n) => n.network === filter),
        resources: spec.resources.map((r) => ({
          ...r,
          accepts: r.accepts.filter((a) => a.network === filter),
        })),
      },
    };
  }

  if (toolName === "solidity_triage") {
    const staticAnalysis = analyzeSolidity(args.sourceCode, args.contractName);
    const fallbackSummary = {
      executiveSummary:
        staticAnalysis.findingCount === 0
          ? `No critical or high patterns matched in ${staticAnalysis.contractName}; perform manual business-logic and invariant review.`
          : `Detected ${staticAnalysis.findingCount} pattern finding(s) in ${staticAnalysis.contractName} (risk tier: ${staticAnalysis.riskTier}). Prioritize fixing critical/high items first.`,
      priorityOrder: staticAnalysis.findings
        .slice(0, 5)
        .map((f) => `${f.id} (L${f.line}): ${f.title}`),
    };
    const ai = await synthesizeJson({
      useVertexAi: config.useVertexAi,
      vertexProjectId: config.vertexProjectId,
      vertexLocation: config.vertexLocation,
      apiKey: config.geminiApiKey,
      model: config.geminiModel,
      systemInstruction:
        "You are a senior EVM smart-contract auditor. Return strict JSON with keys executiveSummary (string) and priorityOrder (array of short actionable strings).",
      prompt: `Contract: ${staticAnalysis.contractName}\nStatic findings:\n${JSON.stringify(
        staticAnalysis.findings
      )}\nSource snippet:\n${String(args.sourceCode).slice(0, 3000)}`,
      fallback: fallbackSummary,
    });
    return {
      ok: true,
      analysis: staticAnalysis,
      synthesis: ai.data,
      gemini: { enabled: ai.enabled, model: ai.model, note: ai.note },
    };
  }

  if (toolName === "token_risk_brief") {
    const analysis = await analyzeTokenRisk({
      chain: args.chain || "base",
      address: args.address,
      fetchImpl: options.fetchImpl || fetch,
    });
    const fallbackSummary = {
      brief: `Token ${analysis.token.symbol || analysis.address} on ${analysis.chain} scored ${analysis.riskScore}/100 (${analysis.verdict}) across ${analysis.market.poolCount} pool(s).`,
      watchouts: analysis.flags.map((f) => `[${f.severity.toUpperCase()}] ${f.detail}`),
    };
    const ai = await synthesizeJson({
      useVertexAi: config.useVertexAi,
      vertexProjectId: config.vertexProjectId,
      vertexLocation: config.vertexLocation,
      apiKey: config.geminiApiKey,
      model: config.geminiModel,
      systemInstruction:
        "You are a DeFi quantitative risk analyst. Return strict JSON with keys brief (concise 2-sentence assessment) and watchouts (array of strings). Never invent numbers not present in telemetry.",
      prompt: `Telemetry:\n${JSON.stringify(analysis)}`,
      fallback: fallbackSummary,
    });
    return {
      ok: true,
      analysis,
      synthesis: ai.data,
      gemini: { enabled: ai.enabled, model: ai.model, note: ai.note },
    };
  }

  if (toolName === "video_storyboard") {
    const plan = buildStoryboardPlan(args);
    const ai = await synthesizeJson({
      useVertexAi: config.useVertexAi,
      vertexProjectId: config.vertexProjectId,
      vertexLocation: config.vertexLocation,
      apiKey: config.geminiApiKey,
      model: config.geminiModel,
      systemInstruction:
        "You are a Web3 product launch creative director. Polish the 4 Veo 3 visual prompts while preserving JSON schema { hookAngle, voiceoverScript, flowMusicPrompt, scenes }.",
      prompt: `Refine this storyboard blueprint:\n${JSON.stringify(plan)}`,
      fallback: {
        hookAngle: `${plan.productName}: ${plan.tagline}`,
        voiceoverScript: plan.scenes.map((s) => s.caption),
        flowMusicPrompt: plan.flowMusicPrompt,
        scenes: plan.scenes,
      },
    });
    return {
      ok: true,
      storyboard: { ...plan, ...ai.data },
      gemini: { enabled: ai.enabled, model: ai.model, note: ai.note },
    };
  }

  const err = new Error(`Unknown tool: ${String(toolName)}`);
  err.rpcCode = -32602;
  throw err;
}

function buildPromptText(promptName, args = {}) {
  if (promptName === "solidity-predeploy-security-triage") {
    const name = args.contractName || "VaultSample";
    const src =
      args.sourceCode ||
      "pragma solidity ^0.8.20;\ncontract VaultSample {\n  mapping(address => uint256) public balances;\n}";
    return `Call solidity_triage with contractName="${name}" on the following Solidity source code, then summarize all critical/high findings and Checks-Effects-Interactions fixes:\n\n\`\`\`solidity\n${src}\n\`\`\``;
  }
  if (promptName === "dual-network-token-due-diligence") {
    const chain = args.chain || "base";
    const address = args.address || BASE_USDC_ADDRESS;
    return `First read x402://pricing/dual-network-usdc, then call token_risk_brief for chain="${chain}" and address="${address}" to evaluate pool liquidity, honeypot flags, trading taxes, and holder concentration.`;
  }
  const productName = args.productName || "CrossTape Desk";
  const tagline = args.tagline || "One-person on-chain finance desk";
  return `Call video_storyboard for productName="${productName}" and tagline="${tagline}" to produce a 4-scene Google Flow (Veo 3) launch video storyboard and Flow Music score.`;
}

export function createStdioRpcHandler(options = {}) {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== "object" || typeof msg.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: msg?.id ?? null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }

    const { id, method, params } = msg;

    if (id === undefined || id === null) {
      return null;
    }

    try {
      if (method === "initialize") {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: params?.protocolVersion || "2025-06-18",
            capabilities: {
              tools: {},
              prompts: {},
              resources: {},
            },
            serverInfo: {
              name: STDIO_SERVER_NAME,
              version: STDIO_SERVER_VERSION,
            },
            instructions: STDIO_INSTRUCTIONS,
          },
        };
      }

      if (method === "ping" || method === "logging/setLevel") {
        return { jsonrpc: "2.0", id, result: {} };
      }

      if (method === "tools/list") {
        return {
          jsonrpc: "2.0",
          id,
          result: { tools: STDIO_MCP_TOOLS },
        };
      }

      if (method === "prompts/list") {
        return {
          jsonrpc: "2.0",
          id,
          result: { prompts: STDIO_PROMPTS },
        };
      }

      if (method === "prompts/get") {
        const promptName = params?.name;
        const found = STDIO_PROMPTS.find((p) => p.name === promptName);
        if (!found) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: `Unknown prompt: ${String(promptName)}` },
          };
        }
        return {
          jsonrpc: "2.0",
          id,
          result: {
            description: found.description,
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: buildPromptText(promptName, params?.arguments || {}),
                },
              },
            ],
          },
        };
      }

      if (method === "resources/list") {
        return {
          jsonrpc: "2.0",
          id,
          result: { resources: STDIO_RESOURCES },
        };
      }

      if (method === "resources/templates/list") {
        return {
          jsonrpc: "2.0",
          id,
          result: { resourceTemplates: [] },
        };
      }

      if (method === "resources/read") {
        const uri = params?.uri;
        const meta = STDIO_RESOURCES.find((r) => r.uri === uri);
        if (!meta) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: `Unknown resource URI: ${String(uri)}` },
          };
        }
        const spec = buildWellKnownX402Spec(options.config || {});
        const text =
          uri === "x402://discovery/well-known-manifest"
            ? JSON.stringify(spec, null, 2)
            : buildPricingMarkdown(spec);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [{ uri: meta.uri, mimeType: meta.mimeType, text }],
          },
        };
      }

      if (method === "tools/call") {
        const toolName = params?.name;
        const toolMeta = STDIO_MCP_TOOLS.find((t) => t.name === toolName);
        if (!toolMeta) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: `Unknown tool: ${String(toolName)}` },
          };
        }
        const output = await executeStdioTool(toolName, params?.arguments || {}, options);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
            structuredContent: output,
          },
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: err?.rpcCode || -32602,
          message: err?.message || String(err),
        },
      };
    }
  };
}

export function startStdioServer(stdin = process.stdin, stdout = process.stdout, options = {}) {
  const handle = createStdioRpcHandler(options);
  let buffer = Buffer.alloc(0);
  let processing = false;
  let stdinEnded = false;

  async function processBuffer() {
    if (processing) return;
    processing = true;
    try {
      while (buffer.length > 0) {
        let trimIdx = 0;
        while (
          trimIdx < buffer.length &&
          (buffer[trimIdx] === 13 ||
            buffer[trimIdx] === 10 ||
            buffer[trimIdx] === 32 ||
            buffer[trimIdx] === 9)
        ) {
          trimIdx += 1;
        }
        if (trimIdx > 0) {
          buffer = buffer.subarray(trimIdx);
          if (buffer.length === 0) break;
        }

        const headStr = buffer.subarray(0, Math.min(buffer.length, 64)).toString("utf8");
        if (/^Content-Length:/i.test(headStr)) {
          let sepIdx = buffer.indexOf("\r\n\r\n");
          let sepLen = 4;
          if (sepIdx === -1) {
            sepIdx = buffer.indexOf("\n\n");
            sepLen = 2;
          }
          if (sepIdx === -1) return;
          const headerText = buffer.subarray(0, sepIdx).toString("utf8");
          const m = headerText.match(/Content-Length:\s*(\d+)/i);
          if (!m) {
            buffer = Buffer.alloc(0);
            return;
          }
          const len = Number(m[1]);
          const bodyStart = sepIdx + sepLen;
          if (buffer.length < bodyStart + len) return;
          const bodyBuf = buffer.subarray(bodyStart, bodyStart + len);
          buffer = buffer.subarray(bodyStart + len);
          let msg;
          try {
            msg = JSON.parse(bodyBuf.toString("utf8"));
          } catch {
            const parseErr = Buffer.from(
              JSON.stringify({
                jsonrpc: "2.0",
                id: null,
                error: { code: -32700, message: "Parse error" },
              }),
              "utf8"
            );
            stdout.write(`Content-Length: ${parseErr.length}\r\n\r\n`);
            stdout.write(parseErr);
            continue;
          }
          const reply = await handle(msg);
          if (reply) {
            const payload = Buffer.from(JSON.stringify(reply), "utf8");
            stdout.write(`Content-Length: ${payload.length}\r\n\r\n`);
            stdout.write(payload);
          }
        } else {
          const nlIdx = buffer.indexOf("\n");
          if (nlIdx === -1) {
            if (!stdinEnded) return;
            const tail = buffer.toString("utf8").trim();
            buffer = Buffer.alloc(0);
            if (!tail) break;
            const msg = JSON.parse(tail);
            const reply = await handle(msg);
            if (reply) stdout.write(`${JSON.stringify(reply)}\n`);
            break;
          }
          const line = buffer.subarray(0, nlIdx).toString("utf8").trim();
          buffer = buffer.subarray(nlIdx + 1);
          if (!line) continue;
          let msg;
          try {
            msg = JSON.parse(line);
          } catch {
            stdout.write(
              `${JSON.stringify({
                jsonrpc: "2.0",
                id: null,
                error: { code: -32700, message: "Parse error" },
              })}\n`
            );
            continue;
          }
          const reply = await handle(msg);
          if (reply) stdout.write(`${JSON.stringify(reply)}\n`);
        }
      }
    } finally {
      processing = false;
    }
  }

  stdin.on("data", (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    buffer = Buffer.concat([buffer, bufChunk]);
    processBuffer().catch((err) => {
      process.stderr.write(`[novacraft-x402-api stdio] ${err?.stack || err}\n`);
    });
  });

  stdin.on("end", () => {
    stdinEnded = true;
    processBuffer().catch((err) => {
      process.stderr.write(`[novacraft-x402-api stdio] ${err?.stack || err}\n`);
    });
  });
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  startStdioServer();
}
