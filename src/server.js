import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import express from "express";
import {
  ExpressAdapter,
  paymentMiddleware,
  x402HTTPResourceServer,
  x402ResourceServer,
} from "@x402/express";
import {
  FacilitatorResponseError,
  HTTPFacilitatorClient,
  getFacilitatorResponseError,
  prepareHttpServer,
  withPrivateCacheControl,
} from "@x402/core/server";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { bazaarResourceServerExtension, declareDiscoveryExtension } from "@x402/extensions/bazaar";

import {
  BASE_MAINNET_CAIP2,
  BASE_USDC_ADDRESS,
  CELO_MAINNET_CAIP2,
  CELO_USDC_ADDRESS,
  loadConfig,
} from "./config.js";
import { buildPublicDiscovery } from "./discovery.js";
import { synthesizeJson } from "./gemini.js";
import { analyzeSolidity } from "./analyzers/solidity.js";
import { analyzeTokenRisk } from "./analyzers/token.js";
import { buildStoryboardPlan } from "./analyzers/storyboard.js";
import {
  analyzeSbomLicenseAudit,
  analyzeOpenapiBreakingDiff,
  analyzeDdlLockAudit,
  analyzeBigintJsonSchema,
} from "./analyzers/devsecops.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");
export const SERVER_VERSION = "1.2.0";

const NETWORK_DISCOVERY_METADATA = {
  [BASE_MAINNET_CAIP2]: {
    name: "Base Mainnet",
    asset: BASE_USDC_ADDRESS,
    symbol: "USDC",
    decimals: 6,
    assetTransferMethod: "eip3009",
    extra: { name: "USD Coin", version: "2" },
  },
  [CELO_MAINNET_CAIP2]: {
    name: "Celo Mainnet",
    asset: CELO_USDC_ADDRESS,
    symbol: "USDC",
    decimals: 6,
    assetTransferMethod: "eip3009",
    extra: { name: "USDC", version: "2" },
  },
};

function getConfiguredNetworks(config) {
  return Array.isArray(config.networks) && config.networks.length > 0
    ? config.networks
    : [config.network];
}

function getFacilitatorMap(config) {
  const networks = getConfiguredNetworks(config);
  const map = {};
  for (const net of networks) {
    map[net] = net === config.celoNetwork ? config.celoFacilitatorUrl : config.facilitatorUrl;
  }
  return map;
}

function buildRouteAccepts(price, config) {
  return getConfiguredNetworks(config).map((network) => ({
    scheme: "exact",
    price,
    network,
    payTo: config.payTo,
  }));
}

function buildDiscoveryAccepts(amountAtomic, config) {
  return getConfiguredNetworks(config).map((network) => {
    const meta = NETWORK_DISCOVERY_METADATA[network];
    return {
      scheme: "exact",
      network,
      amount: String(amountAtomic),
      asset: meta?.asset ?? "",
      payTo: config.payTo,
      maxTimeoutSeconds: 300,
      extra: meta ? { ...meta.extra } : {},
    };
  });
}

function createFacilitatorClientForNetwork(network, url) {
  const rawClient = new HTTPFacilitatorClient({ url });
  const meta = NETWORK_DISCOVERY_METADATA[network];
  const fallbackSupported = {
    kinds: [
      {
        x402Version: 2,
        scheme: "exact",
        network,
        ...(network === CELO_MAINNET_CAIP2 && meta
          ? {
              extra: {
                extensions: ["eip2612GasSponsoring", "payment-identifier"],
                defaultAsset: {
                  asset: meta.asset,
                  symbol: meta.symbol,
                  decimals: meta.decimals,
                  name: meta.extra.name,
                  version: meta.extra.version,
                  assetTransferMethod: meta.assetTransferMethod,
                },
              },
            }
          : {}),
      },
    ],
    extensions:
      network === CELO_MAINNET_CAIP2 ? ["eip2612GasSponsoring", "payment-identifier"] : [],
    signers: {},
  };

  return {
    url: rawClient.url,
    async getSupported() {
      try {
        return await rawClient.getSupported();
      } catch (err) {
        console.warn(
          `[x402] getSupported fallback activated for ${network} (${url}): ${err?.message || err}`
        );
        return fallbackSupported;
      }
    },
    verify(paymentPayload, paymentRequirements) {
      return rawClient.verify(paymentPayload, paymentRequirements);
    },
    settle(paymentPayload, paymentRequirements) {
      return rawClient.settle(paymentPayload, paymentRequirements);
    },
  };
}

export const MCP_TOOLS = [
  {
    name: "solidity_triage",
    description:
      "Deterministic + Gemini Solidity static security triage ($0.05 USDC on Base or Celo). Detects reentrancy, tx.origin, delegatecall, stale Chainlink oracle, unchecked calls.",
    inputSchema: {
      type: "object",
      required: ["sourceCode"],
      properties: {
        contractName: { type: "string", default: "VaultSample", examples: ["VaultSample"] },
        sourceCode: {
          type: "string",
          minLength: 10,
          examples: ["pragma solidity ^0.8.20; contract Vault { uint256 public balance; }"],
        },
      },
    },
  },
  {
    name: "token_risk_brief",
    description:
      "Live Base/Celo/EVM/Solana token liquidity, honeypot, tax, and concentration risk brief ($0.02 USDC on Base or Celo) via DexScreener + GoPlus + Gemini.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        chain: { type: "string", default: "base", examples: ["base", "celo"] },
        address: {
          type: "string",
          default: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          examples: [
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "0xcebA9300f2b948710d2653dD7B07f33A8B32118C",
          ],
        },
      },
    },
  },
  {
    name: "video_storyboard",
    description:
      "Structured 4-scene Google Flow (Veo 3) / MiniMax-H3 launch video storyboard, visual prompts, and Flow Music score ($0.03 USDC on Base or Celo).",
    inputSchema: {
      type: "object",
      required: ["productName", "tagline"],
      properties: {
        productName: { type: "string", default: "CrossTape Desk", examples: ["CrossTape Desk"] },
        tagline: {
          type: "string",
          default: "One-person on-chain finance desk",
          examples: ["One-person on-chain finance desk"],
        },
        features: { type: "array", items: { type: "string" } },
        targetAudience: { type: "string" },
        durationSeconds: { type: "number", default: 32 },
        platform: { type: "string" },
      },
    },
  },
  {
    name: "sbom_license_audit",
    description:
      "Deterministic multi-lockfile (package-lock.json, pnpm-lock.yaml, Cargo.lock, poetry.lock, uv.lock) AGPL/SSPL/BUSL SaaS license contamination, postinstall hook, typosquat & CycloneDX 1.5 SBOM audit ($0.03 USDC on Base or Celo).",
    inputSchema: {
      type: "object",
      required: ["lockfileContent"],
      properties: {
        lockfileContent: { type: "string", minLength: 2 },
        filenameHint: {
          type: "string",
          default: "package-lock.json",
          examples: ["package-lock.json", "pnpm-lock.yaml", "Cargo.lock", "uv.lock"],
        },
        deploymentMode: {
          type: "string",
          enum: ["saas", "binary", "internal"],
          default: "saas",
        },
        includeDev: { type: "boolean", default: false },
        failOnUnknownLicense: { type: "boolean", default: false },
        includeFullCycloneDx: { type: "boolean", default: false },
        applicationName: { type: "string" },
        applicationVersion: { type: "string" },
      },
    },
  },
  {
    name: "openapi_breaking_diff",
    description:
      "Deterministic contravariant/covariant OpenAPI 3.x, Swagger 2.0 & JSON payload breaking-change audit with SemVer recommendation, BFF migration shims, and RFC 8594 Sunset headers ($0.03 USDC on Base or Celo).",
    inputSchema: {
      type: "object",
      properties: {
        baseSpec: { type: "string" },
        headSpec: { type: "string" },
        beforeJson: { type: "string" },
        afterJson: { type: "string" },
        mode: { type: "string", enum: ["auto", "openapi", "payload"], default: "auto" },
        endpointLabel: { type: "string", examples: ["GET /v1/orders"] },
        sunsetDate: { type: "string", default: "2027-06-01", examples: ["2027-06-01"] },
        onlyBreaking: { type: "boolean", default: false },
      },
    },
  },
  {
    name: "ddl_lock_audit",
    description:
      "Deterministic PostgreSQL 14-17 & MySQL 8.0 DDL ACCESS EXCLUSIVE lock-queue, full table-rewrite, QPS blast-radius & zero-downtime Expand/Contract SQL safety audit ($0.02 USDC on Base or Celo).",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: {
        sql: {
          type: "string",
          minLength: 5,
          examples: ["ALTER TABLE orders ADD COLUMN tenant_id BIGINT NOT NULL DEFAULT 0;"],
        },
        dialect: { type: "string", enum: ["auto", "pg", "mysql"], default: "auto" },
        tableRows: { type: "number", default: 10000000 },
        qps: { type: "number", default: 800 },
      },
    },
  },
  {
    name: "bigint_json_schema",
    description:
      "Deterministic lossless int64 Snowflake JSON/JSONL IEEE-754 rounding hazard scan, nested log un-escaping, and 5-target (TypeScript, Zod, Go, PostgreSQL, JSON Schema) inference ($0.02 USDC on Base or Celo).",
    inputSchema: {
      type: "object",
      required: ["payloadContent"],
      properties: {
        payloadContent: {
          type: "string",
          minLength: 2,
          examples: ['{"orderId":1861928374659182593,"amount":"42.50"}'],
        },
        format: { type: "string", enum: ["auto", "json", "jsonl"], default: "auto" },
        rootName: { type: "string", default: "RootRecord" },
        tableName: { type: "string", default: "json_records" },
        expandUnescaped: { type: "boolean", default: true },
        targets: {
          type: "array",
          items: {
            type: "string",
            enum: ["typescript", "zod", "go", "postgres", "jsonSchema"],
          },
        },
        includeSafeQuoted: { type: "boolean", default: true },
      },
    },
  },
];

export function buildRoutesConfig(config) {
  const solidityRoute = {
    accepts: buildRouteAccepts("$0.05", config),
    description:
      "Deterministic + Gemini Solidity static security triage (reentrancy, tx.origin, delegatecall, stale Chainlink oracle, unchecked calls).",
    mimeType: "application/json",
    serviceName: "NovaCraft Solidity Security Triage",
    tags: ["security", "solidity", "audit", "evm", "celo", "base", "gemini"],
    extensions: {
      ...declareDiscoveryExtension({
        bodyType: "json",
        input: {
          contractName: "VaultSample",
          sourceCode: "pragma solidity ^0.8.20; contract Vault { ... }",
        },
        inputSchema: {
          type: "object",
          properties: {
            contractName: { type: "string" },
            sourceCode: { type: "string" },
          },
        },
        output: {
          example: {
            ok: true,
            analysis: { riskScore: 80, riskTier: "CRITICAL", findingCount: 3 },
          },
        },
      }),
    },
  };

  const tokenRoute = {
    accepts: buildRouteAccepts("$0.02", config),
    description:
      "Live Base/Celo/EVM/Solana token liquidity, honeypot, tax, and concentration risk brief via DexScreener + GoPlus + Gemini.",
    mimeType: "application/json",
    serviceName: "NovaCraft Token Risk Brief",
    tags: ["defi", "token", "risk", "base", "celo", "honeypot"],
    extensions: {
      ...declareDiscoveryExtension({
        bodyType: "json",
        input: {
          chain: "base",
          address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        },
        inputSchema: {
          type: "object",
          properties: {
            chain: { type: "string" },
            address: { type: "string" },
          },
        },
        output: {
          example: {
            ok: true,
            analysis: { riskScore: 0, verdict: "LOWER_RISK" },
          },
        },
      }),
    },
  };

  const storyboardRoute = {
    accepts: buildRouteAccepts("$0.03", config),
    description:
      "Structured 4-scene Google Flow (Veo 3) / MiniMax-H3 launch video storyboard, visual prompts, and Flow Music score.",
    mimeType: "application/json",
    serviceName: "NovaCraft AI Video Storyboard",
    tags: ["video", "veo3", "storyboard", "marketing", "gemini"],
    extensions: {
      ...declareDiscoveryExtension({
        bodyType: "json",
        input: {
          productName: "CrossTape Desk",
          tagline: "One-person on-chain finance desk",
          features: ["Live orderbook basis radar", "4-gate risk guardrails"],
          durationSeconds: 32,
        },
        inputSchema: {
          type: "object",
          properties: {
            productName: { type: "string" },
            tagline: { type: "string" },
            features: { type: "array", items: { type: "string" } },
            targetAudience: { type: "string" },
            durationSeconds: { type: "number" },
            platform: { type: "string" },
          },
        },
        output: {
          example: {
            ok: true,
            storyboard: { totalDurationSeconds: 32, scenes: [] },
          },
        },
      }),
    },
  };

  const sbomLicenseRoute = {
    accepts: buildRouteAccepts("$0.03", config),
    description:
      "Deterministic lockfile (package-lock.json, pnpm-lock.yaml, Cargo.lock, uv.lock) AGPL/SSPL/BUSL SaaS license contamination, postinstall hook & CycloneDX 1.5 SBOM audit.",
    mimeType: "application/json",
    serviceName: "NovaCraft SBOM & License Contamination Audit",
    tags: ["security", "sbom", "cyclonedx", "spdx", "supply-chain", "devsecops"],
    extensions: {
      ...declareDiscoveryExtension({
        bodyType: "json",
        input: {
          filenameHint: "package-lock.json",
          deploymentMode: "saas",
          lockfileContent:
            '{"name":"demo","lockfileVersion":3,"packages":{"node_modules/agpl-pkg":{"version":"1.0.0","license":"AGPL-3.0-only"}}}',
        },
        inputSchema: {
          type: "object",
          properties: {
            lockfileContent: { type: "string" },
            filenameHint: { type: "string" },
            deploymentMode: { type: "string" },
            includeDev: { type: "boolean" },
            failOnUnknownLicense: { type: "boolean" },
            includeFullCycloneDx: { type: "boolean" },
            applicationName: { type: "string" },
            applicationVersion: { type: "string" },
          },
        },
        output: {
          example: {
            ok: true,
            deterministic: true,
            analysis: { status: "BLOCKED", complianceScore: 65, licenseContaminationCount: 1 },
            cycloneDxSummary: { bomFormat: "CycloneDX", specVersion: "1.5", componentCount: 1 },
          },
        },
      }),
    },
  };

  const openapiDiffRoute = {
    accepts: buildRouteAccepts("$0.03", config),
    description:
      "Deterministic contravariant/covariant OpenAPI 3.x & JSON payload breaking-change audit with SemVer bump and RFC 8594 Sunset headers.",
    mimeType: "application/json",
    serviceName: "NovaCraft OpenAPI Breaking-Change Gate",
    tags: ["openapi", "api", "semver", "rfc8594", "contract-testing", "devsecops"],
    extensions: {
      ...declareDiscoveryExtension({
        bodyType: "json",
        input: {
          baseSpec: '{"openapi":"3.0.3","paths":{"/v1/orders":{"get":{"responses":{"200":{}}}}}}',
          headSpec: '{"openapi":"3.0.3","paths":{}}',
          sunsetDate: "2027-06-01",
        },
        inputSchema: {
          type: "object",
          properties: {
            baseSpec: { type: "string" },
            headSpec: { type: "string" },
            beforeJson: { type: "string" },
            afterJson: { type: "string" },
            mode: { type: "string" },
            endpointLabel: { type: "string" },
            sunsetDate: { type: "string" },
            onlyBreaking: { type: "boolean" },
          },
        },
        output: {
          example: {
            ok: true,
            deterministic: true,
            analysis: { semverRecommendation: "MAJOR", verdict: "BREAKING" },
            rfc8594Headers: { Deprecation: "true", Sunset: "Tue, 01 Jun 2027 00:00:00 GMT" },
          },
        },
      }),
    },
  };

  const ddlLockRoute = {
    accepts: buildRouteAccepts("$0.02", config),
    description:
      "Deterministic PostgreSQL 14-17 & MySQL 8.0 DDL ACCESS EXCLUSIVE lock-queue, table-rewrite & zero-downtime Expand/Contract SQL safety audit.",
    mimeType: "application/json",
    serviceName: "NovaCraft SQL DDL Lock & Rewrite Auditor",
    tags: ["database", "postgresql", "mysql", "ddl", "migration", "sre"],
    extensions: {
      ...declareDiscoveryExtension({
        bodyType: "json",
        input: {
          dialect: "pg",
          tableRows: 10000000,
          qps: 800,
          sql: "CREATE INDEX idx_orders_user_id ON orders (user_id);",
        },
        inputSchema: {
          type: "object",
          properties: {
            sql: { type: "string" },
            dialect: { type: "string" },
            tableRows: { type: "number" },
            qps: { type: "number" },
          },
        },
        output: {
          example: {
            ok: true,
            deterministic: true,
            analysis: { dialect: "pg", verdict: "BLOCKED", safetyScore: 35 },
          },
        },
      }),
    },
  };

  const bigintSchemaRoute = {
    accepts: buildRouteAccepts("$0.02", config),
    description:
      "Deterministic lossless int64 Snowflake JSON/JSONL IEEE-754 hazard scan and 5-target (TypeScript, Zod, Go, PostgreSQL, JSON Schema) inference.",
    mimeType: "application/json",
    serviceName: "NovaCraft Lossless BigInt JSON & 5-Target Schema Engine",
    tags: ["json", "jsonl", "bigint", "snowflake", "zod", "typescript", "schema"],
    extensions: {
      ...declareDiscoveryExtension({
        bodyType: "json",
        input: {
          payloadContent: '{"orderId":1861928374659182593,"status":"SETTLED"}',
          rootName: "OrderEvent",
        },
        inputSchema: {
          type: "object",
          properties: {
            payloadContent: { type: "string" },
            format: { type: "string" },
            rootName: { type: "string" },
            tableName: { type: "string" },
            expandUnescaped: { type: "boolean" },
            targets: { type: "array", items: { type: "string" } },
            includeSafeQuoted: { type: "boolean" },
          },
        },
        output: {
          example: {
            ok: true,
            deterministic: true,
            analysis: { hazardCount: 1, snowflakeCount: 1 },
          },
        },
      }),
    },
  };

  return {
    "POST /api/v1/solidity-triage": solidityRoute,
    "POST /api/v1/token-risk-brief": tokenRoute,
    "POST /api/v1/video-storyboard": storyboardRoute,
    "POST /api/v1/sbom-license-audit": sbomLicenseRoute,
    "POST /api/v1/openapi-breaking-diff": openapiDiffRoute,
    "POST /api/v1/ddl-lock-audit": ddlLockRoute,
    "POST /api/v1/bigint-json-schema": bigintSchemaRoute,
    "POST /mcp/solidity_triage": solidityRoute,
    "POST /mcp/token_risk_brief": tokenRoute,
    "POST /mcp/video_storyboard": storyboardRoute,
    "POST /mcp/sbom_license_audit": sbomLicenseRoute,
    "POST /mcp/openapi_breaking_diff": openapiDiffRoute,
    "POST /mcp/ddl_lock_audit": ddlLockRoute,
    "POST /mcp/bigint_json_schema": bigintSchemaRoute,
  };
}

async function executeSolidityTriage(body, config) {
  const { sourceCode, contractName } = body || {};
  const staticAnalysis = analyzeSolidity(sourceCode, contractName);

  const fallbackSummary = {
    executiveSummary:
      staticAnalysis.findingCount === 0
        ? `No critical or high patterns matched in ${staticAnalysis.contractName}; perform full manual business-logic and invariant review.`
        : `Detected ${staticAnalysis.findingCount} pattern finding(s) in ${staticAnalysis.contractName} (risk tier: ${staticAnalysis.riskTier}). Prioritize fixing critical/high items first.`,
    priorityOrder: staticAnalysis.findings.slice(0, 5).map((f) => `${f.id} (L${f.line}): ${f.title}`),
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
    )}\nSource snippet (first 3000 chars):\n${String(sourceCode).slice(0, 3000)}`,
    fallback: fallbackSummary,
  });

  return {
    ok: true,
    analysis: staticAnalysis,
    synthesis: ai.data,
    gemini: { enabled: ai.enabled, model: ai.model, note: ai.note },
  };
}

async function executeTokenRiskBrief(body, config, fetchImpl) {
  const { chain = "base", address } = body || {};
  const analysis = await analyzeTokenRisk({
    chain,
    address,
    fetchImpl: fetchImpl || fetch,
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

async function executeVideoStoryboard(body, config) {
  const plan = buildStoryboardPlan(body || {});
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
    storyboard: {
      ...plan,
      ...ai.data,
    },
    gemini: { enabled: ai.enabled, model: ai.model, note: ai.note },
  };
}

function sendX402ErrorResponse(res, response) {
  res.status(response.status);
  Object.entries(response.headers || {}).forEach(([key, value]) => {
    res.setHeader(key, value);
  });
  const contentType = response.headers?.["Content-Type"] ?? response.headers?.["content-type"] ?? "";
  const mediaType = contentType.split(";")[0]?.trim().toLowerCase();
  if (response.isHtml || (mediaType === "text/plain" && typeof response.body === "string")) {
    return res.send(response.body ?? "");
  }
  return res.json(response.body ?? {});
}

export function createApp(options = {}) {
  const config = loadConfig(options.config || {});
  const configuredNetworks = getConfiguredNetworks(config);
  const facilitators = getFacilitatorMap(config);
  const app = express();
  app.set("trust proxy", true);
  app.use(express.json({ limit: "1mb" }));

  // Normalize legacy/cross-client X-PAYMENT header to PAYMENT-SIGNATURE so @x402/core
  // extracts incoming Base or Celo payment payloads consistently across REST and /mcp.
  app.use((req, _res, next) => {
    if (!req.headers["payment-signature"] && req.headers["x-payment"]) {
      req.headers["payment-signature"] = req.headers["x-payment"];
    }
    next();
  });

  const endpointsCatalog = [
    {
      method: "POST",
      path: "/api/v1/solidity-triage",
      priceUsd: "$0.05",
      amountAtomic: "50000",
      network: config.network,
      networks: configuredNetworks,
      description: "Solidity vulnerability triage & remediation plan",
    },
    {
      method: "POST",
      path: "/api/v1/token-risk-brief",
      priceUsd: "$0.02",
      amountAtomic: "20000",
      network: config.network,
      networks: configuredNetworks,
      description: "DEX liquidity + GoPlus honeypot/tax token risk brief",
    },
    {
      method: "POST",
      path: "/api/v1/video-storyboard",
      priceUsd: "$0.03",
      amountAtomic: "30000",
      network: config.network,
      networks: configuredNetworks,
      description: "4-scene Veo 3 / Flow launch video storyboard & music prompt",
    },
    {
      method: "POST",
      path: "/api/v1/sbom-license-audit",
      priceUsd: "$0.03",
      amountAtomic: "30000",
      network: config.network,
      networks: configuredNetworks,
      description:
        "Deterministic lockfile (npm/pnpm/Cargo/uv) AGPL/SSPL/BUSL SaaS contamination, postinstall hook & CycloneDX 1.5 SBOM audit",
    },
    {
      method: "POST",
      path: "/api/v1/openapi-breaking-diff",
      priceUsd: "$0.03",
      amountAtomic: "30000",
      network: config.network,
      networks: configuredNetworks,
      description:
        "Deterministic contravariant/covariant OpenAPI 3.x & JSON payload breaking-change audit + RFC 8594 Sunset headers",
    },
    {
      method: "POST",
      path: "/api/v1/ddl-lock-audit",
      priceUsd: "$0.02",
      amountAtomic: "20000",
      network: config.network,
      networks: configuredNetworks,
      description:
        "Deterministic PostgreSQL 14-17 & MySQL 8.0 DDL ACCESS EXCLUSIVE lock-queue & table-rewrite safety audit",
    },
    {
      method: "POST",
      path: "/api/v1/bigint-json-schema",
      priceUsd: "$0.02",
      amountAtomic: "20000",
      network: config.network,
      networks: configuredNetworks,
      description:
        "Deterministic lossless int64 Snowflake JSON/JSONL hazard scan + 5-target (TS/Zod/Go/Postgres/JSON Schema) inference",
    },
  ];

  // Free public routes BEFORE payment middleware
  app.get("/", (_req, res) => {
    const htmlPath = path.join(PUBLIC_DIR, "index.html");
    if (fs.existsSync(htmlPath)) {
      return res.type("html").send(fs.readFileSync(htmlPath, "utf8"));
    }
    return res.json({
      ok: true,
      service: "novacraft-x402-api",
      version: SERVER_VERSION,
      endpoints: endpointsCatalog,
    });
  });

  app.get("/favicon.ico", (_req, res) => {
    return res.type("image/vnd.microsoft.icon").sendFile(path.join(PUBLIC_DIR, "favicon.ico"));
  });

  app.get("/health", (_req, res) => {
    const geminiMode =
      config.useVertexAi && config.vertexProjectId
        ? "vertexai"
        : config.geminiApiKey
        ? "api_key"
        : "deterministic_only";
    res.json({
      ok: true,
      service: "novacraft-x402-api",
      version: SERVER_VERSION,
      network: config.network,
      networks: configuredNetworks,
      facilitator: config.facilitatorUrl,
      facilitators,
      payTo: config.payTo,
      geminiConfigured: geminiMode !== "deterministic_only",
      geminiMode,
      endpoints: endpointsCatalog,
    });
  });

  const handleWellKnownX402 = (req, res) => {
    const origin =
      config.serviceBaseUrl ||
      `${req.headers["x-forwarded-proto"] || req.protocol}://${req.get("host")}`;
    const supportedNetworks = configuredNetworks.map((network) => {
      const meta = NETWORK_DISCOVERY_METADATA[network];
      return {
        network,
        name: meta?.name ?? network,
        scheme: "exact",
        asset: meta?.asset ?? "",
        symbol: meta?.symbol ?? "USDC",
        decimals: meta?.decimals ?? 6,
        assetTransferMethod: meta?.assetTransferMethod ?? "eip3009",
        payTo: config.payTo,
        facilitator: facilitators[network],
      };
    });
    res.json({
      x402Version: 2,
      service: "NovaCraft x402 API",
      version: SERVER_VERSION,
      payTo: config.payTo,
      network: config.network,
      networks: configuredNetworks,
      facilitator: config.facilitatorUrl,
      facilitators,
      supportedNetworks,
      mcpEndpoint: `${origin}/mcp`,
      resources: endpointsCatalog.map((ep) => ({
        ...ep,
        url: `${origin}${ep.path}`,
        accepts: buildDiscoveryAccepts(ep.amountAtomic, config),
      })),
    });
  };
  app.get("/.well-known/x402", handleWellKnownX402);
  app.get("/.well-known/x402.json", handleWellKnownX402);

  const routes = buildRoutesConfig(config);
  const discovery = buildPublicDiscovery({
    serviceBaseUrl: config.serviceBaseUrl,
    version: SERVER_VERSION,
    endpoints: endpointsCatalog,
    routes,
    tools: MCP_TOOLS,
    acceptsFor: (amount) => buildDiscoveryAccepts(amount, config),
  });
  app.get("/openapi.json", (_req, res) => res.json(discovery.openapi));
  app.get("/llms.txt", (_req, res) => res.type("text/plain").send(discovery.llmsText));

  // x402 payment middleware protecting paid REST & MCP endpoints across Base + Celo facilitators
  const facilitatorClients = options.facilitatorClients
    ? options.facilitatorClients
    : options.facilitatorClient
    ? [options.facilitatorClient]
    : configuredNetworks.map((net) => createFacilitatorClientForNetwork(net, facilitators[net]));

  const resourceServer = new x402ResourceServer(facilitatorClients);
  for (const net of configuredNetworks) {
    resourceServer.register(net, new ExactEvmScheme());
  }
  resourceServer.registerExtension(bazaarResourceServerExtension);

  // Coalesce concurrent startup initialize() calls shared between /mcp and REST paymentMiddleware
  const rawResourceInit = resourceServer.initialize.bind(resourceServer);
  let initInFlight = null;
  resourceServer.initialize = () => {
    if (!initInFlight) {
      initInFlight = rawResourceInit().finally(() => {
        initInFlight = null;
      });
    }
    return initInFlight;
  };

  const syncOnStart = options.syncFacilitatorOnStart ?? true;

  const mcpHttpServer = new x402HTTPResourceServer(resourceServer, routes);
  const { init: initializeMcpHttpServer } = prepareHttpServer(
    mcpHttpServer,
    undefined,
    syncOnStart
  );

  const mcpToolHandlers = {
    solidity_triage: (args) => executeSolidityTriage(args, config),
    token_risk_brief: (args) => executeTokenRiskBrief(args, config, options.fetchImpl),
    video_storyboard: (args) => executeVideoStoryboard(args, config),
    sbom_license_audit: async (args) => analyzeSbomLicenseAudit(args),
    openapi_breaking_diff: async (args) => analyzeOpenapiBreakingDiff(args),
    ddl_lock_audit: async (args) => analyzeDdlLockAudit(args),
    bigint_json_schema: async (args) => analyzeBigintJsonSchema(args),
  };

  // Streamable HTTP MCP endpoint BEFORE REST paymentMiddleware so initialize/tools/list stay free
  // while tools/call enforces per-tool Base/Celo USDC x402 pricing via x402HTTPResourceServer.
  app.post("/mcp", async (req, res) => {
    const rpc = req.body;
    if (!rpc || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
      return res.status(400).json({
        jsonrpc: "2.0",
        id: rpc?.id ?? null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      });
    }

    const id = rpc.id ?? null;

    if (rpc.method === "initialize") {
      const sessionId = req.header("mcp-session-id") || crypto.randomUUID();
      res.setHeader("mcp-session-id", sessionId);
      return res.json({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "novacraft-x402-api", version: SERVER_VERSION },
        },
      });
    }

    if (rpc.method === "notifications/initialized" || rpc.method.startsWith("notifications/")) {
      return res.status(202).end();
    }

    if (rpc.method === "ping") {
      return res.json({ jsonrpc: "2.0", id, result: {} });
    }

    if (rpc.method === "tools/list") {
      return res.json({
        jsonrpc: "2.0",
        id,
        result: { tools: MCP_TOOLS },
      });
    }

    if (rpc.method !== "tools/call") {
      return res.json({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${rpc.method}` },
      });
    }

    const toolName = rpc.params?.name;
    const handler = typeof toolName === "string" ? mcpToolHandlers[toolName] : undefined;
    if (!handler) {
      return res.json({
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown tool: ${String(toolName)}` },
      });
    }

    if (syncOnStart) {
      try {
        await initializeMcpHttpServer();
      } catch (error) {
        const facilitatorError = getFacilitatorResponseError(error);
        if (facilitatorError) {
          return res.status(502).json({ error: facilitatorError.message });
        }
        return res.status(500).json({ error: "Internal Server Error" });
      }
    }

    const adapter = new ExpressAdapter(req);
    const virtualPath = `/mcp/${toolName}`;
    const paymentHeader = adapter.getHeader("payment-signature") || adapter.getHeader("x-payment");
    const context = {
      adapter,
      path: virtualPath,
      decodedPath: virtualPath,
      method: "POST",
      paymentHeader,
    };

    let gateResult;
    try {
      gateResult = await mcpHttpServer.processHTTPRequest(context);
    } catch (error) {
      if (error instanceof FacilitatorResponseError) {
        return res.status(502).json({ error: error.message });
      }
      return res.status(500).json({ error: "Internal Server Error" });
    }

    if (gateResult.type === "payment-error") {
      return sendX402ErrorResponse(res, gateResult.response);
    }

    if (gateResult.type !== "payment-verified") {
      return res.status(500).json({ error: "Unexpected x402 gate state" });
    }

    const {
      cancellationDispatcher,
      beforeHandlerSettlement,
      paymentPayload,
      paymentRequirements,
      declaredExtensions,
    } = gateResult;

    let toolOutput;
    try {
      toolOutput = await handler(rpc.params?.arguments || {});
    } catch (err) {
      const cancelSettlement = await cancellationDispatcher.cancel({
        reason: "handler_failed",
        responseStatus: 400,
      });
      const failureHeaders = mcpHttpServer.createFailurePathSettlementHeaders(
        cancelSettlement,
        beforeHandlerSettlement,
        paymentPayload,
        null
      );
      if (failureHeaders) {
        Object.entries(failureHeaders).forEach(([key, value]) => {
          res.setHeader(key, String(value));
        });
      }
      return res.status(400).json({
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: err?.message || "Invalid tool arguments" },
      });
    }

    const rpcBody = {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: JSON.stringify(toolOutput) }],
        structuredContent: toolOutput,
      },
    };
    const responseBuffer = Buffer.from(JSON.stringify(rpcBody), "utf8");
    const settleResult = await mcpHttpServer.processSettlement(
      paymentPayload,
      paymentRequirements,
      declaredExtensions,
      {
        request: context,
        responseBody: responseBuffer,
        responseHeaders: { "Content-Type": "application/json" },
      },
      undefined,
      beforeHandlerSettlement
    );

    if (!settleResult.success) {
      return sendX402ErrorResponse(res, settleResult.response);
    }

    Object.entries(settleResult.headers || {}).forEach(([key, value]) => {
      res.setHeader(key, value);
    });
    res.setHeader("Cache-Control", withPrivateCacheControl(null));
    return res.status(200).json(rpcBody);
  });

  app.delete("/mcp", (_req, res) => {
    res.status(204).end();
  });

  app.get("/mcp", (_req, res) => {
    res
      .status(405)
      .set("Allow", "POST, DELETE")
      .json({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32000, message: "Use POST /mcp for Streamable HTTP MCP requests" },
      });
  });

  app.use(paymentMiddleware(routes, resourceServer, undefined, undefined, syncOnStart));

  // Paid Route 1: Solidity Triage ($0.05 USDC on Base or Celo)
  app.post("/api/v1/solidity-triage", async (req, res) => {
    try {
      res.json(await executeSolidityTriage(req.body, config));
    } catch (err) {
      res.status(400).json({ ok: false, error: err?.message || "Invalid request payload" });
    }
  });

  // Paid Route 2: Token Risk Brief ($0.02 USDC on Base or Celo)
  app.post("/api/v1/token-risk-brief", async (req, res) => {
    try {
      res.json(await executeTokenRiskBrief(req.body, config, options.fetchImpl));
    } catch (err) {
      res.status(400).json({ ok: false, error: err?.message || "Invalid request payload" });
    }
  });

  // Paid Route 3: Video Storyboard ($0.03 USDC on Base or Celo)
  app.post("/api/v1/video-storyboard", async (req, res) => {
    try {
      res.json(await executeVideoStoryboard(req.body, config));
    } catch (err) {
      res.status(400).json({ ok: false, error: err?.message || "Invalid request payload" });
    }
  });

  // Paid Route 4: SBOM & SPDX License Contamination Audit ($0.03 USDC on Base or Celo)
  app.post("/api/v1/sbom-license-audit", (req, res) => {
    try {
      res.json(analyzeSbomLicenseAudit(req.body));
    } catch (err) {
      res.status(400).json({ ok: false, error: err?.message || "Invalid request payload" });
    }
  });

  // Paid Route 5: OpenAPI 3.x & JSON Payload Breaking-Change Diff ($0.03 USDC on Base or Celo)
  app.post("/api/v1/openapi-breaking-diff", (req, res) => {
    try {
      res.json(analyzeOpenapiBreakingDiff(req.body));
    } catch (err) {
      res.status(400).json({ ok: false, error: err?.message || "Invalid request payload" });
    }
  });

  // Paid Route 6: PostgreSQL / MySQL DDL Lock-Queue & Table-Rewrite Audit ($0.02 USDC on Base or Celo)
  app.post("/api/v1/ddl-lock-audit", (req, res) => {
    try {
      res.json(analyzeDdlLockAudit(req.body));
    } catch (err) {
      res.status(400).json({ ok: false, error: err?.message || "Invalid request payload" });
    }
  });

  // Paid Route 7: Lossless int64 Snowflake JSON/JSONL Hazard Scan & 5-Target Schema ($0.02 USDC on Base or Celo)
  app.post("/api/v1/bigint-json-schema", (req, res) => {
    try {
      res.json(analyzeBigintJsonSchema(req.body));
    } catch (err) {
      res.status(400).json({ ok: false, error: err?.message || "Invalid request payload" });
    }
  });

  return { app, config, resourceServer };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const { app, config } = createApp();
  app.listen(config.port, () => {
    console.log(
      `novacraft-x402-api v${SERVER_VERSION} listening on :${config.port} | networks=${config.networks.join(",")} | payTo=${config.payTo} | facilitators=${config.facilitatorUrl},${config.celoFacilitatorUrl} | gemini=${Boolean(
        config.geminiApiKey || (config.useVertexAi && config.vertexProjectId)
      )}`
    );
  });
}
