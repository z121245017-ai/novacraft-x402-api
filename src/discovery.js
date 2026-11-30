const PUBLIC_ORIGIN = "https://novacraft-x402-api-981337528602.us-central1.run.app";

const ROUTE_DISCOVERY = {
  solidity_triage: {
    summary: "Triage Solidity source for smart contract risks",
    description: "Scan Solidity source code for security findings and remediation priorities before contract review.",
    "x-guidance": "Send sourceCode and, if known, contractName. Use the findings to prioritize a manual code review.",
  },
  token_risk_brief: {
    summary: "Check token liquidity and trading risk by address",
    description: "Summarize live liquidity, concentration, honeypot and tax indicators from available market and token telemetry.",
    "x-guidance": "Send chain and address for the token. Check whether security telemetry was available before using the verdict.",
  },
  video_storyboard: {
    summary: "Storyboard a four-scene product launch video",
    description: "Turn product details into a timed storyboard with scene prompts, captions, and a music brief.",
    "x-guidance": "Send productName with the tagline, features, audience, or desired duration. Use the plan as input to video production.",
  },
  sbom_license_audit: {
    summary: "Audit lockfile licenses and generate a CycloneDX SBOM",
    description: "Check npm, pnpm, Cargo, or uv lockfiles for restrictive dependency licenses and install hooks.",
    "x-guidance": "Send lockfileContent and include filenameHint and deploymentMode when known. Review flagged dependencies and hooks before release.",
  },
  openapi_breaking_diff: {
    summary: "Diff OpenAPI contracts for breaking changes",
    description: "Compare baseline and candidate OpenAPI contracts or JSON payload shapes to identify client-breaking changes and recommend a SemVer bump.",
    "x-guidance": "Send baseSpec and headSpec, or beforeJson and afterJson for payload mode. Bundle external references first. INCONCLUSIVE with MANUAL_REVIEW requires a follow-up review before release.",
  },
  ddl_lock_audit: {
    summary: "Predict database migration locks and table rewrites",
    description: "Analyze PostgreSQL or MySQL DDL for lock queues, full table rewrites, and staged migration options.",
    "x-guidance": "Send sql for the migration. Include dialect, tableRows, and qps when known to contextualize deployment risk.",
  },
  bigint_json_schema: {
    summary: "Detect BigInt precision loss and infer schemas from JSON",
    description: "Inspect raw JSON or JSONL for int64 precision loss and Snowflake IDs. Infer schemas for TypeScript, Zod, Go, PostgreSQL, or JSON Schema.",
    "x-guidance": "Send the raw payloadContent text so integer digits are preserved. Specify targets to generate only the declarations you need.",
  },
};

function ordersContract(version, maxLength, includeXml) {
  const content = { "application/json": { schema: { type: "object" } } };
  if (includeXml) content["application/xml"] = { schema: { type: "string" } };
  return JSON.stringify({
    openapi: "3.1.0",
    info: { title: "Sample Orders API", version },
    paths: {
      "/orders": {
        post: {
          requestBody: {
            content: {
              "application/json": {
                schema: { type: "object", properties: { name: { type: "string", maxLength } } },
              },
            },
          },
          responses: { 200: { description: "Accepted", content } },
        },
      },
    },
  });
}

// Synthetic inputs and selected fields captured from local analyzer runs.
const EXAMPLES = {
  solidity_triage: {
    input: {
      contractName: "Counter",
      sourceCode: "pragma solidity ^0.8.20; contract Counter { uint256 public count; }",
    },
    output: {
      ok: true,
      analysis: { contractName: "Counter", riskTier: "LOW", findingCount: 0 },
    },
  },
  token_risk_brief: {
    input: { chain: "base", address: "0x0000000000000000000000000000000000000001" },
    output: {
      ok: true,
      analysis: {
        chain: "base",
        market: { poolCount: 0 },
        securityTelemetryAvailable: false,
        riskScore: 35,
        verdict: "CAUTION",
      },
    },
    note: "The example uses an offline fixture with no pools or security telemetry.",
  },
  video_storyboard: {
    input: {
      productName: "Trail Notes",
      tagline: "Keep field notes organized.",
      features: ["Offline notes", "Export a trip summary"],
      durationSeconds: 24,
    },
    output: {
      ok: true,
      storyboard: {
        productName: "Trail Notes",
        totalDurationSeconds: 24,
        aspectRatio: "16:9 (1920x1080)",
      },
    },
  },
  sbom_license_audit: {
    input: {
      filenameHint: "package-lock.json",
      deploymentMode: "saas",
      lockfileContent:
        '{"name":"sample-app","lockfileVersion":3,"packages":{"node_modules/report-engine":{"version":"1.0.0","license":"AGPL-3.0-only"}}}',
    },
    output: {
      ok: true,
      deterministic: true,
      analysis: { status: "BLOCKED", complianceScore: 65, licenseContaminationCount: 1 },
      cycloneDxSummary: { bomFormat: "CycloneDX", specVersion: "1.5", componentCount: 1 },
    },
  },
  openapi_breaking_diff: {
    input: {
      baseSpec: ordersContract("1.0.0", 40, true),
      headSpec: ordersContract("1.1.0", 10, false),
      sunsetDate: "2027-06-01",
    },
    output: {
      ok: true,
      deterministic: true,
      analysis: {
        semverRecommendation: "MAJOR",
        verdict: "BLOCK_RELEASE",
        counts: { breaking: 2 },
        topHazard: { ruleId: "STRING_MAX_LENGTH_INCOMPATIBLE", method: "POST", path: "/orders" },
      },
    },
  },
  ddl_lock_audit: {
    input: {
      dialect: "pg",
      tableRows: 10000000,
      qps: 800,
      sql: "CREATE INDEX idx_orders_user_id ON orders (user_id);",
    },
    output: {
      ok: true,
      deterministic: true,
      analysis: { dialect: "pg", verdict: "BLOCK_DEPLOY", safetyScore: 56, counts: { total: 2 } },
    },
  },
  bigint_json_schema: {
    input: {
      payloadContent: '{"orderId":1861928374659182593,"status":"SETTLED"}',
      rootName: "OrderEvent",
      targets: ["typescript"],
    },
    output: {
      ok: true,
      deterministic: true,
      analysis: { format: "json", rowCount: 1, hazardCount: 1, snowflakeCount: 1 },
    },
  },
};

const GUIDANCE =
  "Choose a route by its summary and send the documented JSON body. Read the PAYMENT-REQUIRED header of HTTP 402 and use an x402 v2 client to retry with an accepted USDC payment. The live challenge is authoritative.";

export function buildPublicDiscovery({ serviceBaseUrl, version, endpoints, routes, tools, acceptsFor }) {
  const origin = (serviceBaseUrl || PUBLIC_ORIGIN).replace(/\/+$/, "");
  const toolSchemas = new Map(tools.map(({ name, inputSchema }) => [name, inputSchema]));
  const paths = {};
  const lines = [
    "# NovaCraft x402 API",
    "",
    "> Seven pay-per-call JSON tools for release checks, data quality and video planning.",
    "",
    GUIDANCE,
    "",
    `- [OpenAPI](${origin}/openapi.json)`,
    `- [x402 service manifest](${origin}/.well-known/x402)`,
    "",
    "## Paid routes",
    "",
  ];

  for (const endpoint of endpoints) {
    const { method, path, amountAtomic } = endpoint;
    const tool = path.split("/").at(-1).replaceAll("-", "_");
    const example = EXAMPLES[tool];
    const discovery = ROUTE_DISCOVERY[tool];
    const route = routes[`${method} ${path}`];
    const price = route.accepts[0].price;
    paths[path] = {
      [method.toLowerCase()]: {
        operationId: tool,
        ...discovery,
        security: [],
        requestBody: {
          required: true,
          content: { "application/json": { schema: toolSchemas.get(tool), example: example.input } },
        },
        responses: {
          200: {
            description: `Successful JSON response. Example shows selected fields from a local run.${example.note ? ` ${example.note}` : ""}`,
            content: { "application/json": { schema: { type: "object" }, example: example.output } },
          },
          402: {
            description: "Payment required. Retry using the payment requirements from the response header.",
            headers: {
              "PAYMENT-REQUIRED": {
                description: "Base64-encoded x402 v2 payment challenge.",
                schema: { type: "string" },
              },
            },
          },
        },
        "x-payment-info": {
          price: { mode: "fixed", currency: "USD", amount: price.slice(1) },
          protocols: [{ x402: { version: 2, accepts: acceptsFor(amountAtomic) } }],
        },
      },
    };
    lines.push(`- [${discovery.summary}](${origin}${path}) — ${method}, ${price} USDC per call. ${discovery.description} ${discovery["x-guidance"]}`);
  }

  const ddl = EXAMPLES.ddl_lock_audit;
  lines.push(
    "",
    "## PostgreSQL index example",
    "",
    "Run this to obtain the payment challenge. A successful paid request returns the migration report.",
    "",
    "```sh",
    `curl -i -X POST ${origin}/api/v1/ddl-lock-audit -H 'Content-Type: application/json' -d '${JSON.stringify(ddl.input)}'`,
    "```",
    "",
    "The excerpt below comes from the local analyzer using the same input.",
    "",
    "```json",
    JSON.stringify(ddl.output, null, 2),
    "```",
    "",
  );

  return {
    openapi: {
      openapi: "3.1.0",
      info: {
        title: "NovaCraft x402 API",
        version,
        contact: { url: "https://github.com/z121245017-ai/novacraft-x402-api" },
        "x-guidance": GUIDANCE,
      },
      servers: [{ url: origin }],
      paths,
    },
    llmsText: lines.join("\n"),
  };
}
