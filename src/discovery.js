const PUBLIC_ORIGIN = "https://novacraft-x402-api-981337528602.us-central1.run.app";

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
      baseSpec: '{"openapi":"3.0.3","paths":{"/v1/orders":{"get":{"responses":{"200":{"description":"Orders"}}}}}}',
      headSpec: '{"openapi":"3.0.3","paths":{}}',
      sunsetDate: "2027-06-01",
    },
    output: {
      ok: true,
      deterministic: true,
      analysis: {
        semverRecommendation: "MAJOR",
        verdict: "BLOCK_RELEASE",
        counts: { breaking: 1 },
        topHazard: { ruleId: "ENDPOINT_OR_METHOD_REMOVED", method: "GET", path: "/v1/orders" },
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
    const route = routes[`${method} ${path}`];
    const price = route.accepts[0].price;
    paths[path] = {
      [method.toLowerCase()]: {
        operationId: tool,
        summary: route.serviceName,
        description: route.description,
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
    lines.push(`- [${route.serviceName}](${origin}${path}) — ${method}, ${price} USDC per call. ${route.description}`);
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
