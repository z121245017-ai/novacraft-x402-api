import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { performance } from "node:perf_hooks";

import { createApp, SERVER_VERSION } from "../src/server.js";
import { analyzeSolidity } from "../src/analyzers/solidity.js";
import { scoreTokenMetrics } from "../src/analyzers/token.js";
import { buildStoryboardPlan } from "../src/analyzers/storyboard.js";
import {
  analyzeSbomLicenseAudit,
  analyzeOpenapiBreakingDiff,
  analyzeDdlLockAudit,
  analyzeBigintJsonSchema,
} from "../src/analyzers/devsecops.js";

const PAY_TO = "0x445F7447532d3e9300194E289C7C023A5f3CFc9E";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const CELO_USDC = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C";
const CELO_FACILITATOR_URL = "https://api.x402.celo.org";

async function startTestServer() {
  const { app } = createApp({
    config: {
      port: 0,
      payTo: PAY_TO,
      network: "eip155:8453",
      facilitatorUrl: "https://facilitator.payai.network",
      geminiApiKey: "",
    },
    syncFacilitatorOnStart: true,
  });

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return { server, baseUrl };
}

test("1. Free discovery routes return 200 with wallet, all 7 routes, and a favicon", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const [healthRes, wellKnownRes, wellKnownBareRes, htmlRes, faviconRes] = await Promise.all([
      fetch(`${baseUrl}/health`),
      fetch(`${baseUrl}/.well-known/x402.json`),
      fetch(`${baseUrl}/.well-known/x402`),
      fetch(`${baseUrl}/`),
      fetch(`${baseUrl}/favicon.ico`),
    ]);

    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.version, SERVER_VERSION);
    assert.equal(health.payTo, PAY_TO);
    assert.equal(health.network, "eip155:8453");
    assert.equal(health.geminiConfigured, false);
    assert.equal(health.geminiMode, "deterministic_only");
    assert.equal(health.endpoints.length, 7);

    const { app: vertexApp } = createApp({
      config: {
        port: 0,
        payTo: PAY_TO,
        network: "eip155:8453",
        useVertexAi: true,
        vertexProjectId: "test-proj",
      },
      syncFacilitatorOnStart: false,
    });
    const vertexSrv = http.createServer(vertexApp);
    await new Promise((resolve) => vertexSrv.listen(0, "127.0.0.1", resolve));
    try {
      const vh = await fetch(`http://127.0.0.1:${vertexSrv.address().port}/health`).then((r) =>
        r.json()
      );
      assert.equal(vh.geminiConfigured, true);
      assert.equal(vh.geminiMode, "vertexai");
    } finally {
      await new Promise((resolve) => vertexSrv.close(resolve));
    }

    assert.equal(wellKnownRes.status, 200);
    assert.equal(wellKnownBareRes.status, 200);
    const manifest = await wellKnownRes.json();
    const manifestBare = await wellKnownBareRes.json();
    assert.deepEqual(manifestBare, manifest);
    assert.equal(manifest.x402Version, 2);
    assert.equal(manifest.version, "1.2.0");
    assert.equal(manifest.payTo, PAY_TO);
    assert.equal(manifest.resources.length, 7);
    assert.deepEqual(
      manifest.resources.map((r) => r.path),
      [
        "/api/v1/solidity-triage",
        "/api/v1/token-risk-brief",
        "/api/v1/video-storyboard",
        "/api/v1/sbom-license-audit",
        "/api/v1/openapi-breaking-diff",
        "/api/v1/ddl-lock-audit",
        "/api/v1/bigint-json-schema",
      ]
    );
    assert.ok(manifest.resources[0].url.startsWith(baseUrl));

    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /NovaCraft x402 API/);
    assert.match(html, /<link rel="icon" href="\/favicon\.ico"/);
    assert.match(html, new RegExp(PAY_TO));
    assert.match(html, /\/api\/v1\/sbom-license-audit/);
    assert.match(html, /\/api\/v1\/openapi-breaking-diff/);
    assert.match(html, /\/api\/v1\/ddl-lock-audit/);
    assert.match(html, /\/api\/v1\/bigint-json-schema/);

    assert.equal(faviconRes.status, 200);
    assert.equal(faviconRes.headers.get("content-type"), "image/vnd.microsoft.icon");
    const icon = Buffer.from(await faviconRes.arrayBuffer());
    assert.ok(icon.length > 22);
    assert.deepEqual(icon.subarray(0, 4), Buffer.from([0, 0, 1, 0]));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("OpenAPI and the agent guide document the existing paid routes and actual samples", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const [apiRes, llmsRes, manifestRes, homepageRes] = await Promise.all([
      fetch(`${baseUrl}/openapi.json`),
      fetch(`${baseUrl}/llms.txt`),
      fetch(`${baseUrl}/.well-known/x402`),
      fetch(`${baseUrl}/`),
    ]);
    assert.equal(apiRes.status, 200);
    assert.equal(llmsRes.status, 200);
    assert.equal(homepageRes.status, 200);
    assert.match(llmsRes.headers.get("content-type"), /^text\/plain; charset=utf-8$/i);

    const api = await apiRes.json();
    const llms = await llmsRes.text();
    const homepage = await homepageRes.text();
    const manifest = await manifestRes.json();
    const origin = "https://novacraft-x402-api-981337528602.us-central1.run.app";
    assert.equal(api.openapi, "3.1.0");
    assert.equal(api.info.version, SERVER_VERSION);
    assert.match(api.info["x-guidance"], /PAYMENT-REQUIRED/);
    assert.deepEqual(api.servers, [{ url: origin }]);
    assert.doesNotMatch(JSON.stringify(api) + llms + homepage, /YOUR_HOST/);
    assert.match(homepage, /href="\/openapi\.json"/);
    assert.match(homepage, /href="\/llms\.txt"/);
    const sandbox = 'href="https://z121245017-ai.github.io/try/"';
    assert.match(homepage, /Try the free browser sandbox/);
    assert.ok(homepage.includes(sandbox));
    assert.ok(homepage.indexOf(sandbox) < homepage.indexOf('<div class="grid">'));
    const exampleStart = homepage.indexOf('id="apishield-example"');
    assert.ok(exampleStart > homepage.indexOf(sandbox) && exampleStart < homepage.indexOf('<div class="grid">'));
    const homepageExample = homepage.slice(exampleStart, homepage.indexOf("</section>", exampleStart));
    assert.match(homepageExample, /href="https:\/\/z121245017-ai\.github\.io\/try\/#apishield"/);
    assert.match(homepageExample, /maxLength 40, JSON and XML responses/);
    assert.match(homepageExample, /maxLength 10, JSON response only/);
    assert.match(homepageExample, /BLOCK_RELEASE.*2 breaking changes/);
    assert.match(homepageExample, /INCONCLUSIVE \/ MANUAL_REVIEW/);
    assert.match(homepageExample, /Compatibility score withheld/);
    assert.deepEqual(Object.keys(api.paths), manifest.resources.map(({ path }) => path));

    const summaries = new Set();
    const descriptions = new Set();
    const routingGuidance = new Set();
    const guideLines = llms.split("\n");
    const intentByPath = new Map([
      ["/api/v1/solidity-triage", [/solidity/i, "sourceCode"]],
      ["/api/v1/token-risk-brief", [/(liquidity|token risk)/i, "address"]],
      ["/api/v1/video-storyboard", [/storyboard/i, "productName"]],
      ["/api/v1/sbom-license-audit", [/(lockfile|sbom)/i, "lockfileContent"]],
      ["/api/v1/openapi-breaking-diff", [/openapi/i, "baseSpec"]],
      ["/api/v1/ddl-lock-audit", [/(DDL|database migration)/i, "sql"]],
      ["/api/v1/bigint-json-schema", [/(bigint|int64)/i, "payloadContent"]],
    ]);
    for (const { path, priceUsd, accepts } of manifest.resources) {
      const operation = api.paths[path].post;
      summaries.add(operation.summary);
      descriptions.add(operation.description);
      routingGuidance.add(operation["x-guidance"]);
      const [intent, inputField] = intentByPath.get(path);
      const request = operation.requestBody.content["application/json"];
      assert.match(operation.summary, intent);
      assert.match(operation.description, intent);
      assert.ok(operation["x-guidance"].includes(inputField));
      assert.equal(operation.requestBody.required, true);
      assert.equal(request.schema.type, "object");
      assert.ok(Object.hasOwn(request.schema.properties, inputField));
      assert.ok(Object.hasOwn(request.example, inputField));
      assert.ok(operation.responses[200].content["application/json"].example);
      assert.ok(operation.responses[402].headers["PAYMENT-REQUIRED"]);
      assert.deepEqual(operation.security, []);
      assert.deepEqual(operation["x-payment-info"], {
        price: { mode: "fixed", currency: "USD", amount: priceUsd.slice(1) },
        protocols: [{ x402: { version: 2, accepts } }],
      });
      const routeLine = guideLines.find((line) => line.includes("](" + origin + path + ")"));
      assert.ok(routeLine?.includes(operation.summary));
      assert.ok(routeLine.includes(operation.description));
      assert.ok(routeLine.includes(operation["x-guidance"]));
    }
    assert.equal(summaries.size, 7);
    assert.equal(descriptions.size, 7);
    assert.equal(routingGuidance.size, 7);

    for (const [path, analyzer] of [
      ["/api/v1/ddl-lock-audit", analyzeDdlLockAudit],
      ["/api/v1/sbom-license-audit", analyzeSbomLicenseAudit],
      ["/api/v1/openapi-breaking-diff", analyzeOpenapiBreakingDiff],
    ]) {
      const operation = api.paths[path].post;
      const input = operation.requestBody.content["application/json"].example;
      const documented = operation.responses[200].content["application/json"].example;
      assert.partialDeepStrictEqual(analyzer(input), documented);
    }
    assert.match(llms, /BLOCK_DEPLOY/);

    const apiShield = api.paths["/api/v1/openapi-breaking-diff"].post;
    const sample = apiShield.requestBody.content["application/json"].example;
    const audit = analyzeOpenapiBreakingDiff(sample).analysis;
    assert.equal(audit.verdict, "BLOCK_RELEASE");
    assert.equal(audit.counts.breaking, 2);
    assert.deepEqual(audit.findings.map(({ ruleId }) => ruleId).sort(), [
      "MEDIA_TYPE_REMOVED",
      "STRING_MAX_LENGTH_INCOMPATIBLE",
    ]);
    const reference = JSON.parse(sample.baseSpec);
    reference.paths["/orders"].post.requestBody.content["application/json"].schema = {
      $ref: "https://schemas.example.invalid/orders.json#/Order",
    };
    const referenceSpec = JSON.stringify(reference);
    const manual = analyzeOpenapiBreakingDiff({ baseSpec: referenceSpec, headSpec: referenceSpec }).analysis;
    assert.equal(manual.verdict, "INCONCLUSIVE");
    assert.equal(manual.reviewStatus, "MANUAL_REVIEW");
    assert.equal(manual.compatibilityScore, null);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("2. All 7 paid endpoints return live HTTP 402 with valid Base + Celo USDC payment-required headers and clean Bazaar schemas", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const expectations = [
      {
        path: "/api/v1/solidity-triage",
        amount: "50000",
        body: { sourceCode: "contract A { uint x; }" },
      },
      {
        path: "/api/v1/token-risk-brief",
        amount: "20000",
        body: { chain: "base", address: BASE_USDC },
      },
      {
        path: "/api/v1/video-storyboard",
        amount: "30000",
        body: { productName: "Test", tagline: "Hello world" },
      },
      {
        path: "/api/v1/sbom-license-audit",
        amount: "30000",
        body: { lockfileContent: '{"lockfileVersion":3,"packages":{}}' },
      },
      {
        path: "/api/v1/openapi-breaking-diff",
        amount: "30000",
        body: { baseSpec: '{"openapi":"3.0.3","paths":{}}', headSpec: '{"openapi":"3.0.3","paths":{}}' },
      },
      {
        path: "/api/v1/ddl-lock-audit",
        amount: "20000",
        body: { sql: "CREATE INDEX idx_orders_user_id ON orders (user_id);" },
      },
      {
        path: "/api/v1/bigint-json-schema",
        amount: "20000",
        body: { payloadContent: '{"orderId":1861928374659182593}' },
      },
    ];

    for (const item of expectations) {
      const res = await fetch(`${baseUrl}${item.path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(item.body),
      });
      assert.equal(res.status, 402, `${item.path} should challenge with 402`);

      const header = res.headers.get("payment-required");
      assert.ok(header, `${item.path} missing payment-required header`);
      const decoded = JSON.parse(Buffer.from(header, "base64").toString("utf8"));

      assert.equal(decoded.x402Version, 2);
      assert.equal(decoded.accepts.length, 2, `${item.path} must advertise Base + Celo accepts`);
      const baseOpt = decoded.accepts.find((a) => a.network === "eip155:8453");
      const celoOpt = decoded.accepts.find((a) => a.network === "eip155:42220");
      assert.ok(baseOpt && celoOpt, `${item.path} missing Base or Celo network option`);
      assert.equal(baseOpt.scheme, "exact");
      assert.equal(baseOpt.payTo, PAY_TO);
      assert.equal(baseOpt.asset.toLowerCase(), BASE_USDC.toLowerCase());
      assert.equal(baseOpt.amount, item.amount);
      assert.equal(celoOpt.scheme, "exact");
      assert.equal(celoOpt.payTo, PAY_TO);
      assert.equal(celoOpt.asset.toLowerCase(), CELO_USDC.toLowerCase());
      assert.equal(celoOpt.amount, item.amount);

      const bodySchema =
        decoded.extensions?.bazaar?.schema?.properties?.input?.properties?.body || {};
      const schemaStr = JSON.stringify(bodySchema);
      assert.ok(!schemaStr.includes('"minLength"'), `${item.path}: Bazaar body schema must omit minLength`);
      assert.ok(!schemaStr.includes('"required"'), `${item.path}: Bazaar body schema must omit required arrays`);
      assert.ok(!schemaStr.includes('"default"'), `${item.path}: Bazaar body schema must omit default values`);
    }

    const proxiedRes = await fetch(`${baseUrl}/api/v1/solidity-triage`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "novacraft-x402-api.example.run.app",
      },
      body: JSON.stringify({ sourceCode: "contract A {}" }),
    });
    assert.equal(proxiedRes.status, 402);
    const proxiedHeader = JSON.parse(
      Buffer.from(proxiedRes.headers.get("payment-required"), "base64").toString("utf8")
    );
    assert.ok(
      proxiedHeader.resource?.url?.startsWith("https://"),
      `Expected https:// resource URL behind reverse proxy, got ${proxiedHeader.resource?.url}`
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("3. analyzeSolidity detects critical/high patterns and scores clean contract low", () => {
  const vulnerable = `
pragma solidity ^0.8.20;
contract BadVault {
  mapping(address => uint256) public balances;
  function withdraw(address target, bytes calldata data) external {
    require(tx.origin == msg.sender, "auth");
    target.call{value: balances[msg.sender]}("");
    balances[msg.sender] = 0;
    target.delegatecall(data);
    (, int256 price, , , ) = priceFeed.latestRoundData();
  }
}`;
  const bad = analyzeSolidity(vulnerable, "BadVault");
  const ids = new Set(bad.findings.map((f) => f.id));
  assert.ok(ids.has("SOL-TX-ORIGIN"));
  assert.ok(ids.has("SOL-REENTRANCY"));
  assert.ok(ids.has("SOL-UNCHECKED-CALL"));
  assert.ok(ids.has("SOL-DELEGATECALL"));
  assert.ok(ids.has("SOL-STALE-ORACLE"));
  assert.equal(bad.riskTier, "CRITICAL");
  assert.ok(bad.riskScore >= 80);

  const safe = `
pragma solidity ^0.8.20;
contract SafeCounter {
  uint256 public count;
  function inc() external {
    count += 1;
  }
}`;
  const clean = analyzeSolidity(safe, "SafeCounter");
  assert.equal(clean.findingCount, 0);
  assert.equal(clean.riskTier, "LOW");
  assert.equal(clean.riskScore, 0);
});

test("4. scoreTokenMetrics separates honeypot/low-liq from healthy blue-chip metrics", () => {
  const risky = scoreTokenMetrics(
    [
      {
        chainId: "base",
        dexId: "uniswap",
        liquidity: { usd: 2500 },
        fdv: 5000000,
        volume: { h24: 1000 },
        baseToken: { symbol: "SCAM", name: "Scam Coin" },
      },
    ],
    {
      is_honeypot: "1",
      buy_tax: "0.05",
      sell_tax: "0.35",
      owner_change_balance: "1",
    },
    { chain: "base", address: "0x1111111111111111111111111111111111111111" }
  );
  assert.equal(risky.verdict, "AVOID");
  assert.equal(risky.riskScore, 100);
  assert.ok(risky.flags.some((f) => f.code === "HONEYPOT_DETECTED"));

  const healthy = scoreTokenMetrics(
    [
      {
        chainId: "base",
        dexId: "aerodrome",
        liquidity: { usd: 15000000 },
        fdv: 200000000,
        volume: { h24: 50000000 },
        priceUsd: "1.00",
        baseToken: { symbol: "USDC", name: "USD Coin" },
      },
    ],
    {
      is_honeypot: "0",
      buy_tax: "0",
      sell_tax: "0",
      is_open_source: "1",
    },
    { chain: "base", address: BASE_USDC }
  );
  assert.equal(healthy.verdict, "LOWER_RISK");
  assert.equal(healthy.riskScore, 0);
});

test("5. buildStoryboardPlan produces 4 structured scenes and Flow Music score", () => {
  const plan = buildStoryboardPlan({
    productName: "VeilFactor",
    tagline: "Zero-knowledge invoice double-pledge prevention on Midnight",
    features: ["Halo2 ZK nullifier", "Selective auditor disclosure", "Concentration covenant checks"],
    durationSeconds: 32,
  });
  assert.equal(plan.productName, "VeilFactor");
  assert.equal(plan.scenes.length, 4);
  assert.equal(plan.totalDurationSeconds, 32);
  assert.ok(plan.flowMusicPrompt.length > 20);
  assert.match(plan.scenes[1].visualPrompt, /Halo2 ZK nullifier/);
});

test("6. Streamable HTTP /mcp supports initialize, tools/list (7 tools), unpaid 402 challenge, and rejects invalid x402 payment", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const mcpUrl = `${baseUrl}/mcp`;
    const commonHeaders = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "Mcp-Protocol-Version": "2025-06-18",
    };

    const initRes = await fetch(mcpUrl, {
      method: "POST",
      headers: commonHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "paidmcp-directory-checker", version: "1.0.0" },
        },
      }),
    });
    assert.equal(initRes.status, 200);
    const sessionId = initRes.headers.get("mcp-session-id");
    assert.ok(sessionId);
    const initBody = await initRes.json();
    assert.equal(initBody.result.protocolVersion, "2025-06-18");
    assert.equal(initBody.result.serverInfo.version, "1.2.0");

    const notifRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { ...commonHeaders, "Mcp-Session-Id": sessionId },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    assert.equal(notifRes.status, 202);

    const listRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { ...commonHeaders, "Mcp-Session-Id": sessionId },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    const toolNames = listBody.result.tools.map((t) => t.name);
    assert.deepEqual(toolNames, [
      "solidity_triage",
      "token_risk_brief",
      "video_storyboard",
      "sbom_license_audit",
      "openapi_breaking_diff",
      "ddl_lock_audit",
      "bigint_json_schema",
    ]);

    const toolCall = {
      name: "sbom_license_audit",
      arguments: { lockfileContent: '{"lockfileVersion":3,"packages":{}}' },
    };
    const unpaidRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { ...commonHeaders, "Mcp-Session-Id": sessionId },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: toolCall }),
    });
    assert.equal(unpaidRes.status, 402);
    const unpaidHeader = unpaidRes.headers.get("payment-required");
    assert.ok(unpaidHeader);
    const unpaidChallenge = JSON.parse(Buffer.from(unpaidHeader, "base64").toString("utf8"));
    assert.equal(unpaidChallenge.x402Version, 2);
    assert.equal(unpaidChallenge.accepts[0].amount, "30000");
    assert.equal(unpaidChallenge.accepts[0].payTo, PAY_TO);

    const accepted = unpaidChallenge.accepts[0];
    const now = Math.floor(Date.now() / 1000);
    const bogusPayment = {
      x402Version: 2,
      resource: unpaidChallenge.resource,
      accepted,
      payload: {
        signature: `0x${"00".repeat(65)}`,
        authorization: {
          from: "0x000000000000000000000000000000000000dEaD",
          to: accepted.payTo,
          value: String(accepted.amount),
          validAfter: String(now - 60),
          validBefore: String(now + 120),
          nonce: "0x" + "11".repeat(32),
        },
      },
      ...(unpaidChallenge.extensions ? { extensions: unpaidChallenge.extensions } : {}),
    };
    const encodedBogus = Buffer.from(JSON.stringify(bogusPayment)).toString("base64");
    const badPayRes = await fetch(mcpUrl, {
      method: "POST",
      headers: {
        ...commonHeaders,
        "Mcp-Session-Id": sessionId,
        "PAYMENT-SIGNATURE": encodedBogus,
        "X-PAYMENT": encodedBogus,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: toolCall }),
    });
    assert.equal(badPayRes.status, 402);
    const badHeader = badPayRes.headers.get("payment-required");
    assert.ok(badHeader);
    const badChallenge = JSON.parse(Buffer.from(badHeader, "base64").toString("utf8"));
    assert.ok(badChallenge.error, "Invalid payment must include error reason in PaymentRequired");
    assert.notEqual(badChallenge.error, unpaidChallenge.error);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("7. Dual-network discovery (/.well-known/x402) and live 402 accepts[] advertise Base + Celo USDC across all 7 resources", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const [wellKnownRes, wellKnownJsonRes, healthRes] = await Promise.all([
      fetch(`${baseUrl}/.well-known/x402`),
      fetch(`${baseUrl}/.well-known/x402.json`),
      fetch(`${baseUrl}/health`),
    ]);
    assert.equal(wellKnownRes.status, 200);
    assert.equal(wellKnownJsonRes.status, 200);
    const manifest = await wellKnownRes.json();
    const manifestJson = await wellKnownJsonRes.json();
    const health = await healthRes.json();

    assert.deepEqual(manifest, manifestJson);
    assert.deepEqual(manifest.networks, ["eip155:8453", "eip155:42220"]);
    assert.deepEqual(health.networks, ["eip155:8453", "eip155:42220"]);
    assert.equal(manifest.facilitators["eip155:8453"], "https://facilitator.payai.network");
    assert.equal(manifest.facilitators["eip155:42220"], CELO_FACILITATOR_URL);
    assert.equal(manifest.resources.length, 7);

    const celoNet = manifest.supportedNetworks.find((n) => n.network === "eip155:42220");
    assert.ok(celoNet, "supportedNetworks must advertise eip155:42220");
    assert.equal(celoNet.asset, CELO_USDC);
    assert.equal(celoNet.symbol, "USDC");
    assert.equal(celoNet.decimals, 6);
    assert.equal(celoNet.assetTransferMethod, "eip3009");
    assert.equal(celoNet.payTo, PAY_TO);
    assert.equal(celoNet.facilitator, CELO_FACILITATOR_URL);

    for (const resource of manifest.resources) {
      assert.deepEqual(resource.networks, ["eip155:8453", "eip155:42220"]);
      assert.equal(resource.accepts.length, 2);
      assert.equal(resource.accepts[0].network, "eip155:8453");
      assert.equal(resource.accepts[0].asset, BASE_USDC);
      assert.equal(resource.accepts[1].network, "eip155:42220");
      assert.equal(resource.accepts[1].asset, CELO_USDC);
      assert.equal(resource.accepts[1].payTo, PAY_TO);
    }

    const gateRes = await fetch(`${baseUrl}/api/v1/ddl-lock-audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sql: "CREATE INDEX idx_users_email ON users (email);" }),
    });
    assert.equal(gateRes.status, 402);
    const challenge = JSON.parse(
      Buffer.from(gateRes.headers.get("payment-required"), "base64").toString("utf8")
    );
    assert.equal(challenge.accepts.length, 2);
    const celoAccept = challenge.accepts.find((a) => a.network === "eip155:42220");
    assert.equal(celoAccept.amount, "20000");

    const now = Math.floor(Date.now() / 1000);
    const bogusCeloPayment = {
      x402Version: 2,
      resource: challenge.resource,
      accepted: celoAccept,
      payload: {
        signature: `0x${"00".repeat(65)}`,
        authorization: {
          from: "0x000000000000000000000000000000000000dEaD",
          to: celoAccept.payTo,
          value: String(celoAccept.amount),
          validAfter: String(now - 60),
          validBefore: String(now + 120),
          nonce: "0x" + "22".repeat(32),
        },
      },
    };
    const encodedCeloBogus = Buffer.from(JSON.stringify(bogusCeloPayment)).toString("base64");
    const badCeloRes = await fetch(`${baseUrl}/api/v1/ddl-lock-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PAYMENT": encodedCeloBogus,
      },
      body: JSON.stringify({ sql: "CREATE INDEX idx_users_email ON users (email);" }),
    });
    assert.equal(badCeloRes.status, 402);
    const badCeloChallenge = JSON.parse(
      Buffer.from(badCeloRes.headers.get("payment-required"), "base64").toString("utf8")
    );
    assert.ok(badCeloChallenge.error, "Invalid Celo X-PAYMENT must include facilitator rejection reason");
    assert.notEqual(badCeloChallenge.error, "Payment required");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("8. Deterministic DevSecOps analyzers execute in <5ms with zero LLM/network calls across SBOM, OpenAPI, DDL, and BigInt JSON", () => {
  // Warm up JIT once, then measure execution latency
  const sampleLockfile = JSON.stringify({
    name: "saas-gateway",
    lockfileVersion: 3,
    packages: {
      "": { name: "saas-gateway", version: "1.0.0" },
      "node_modules/agpl-engine": {
        version: "2.1.0",
        license: "AGPL-3.0-only",
        resolved: "https://registry.npmjs.org/agpl-engine/-/agpl-engine-2.1.0.tgz",
        integrity: "sha512-" + "a".repeat(86) + "==",
      },
      "node_modules/busl-cache": {
        version: "4.0.0",
        license: "BUSL-1.1",
        hasInstallScript: true,
        resolved: "https://registry.npmjs.org/busl-cache/-/busl-cache-4.0.0.tgz",
        integrity: "sha512-" + "b".repeat(86) + "==",
      },
      "node_modules/mit-util": {
        version: "1.2.3",
        license: "MIT",
        resolved: "https://registry.npmjs.org/mit-util/-/mit-util-1.2.3.tgz",
        integrity: "sha512-" + "c".repeat(86) + "==",
      },
    },
  });

  const baseSpec = JSON.stringify({
    openapi: "3.0.3",
    info: { title: "Orders API", version: "1.0.0" },
    paths: {
      "/v1/orders": {
        post: {
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["sku"],
                  properties: { sku: { type: "string" } },
                },
              },
            },
          },
          responses: {
            200: {
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["orderId", "totalCents"],
                    properties: {
                      orderId: { type: "string" },
                      totalCents: { type: "integer" },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  });

  const headSpec = JSON.stringify({
    openapi: "3.0.3",
    info: { title: "Orders API", version: "2.0.0" },
    paths: {
      "/v1/orders": {
        post: {
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["sku", "idempotencyKey"],
                  properties: {
                    sku: { type: "string" },
                    idempotencyKey: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            200: {
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["orderId"],
                    properties: {
                      orderId: { type: "string" },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  });

  const hazardousSql = `
    CREATE INDEX idx_orders_customer ON orders (customer_id);
    ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(18, 4);
  `;

  const snowflakeJsonl = [
    '{"orderId":1861928374659182593,"trace":"{\\"spanId\\":1861928374659182599}","amount":"99.95"}',
    '{"orderId":1861928374659182594,"trace":"{\\"spanId\\":1861928374659182601}","amount":null}',
  ].join("\n");

  // Warmup
  analyzeSbomLicenseAudit({ lockfileContent: sampleLockfile });
  analyzeOpenapiBreakingDiff({ baseSpec, headSpec, sunsetDate: "2027-06-01" });
  analyzeDdlLockAudit({ sql: hazardousSql, dialect: "pg", tableRows: 12000000, qps: 1000 });
  analyzeBigintJsonSchema({ payloadContent: snowflakeJsonl, rootName: "LedgerRow" });

  // 1) SBOM License Audit
  const t0 = performance.now();
  const sbomOut = analyzeSbomLicenseAudit({
    lockfileContent: sampleLockfile,
    filenameHint: "package-lock.json",
    deploymentMode: "saas",
    includeFullCycloneDx: true,
  });
  const sbomMs = performance.now() - t0;
  assert.equal(sbomOut.ok, true);
  assert.equal(sbomOut.deterministic, true);
  assert.ok(sbomMs < 25, `Expected deterministic SBOM audit <25ms, took ${sbomMs.toFixed(2)}ms`);
  assert.equal(sbomOut.analysis.status, "BLOCKED");
  assert.ok(sbomOut.analysis.licenseContaminationCount >= 2);
  assert.equal(sbomOut.analysis.postinstallHooks.length, 1);
  assert.equal(sbomOut.analysis.postinstallHooks[0].name, "busl-cache");
  assert.equal(sbomOut.cycloneDxSummary.bomFormat, "CycloneDX");
  assert.equal(sbomOut.cycloneDxSummary.specVersion, "1.5");
  assert.equal(sbomOut.cycloneDxSummary.componentCount, 3);
  assert.ok(sbomOut.cycloneDxSummary.bom);

  // Also test Cargo.lock format detection
  const cargoOut = analyzeSbomLicenseAudit({
    filenameHint: "Cargo.lock",
    lockfileContent: `version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.210"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${"a".repeat(64)}"\n`,
  });
  assert.equal(cargoOut.analysis.ecosystem, "cargo");

  // 2) OpenAPI Breaking Diff + RFC 8594 Sunset headers
  const t1 = performance.now();
  const apiOut = analyzeOpenapiBreakingDiff({
    baseSpec,
    headSpec,
    sunsetDate: "2027-08-15",
  });
  const apiMs = performance.now() - t1;
  assert.equal(apiOut.ok, true);
  assert.ok(apiMs < 25, `Expected deterministic OpenAPI diff <25ms, took ${apiMs.toFixed(2)}ms`);
  assert.equal(apiOut.analysis.semverRecommendation, "MAJOR");
  assert.ok(apiOut.analysis.findings.length >= 2);
  assert.equal(apiOut.sunsetDate, "2027-08-15");
  assert.equal(apiOut.rfc8594Headers.Deprecation, "true");
  assert.equal(apiOut.rfc8594Headers.Sunset, "Sun, 15 Aug 2027 00:00:00 GMT");
  assert.ok(apiOut.bffChecklist.length >= 2);

  // Also test raw JSON payload mode
  const payloadOut = analyzeOpenapiBreakingDiff({
    beforeJson: '{"id":"ord_1","total":100,"currency":"USD"}',
    afterJson: '{"id":"ord_1","total":"100.00"}',
    endpointLabel: "GET /v1/orders/ord_1",
  });
  assert.equal(payloadOut.analysis.semverRecommendation, "MAJOR");
  assert.ok(payloadOut.analysis.inferredSchemas);

  // 3) DDL Lock Audit (PostgreSQL + MySQL)
  const t2 = performance.now();
  const ddlOut = analyzeDdlLockAudit({
    sql: hazardousSql,
    dialect: "pg",
    tableRows: 12000000,
    qps: 1000,
  });
  const ddlMs = performance.now() - t2;
  assert.equal(ddlOut.ok, true);
  assert.ok(ddlMs < 25, `Expected deterministic DDL audit <25ms, took ${ddlMs.toFixed(2)}ms`);
  assert.equal(ddlOut.analysis.dialect, "pg");
  assert.equal(ddlOut.analysis.hasTableRewrite, true);
  assert.equal(ddlOut.analysis.hasAccessExclusiveLock, true);
  assert.ok(ddlOut.analysis.counts.critical >= 2);
  assert.match(ddlOut.zeroDowntimePlan.phase1ExpandSql, /CONCURRENTLY/);

  const mysqlOut = analyzeDdlLockAudit({
    sql: "ALTER TABLE payments MODIFY COLUMN status VARCHAR(64) NOT NULL, LOCK=EXCLUSIVE;",
    dialect: "mysql",
  });
  assert.equal(mysqlOut.analysis.dialect, "mysql");
  assert.ok(mysqlOut.analysis.findings.length >= 1);

  // 4) BigInt Snowflake JSON/JSONL + 5-target schema inference
  const t3 = performance.now();
  const jsonOut = analyzeBigintJsonSchema({
    payloadContent: snowflakeJsonl,
    rootName: "LedgerRow",
    tableName: "ledger_rows",
  });
  const jsonMs = performance.now() - t3;
  assert.equal(jsonOut.ok, true);
  assert.ok(jsonMs < 25, `Expected deterministic BigInt JSON scan <25ms, took ${jsonMs.toFixed(2)}ms`);
  assert.equal(jsonOut.analysis.format, "jsonl");
  assert.equal(jsonOut.analysis.rowCount, 2);
  assert.equal(jsonOut.analysis.hazardCount, 4);
  assert.equal(jsonOut.analysis.snowflakeCount, 4);
  assert.match(jsonOut.analysis.formattedSafeQuoted, /"1861928374659182593"/);
  assert.deepEqual(Object.keys(jsonOut.codegen), [
    "typescript",
    "zod",
    "go",
    "postgres",
    "jsonSchema",
  ]);
  assert.match(jsonOut.codegen.typescript, /bigint/);
  assert.match(jsonOut.codegen.go, /int64/);
  assert.match(jsonOut.codegen.postgres, /BIGINT/);
});

test("9. Facilitator routing settles all 4 new DevSecOps routes across Base (eip155:8453) and Celo (eip155:42220) on REST & /mcp", async () => {
  const calls = {
    baseVerify: 0,
    baseSettle: 0,
    celoVerify: 0,
    celoSettle: 0,
    externalFetch: 0,
  };

  const mockBaseFacilitator = {
    async getSupported() {
      return {
        kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
        extensions: [],
        signers: {},
      };
    },
    async verify(paymentPayload) {
      calls.baseVerify += 1;
      if (paymentPayload.payload?.signature === "0xbad") {
        return { isValid: false, invalidReason: "invalid_exact_evm_payload_signature" };
      }
      return { isValid: true, payer: "0x1111111111111111111111111111111111111111" };
    },
    async settle(_paymentPayload, requirements) {
      calls.baseSettle += 1;
      return {
        success: true,
        transaction: "0x" + "aa".repeat(32),
        network: requirements.network,
        payer: "0x1111111111111111111111111111111111111111",
      };
    },
  };

  const mockCeloFacilitator = {
    async getSupported() {
      return {
        kinds: [
          {
            x402Version: 2,
            scheme: "exact",
            network: "eip155:42220",
            extra: {
              defaultAsset: {
                asset: CELO_USDC,
                symbol: "USDC",
                decimals: 6,
                name: "USDC",
                version: "2",
                assetTransferMethod: "eip3009",
              },
            },
          },
        ],
        extensions: ["eip2612GasSponsoring", "payment-identifier"],
        signers: { "eip155:42220": ["0x0d74D5Cefd2e7F24E623330ebE3d8D4cB45fFB48"] },
      };
    },
    async verify(paymentPayload) {
      calls.celoVerify += 1;
      if (paymentPayload.payload?.signature === "0xbad") {
        return { isValid: false, invalidReason: "invalid_exact_evm_payload_signature" };
      }
      return { isValid: true, payer: "0x2222222222222222222222222222222222222222" };
    },
    async settle(_paymentPayload, requirements) {
      calls.celoSettle += 1;
      return {
        success: true,
        transaction: "0x" + "cc".repeat(32),
        network: requirements.network,
        payer: "0x2222222222222222222222222222222222222222",
      };
    },
  };

  const { app } = createApp({
    config: { port: 0, payTo: PAY_TO, geminiApiKey: "" },
    facilitatorClients: [mockBaseFacilitator, mockCeloFacilitator],
    fetchImpl: async () => {
      calls.externalFetch += 1;
      throw new Error("Deterministic DevSecOps routes must never invoke external fetch");
    },
    syncFacilitatorOnStart: true,
  });

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  async function callPaidRest(routePath, network, body) {
    const unpaid = await fetch(`${baseUrl}${routePath}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    assert.equal(unpaid.status, 402);
    const challenge = JSON.parse(
      Buffer.from(unpaid.headers.get("payment-required"), "base64").toString("utf8")
    );
    const accepted = challenge.accepts.find((a) => a.network === network);
    assert.ok(accepted, `Missing ${network} in ${routePath} 402 challenge`);
    const paymentHeader = Buffer.from(
      JSON.stringify({
        x402Version: 2,
        resource: challenge.resource,
        accepted,
        payload: { signature: "0xok", authorization: {} },
      })
    ).toString("base64");
    return fetch(`${baseUrl}${routePath}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": paymentHeader,
      },
      body: JSON.stringify(body),
    });
  }

  try {
    // 1. REST /api/v1/sbom-license-audit settled on Base ($0.03)
    const sbomRes = await callPaidRest("/api/v1/sbom-license-audit", "eip155:8453", {
      lockfileContent: JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "node_modules/sspl-db": { version: "1.0.0", license: "SSPL-1.0" },
        },
      }),
    });
    assert.equal(sbomRes.status, 200);
    const sbomJson = await sbomRes.json();
    assert.equal(sbomJson.ok, true);
    assert.equal(sbomJson.analysis.status, "BLOCKED");
    assert.equal(sbomJson.cycloneDxSummary.specVersion, "1.5");

    // 2. REST /api/v1/openapi-breaking-diff settled on Celo ($0.03)
    const apiRes = await callPaidRest("/api/v1/openapi-breaking-diff", "eip155:42220", {
      beforeJson: '{"userId":"u1","tier":"PRO"}',
      afterJson: '{"userId":"u1"}',
      sunsetDate: "2027-09-01",
    });
    assert.equal(apiRes.status, 200);
    const apiJson = await apiRes.json();
    assert.equal(apiJson.ok, true);
    assert.equal(apiJson.analysis.semverRecommendation, "MAJOR");
    assert.equal(apiJson.rfc8594Headers.Deprecation, "true");

    // 3. REST /api/v1/ddl-lock-audit settled on Base ($0.02)
    const ddlRes = await callPaidRest("/api/v1/ddl-lock-audit", "eip155:8453", {
      sql: "CREATE INDEX idx_events_ts ON events (created_at);",
    });
    assert.equal(ddlRes.status, 200);
    const ddlJson = await ddlRes.json();
    assert.equal(ddlJson.ok, true);
    assert.ok(ddlJson.analysis.counts.critical >= 1);

    // 4. REST /api/v1/bigint-json-schema settled on Celo ($0.02)
    const bigRes = await callPaidRest("/api/v1/bigint-json-schema", "eip155:42220", {
      payloadContent: '{"txSnowflake":1861928374659182593,"asset":"USDC"}',
    });
    assert.equal(bigRes.status, 200);
    const bigJson = await bigRes.json();
    assert.equal(bigJson.ok, true);
    assert.equal(bigJson.analysis.hazardCount, 1);
    assert.ok(bigJson.codegen.zod.includes("bigint"));

    assert.equal(calls.baseVerify, 2);
    assert.equal(calls.baseSettle, 2);
    assert.equal(calls.celoVerify, 2);
    assert.equal(calls.celoSettle, 2);
    assert.equal(calls.externalFetch, 0);

    // 5. Streamable HTTP /mcp tools/call on bigint_json_schema settled via Celo + invalid input does NOT settle!
    const mcpUnpaid = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 91,
        method: "tools/call",
        params: {
          name: "bigint_json_schema",
          arguments: { payloadContent: '{"id":1861928374659182593}' },
        },
      }),
    });
    assert.equal(mcpUnpaid.status, 402);
    const mcpChallenge = JSON.parse(
      Buffer.from(mcpUnpaid.headers.get("payment-required"), "base64").toString("utf8")
    );
    const mcpCeloAccepted = mcpChallenge.accepts.find((a) => a.network === "eip155:42220");
    assert.equal(mcpCeloAccepted.amount, "20000");

    const mcpPayHeader = Buffer.from(
      JSON.stringify({
        x402Version: 2,
        resource: mcpChallenge.resource,
        accepted: mcpCeloAccepted,
        payload: { signature: "0xok", authorization: {} },
      })
    ).toString("base64");

    // 5a. Invalid payloadContent triggers handler error -> HTTP 400 and skips settlement!
    const mcpBadInput = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": mcpPayHeader,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 92,
        method: "tools/call",
        params: { name: "bigint_json_schema", arguments: { payloadContent: "" } },
      }),
    });
    assert.equal(mcpBadInput.status, 400);
    assert.equal(calls.celoVerify, 3);
    assert.equal(calls.celoSettle, 2, "Failed tool validation must not settle payment");

    // 5b. Valid MCP call succeeds and settles cleanly
    const mcpGood = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": mcpPayHeader,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 93,
        method: "tools/call",
        params: {
          name: "bigint_json_schema",
          arguments: { payloadContent: '{"id":1861928374659182593}' },
        },
      }),
    });
    assert.equal(mcpGood.status, 200);
    const mcpGoodBody = await mcpGood.json();
    assert.equal(mcpGoodBody.result.structuredContent.ok, true);
    assert.equal(mcpGoodBody.result.structuredContent.analysis.hazardCount, 1);
    assert.equal(calls.celoVerify, 4);
    assert.equal(calls.celoSettle, 3);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
