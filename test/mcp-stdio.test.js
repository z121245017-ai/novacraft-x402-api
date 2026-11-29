import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  STDIO_INSTRUCTIONS,
  STDIO_MCP_TOOLS,
  STDIO_SERVER_VERSION,
  createStdioRpcHandler,
} from "../src/mcp-stdio.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STDIO_SCRIPT = path.resolve(__dirname, "..", "src", "mcp-stdio.js");
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const CELO_USDC = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C";

function runStdioChild(framing, messages) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [STDIO_SCRIPT], {
      env: { ...process.env, GEMINI_API_KEY: "", GOOGLE_GENAI_USE_VERTEXAI: "false" },
      stdio: ["pipe", "pipe", "pipe"],
    });

    let stdoutBuf = Buffer.alloc(0);
    let stderrStr = "";

    child.stdout.on("data", (chunk) => {
      stdoutBuf = Buffer.concat([stdoutBuf, chunk]);
    });
    child.stderr.on("data", (chunk) => {
      stderrStr += chunk.toString("utf8");
    });
    child.on("error", reject);

    child.on("close", (code) => {
      if (code !== 0) {
        return reject(new Error(`mcp-stdio exited with ${code}: ${stderrStr}`));
      }
      try {
        if (framing === "ndjson") {
          const replies = stdoutBuf
            .toString("utf8")
            .split("\n")
            .map((l) => l.trim())
            .filter(Boolean)
            .map((l) => JSON.parse(l));
          return resolve(replies);
        }

        const replies = [];
        let cursor = 0;
        while (cursor < stdoutBuf.length) {
          const sepIdx = stdoutBuf.indexOf("\r\n\r\n", cursor);
          if (sepIdx === -1) break;
          const header = stdoutBuf.subarray(cursor, sepIdx).toString("utf8");
          const m = header.match(/Content-Length:\s*(\d+)/i);
          assert.ok(m, `Expected Content-Length header, got: ${header}`);
          const len = Number(m[1]);
          const start = sepIdx + 4;
          const body = stdoutBuf.subarray(start, start + len).toString("utf8");
          replies.push(JSON.parse(body));
          cursor = start + len;
        }
        resolve(replies);
      } catch (err) {
        reject(err);
      }
    });

    for (const msg of messages) {
      const json = JSON.stringify(msg);
      if (framing === "ndjson") {
        child.stdin.write(`${json}\n`);
      } else {
        const payload = Buffer.from(json, "utf8");
        child.stdin.write(`Content-Length: ${payload.length}\r\n\r\n`);
        child.stdin.write(payload);
      }
    }
    child.stdin.end();
  });
}

test("stdio 1. initialize, tools/list (8 tools), annotations, schemas, prompts, resources, and all 4 DevSecOps tools satisfy Glama inspector rules", async () => {
  const handle = createStdioRpcHandler({
    config: { geminiApiKey: "", useVertexAi: false },
    fetchImpl: async () => ({
      ok: true,
      async json() {
        return { pairs: [], result: {} };
      },
    }),
  });

  const initRes = await handle({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "glama", version: "1.0" },
    },
  });
  assert.equal(initRes.result.serverInfo.name, "novacraft-x402-api");
  assert.equal(initRes.result.serverInfo.version, STDIO_SERVER_VERSION);
  assert.equal(STDIO_SERVER_VERSION, "1.2.0");
  assert.ok(initRes.result.instructions.length >= 60);
  assert.equal(initRes.result.instructions, STDIO_INSTRUCTIONS);
  assert.deepEqual(initRes.result.capabilities, {
    tools: {},
    prompts: {},
    resources: {},
  });

  const notifRes = await handle({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(notifRes, null);

  const pingRes = await handle({ jsonrpc: "2.0", id: 2, method: "ping" });
  assert.deepEqual(pingRes.result, {});

  // tools/list exact 8 tools (1 catalog + 7 paid endpoints) + strict schemas + boolean annotations
  const toolsRes = await handle({ jsonrpc: "2.0", id: 3, method: "tools/list", params: {} });
  assert.equal(toolsRes.result.tools.length, 8);
  assert.deepEqual(
    toolsRes.result.tools.map((t) => t.name),
    [
      "x402_service_catalog",
      "solidity_triage",
      "token_risk_brief",
      "video_storyboard",
      "sbom_license_audit",
      "openapi_breaking_diff",
      "ddl_lock_audit",
      "bigint_json_schema",
    ]
  );
  for (const tool of STDIO_MCP_TOOLS) {
    assert.ok(tool.description.length >= 40, `${tool.name} description must be >= 40 chars`);
    assert.equal(tool.inputSchema.type, "object");
    assert.equal(
      tool.inputSchema.additionalProperties,
      false,
      `${tool.name} must enforce additionalProperties: false`
    );
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.destructiveHint, false);
    assert.equal(tool.annotations.idempotentHint, true);
    assert.equal(tool.annotations.openWorldHint, true);
  }

  // prompts/list & prompts/get
  const promptsList = await handle({ jsonrpc: "2.0", id: 4, method: "prompts/list", params: {} });
  assert.equal(promptsList.result.prompts.length, 4);
  const promptGet = await handle({
    jsonrpc: "2.0",
    id: 5,
    method: "prompts/get",
    params: {
      name: "devsecops-release-gate-review",
      arguments: { artifactType: "ddl" },
    },
  });
  assert.equal(promptGet.result.messages[0].role, "user");
  assert.match(promptGet.result.messages[0].content.text, /ddl_lock_audit/);

  const missingPrompt = await handle({
    jsonrpc: "2.0",
    id: 6,
    method: "prompts/get",
    params: { name: "nonexistent-prompt" },
  });
  assert.equal(missingPrompt.error.code, -32602);

  // resources/list & resources/read (Base + Celo x402 USDC pricing & .well-known/x402 spec)
  const resList = await handle({ jsonrpc: "2.0", id: 7, method: "resources/list", params: {} });
  assert.equal(resList.result.resources.length, 2);

  const manifestRead = await handle({
    jsonrpc: "2.0",
    id: 8,
    method: "resources/read",
    params: { uri: "x402://discovery/well-known-manifest" },
  });
  const parsedSpec = JSON.parse(manifestRead.result.contents[0].text);
  assert.equal(parsedSpec.x402Version, 2);
  assert.equal(parsedSpec.version, "1.2.0");
  assert.deepEqual(parsedSpec.networks, ["eip155:8453", "eip155:42220"]);
  assert.equal(parsedSpec.supportedNetworks[0].asset, BASE_USDC);
  assert.equal(parsedSpec.supportedNetworks[1].asset, CELO_USDC);
  assert.equal(parsedSpec.resources.length, 7);

  const pricingRead = await handle({
    jsonrpc: "2.0",
    id: 9,
    method: "resources/read",
    params: { uri: "x402://pricing/dual-network-usdc" },
  });
  assert.match(pricingRead.result.contents[0].text, /eip155:8453/);
  assert.match(pricingRead.result.contents[0].text, /eip155:42220/);
  assert.match(pricingRead.result.contents[0].text, /sbom_license_audit/);
  assert.match(pricingRead.result.contents[0].text, /openapi_breaking_diff/);
  assert.match(pricingRead.result.contents[0].text, /ddl_lock_audit/);
  assert.match(pricingRead.result.contents[0].text, /bigint_json_schema/);

  // tools/call across catalog + Solidity + 4 new deterministic DevSecOps tools
  const catCall = await handle({
    jsonrpc: "2.0",
    id: 10,
    method: "tools/call",
    params: { name: "x402_service_catalog", arguments: { networkFilter: "eip155:42220" } },
  });
  assert.equal(catCall.result.structuredContent.catalog.supportedNetworks.length, 1);
  assert.equal(catCall.result.structuredContent.catalog.resources.length, 7);

  const solCall = await handle({
    jsonrpc: "2.0",
    id: 11,
    method: "tools/call",
    params: {
      name: "solidity_triage",
      arguments: {
        contractName: "Demo",
        sourceCode: "pragma solidity ^0.8.20; contract Demo { function ok() external {} }",
      },
    },
  });
  assert.equal(solCall.result.structuredContent.ok, true);
  assert.equal(solCall.result.structuredContent.analysis.riskTier, "LOW");

  const sbomCall = await handle({
    jsonrpc: "2.0",
    id: 12,
    method: "tools/call",
    params: {
      name: "sbom_license_audit",
      arguments: {
        lockfileContent: JSON.stringify({
          lockfileVersion: 3,
          packages: { "node_modules/agpl-dep": { version: "1.0.0", license: "AGPL-3.0-only" } },
        }),
      },
    },
  });
  assert.equal(sbomCall.result.structuredContent.ok, true);
  assert.equal(sbomCall.result.structuredContent.analysis.status, "BLOCKED");
  assert.equal(sbomCall.result.structuredContent.cycloneDxSummary.specVersion, "1.5");

  const openapiCall = await handle({
    jsonrpc: "2.0",
    id: 13,
    method: "tools/call",
    params: {
      name: "openapi_breaking_diff",
      arguments: {
        beforeJson: '{"id":"1","status":"OK"}',
        afterJson: '{"id":"1"}',
      },
    },
  });
  assert.equal(openapiCall.result.structuredContent.ok, true);
  assert.equal(openapiCall.result.structuredContent.analysis.semverRecommendation, "MAJOR");

  const ddlCall = await handle({
    jsonrpc: "2.0",
    id: 14,
    method: "tools/call",
    params: {
      name: "ddl_lock_audit",
      arguments: { sql: "CREATE INDEX idx_t_a ON t (a);" },
    },
  });
  assert.equal(ddlCall.result.structuredContent.ok, true);
  assert.ok(ddlCall.result.structuredContent.analysis.counts.critical >= 1);

  const bigintCall = await handle({
    jsonrpc: "2.0",
    id: 15,
    method: "tools/call",
    params: {
      name: "bigint_json_schema",
      arguments: { payloadContent: '{"snowflake":1861928374659182593}' },
    },
  });
  assert.equal(bigintCall.result.structuredContent.ok, true);
  assert.equal(bigintCall.result.structuredContent.analysis.hazardCount, 1);
});

test("stdio 2. Child process node ./src/mcp-stdio.js handles both NDJSON and Content-Length framing cleanly", async () => {
  const sampleBatch = [
    {
      jsonrpc: "2.0",
      id: 101,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "mcp-proxy", version: "1.0.0" },
      },
    },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 102, method: "tools/list", params: {} },
    { jsonrpc: "2.0", id: 103, method: "prompts/list", params: {} },
    { jsonrpc: "2.0", id: 104, method: "resources/list", params: {} },
    { jsonrpc: "2.0", id: 105, method: "ping" },
  ];

  const [ndjsonReplies, framedReplies] = await Promise.all([
    runStdioChild("ndjson", sampleBatch),
    runStdioChild("content-length", sampleBatch),
  ]);

  for (const replies of [ndjsonReplies, framedReplies]) {
    assert.equal(replies.length, 5, "5 requests + 1 notification must yield 5 replies");
    assert.equal(replies[0].id, 101);
    assert.ok(replies[0].result.instructions.length >= 60);
    assert.equal(replies[1].id, 102);
    assert.equal(replies[1].result.tools.length, 8);
    assert.equal(replies[2].id, 103);
    assert.equal(replies[2].result.prompts.length, 4);
    assert.equal(replies[3].id, 104);
    assert.equal(replies[3].result.resources.length, 2);
    assert.equal(replies[4].id, 105);
    assert.deepEqual(replies[4].result, {});
  }
});
