# NovaCraft x402 API & Streamable HTTP MCP Server (`v1.2.0` • Base + Celo Mainnet USDC)

[![NovaCraft x402 API MCP Server](https://glama.ai/mcp/servers/z121245017-ai/novacraft-x402-api/badges/score.svg)](https://glama.ai/mcp/servers/z121245017-ai/novacraft-x402-api)
[![NovaCraft x402 API MCP Connector](https://glama.ai/mcp/connectors/app.run.us-central1.novacraft-x402-api-981337528602/nova-craft-x402-api/badges/score.svg)](https://glama.ai/mcp/connectors/app.run.us-central1.novacraft-x402-api-981337528602/nova-craft-x402-api)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-z121245017-ai-novacraft-x402-api-45c43e52/badge.svg)](https://www.tensorblock.co/mcp/servers/github-z121245017-ai-novacraft-x402-api-45c43e52)

> - **Interactive Browser Sandbox (6 Tools, Zero Upload)**: **[https://z121245017-ai.github.io/try/](https://z121245017-ai.github.io/try/)** — Free in-browser trial (`connect-src 'none'`) for the `LockShield`, `JsonSafe`, `ZeroLock`, `SeedMask`, `QrVault`, and `PdfVault/PixelVault` engines behind our DevSecOps routes.
> - **Pay-Per-Call vs Offline Pro License**: Call this gateway on demand at `$0.02–$0.05` `USDC`/request (Base & Celo), or unlock unlimited air-gapped single-file HTML Pro studios for local team workstations.
> - **Self-Serve Commercial Checkout**: Unlock single offline Pro studios (`$6.90–$9.90`) or the **8-in-1 Offline Developer Suite (`$29.00`)** via Base `USDC` / BSC `USDT` at **[https://z121245017-ai.github.io/try/](https://z121245017-ai.github.io/try/)**.

Pay-per-call **B2B DevSecOps**, **EVM smart-contract security**, **DEX/GoPlus token risk**, and **launch storyboard** gateway over **Streamable HTTP MCP (`/mcp`)**, **stdio MCP (`src/mcp-stdio.js`)**, and **REST** using **x402 v2** on **Base Mainnet (`eip155:8453`)** and **Celo Mainnet (`eip155:42220`)** USDC — no API keys, no subscriptions, no KYC. Payments settle directly to `0x445F7447532d3e9300194E289C7C023A5f3CFc9E` via **PayAI Facilitator** (`https://facilitator.payai.network`) for Base and the **Official Celo x402 Facilitator** (`https://api.x402.celo.org`) for Celo, with **Bazaar** discovery metadata.

基于 **Base Mainnet (`eip155:8453`)** 与 **Celo Mainnet (`eip155:42220`) USDC** 的双链按次付费 DevSecOps 与 Web3 安全网关（`v1.2.0`，共 **7 个付费端点**），同时提供 **Streamable HTTP MCP (`/mcp`)**、本地 **stdio MCP 桥接** 与 **REST API**：无需 API Key、无需订阅、免 KYC，直收钱包 `0x445F7447532d3e9300194E289C7C023A5f3CFc9E`，自动按 `PAYMENT-SIGNATURE` / `X-PAYMENT` 所选网络路由至 **PayAI Facilitator**（Base）或 **Celo 官方 x402 Facilitator**（`https://api.x402.celo.org`）。

---

## 1. Live Endpoints / 线上服务端点

- **Live Streamable HTTP MCP Endpoint (`/mcp`)**:
  `https://novacraft-x402-api-981337528602.us-central1.run.app/mcp`
  - Protocol: JSON-RPC 2.0 over Streamable HTTP (`POST /mcp`, MCP `2025-06-18`)
  - Free discovery methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`
  - Paid execution: `tools/call` enforces dual-network x402 USDC (`eip155:8453` Base + `eip155:42220` Celo) via `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` headers (and `X-PAYMENT` fallback)
- **Live Discovery & Health (Free / 免费)**:
  - Health & runtime config: `https://novacraft-x402-api-981337528602.us-central1.run.app/health`
  - x402 v2 service catalog: `https://novacraft-x402-api-981337528602.us-central1.run.app/.well-known/x402` & `/.well-known/x402.json`
  - Deploy a build with REST discovery to serve the [OpenAPI document](https://novacraft-x402-api-981337528602.us-central1.run.app/openapi.json) and [agent guide](https://novacraft-x402-api-981337528602.us-central1.run.app/llms.txt).
- **Live Paid REST Routes (7 Endpoints)**:
  1. `POST https://novacraft-x402-api-981337528602.us-central1.run.app/api/v1/solidity-triage` (`$0.05` USDC)
  2. `POST https://novacraft-x402-api-981337528602.us-central1.run.app/api/v1/token-risk-brief` (`$0.02` USDC)
  3. `POST https://novacraft-x402-api-981337528602.us-central1.run.app/api/v1/video-storyboard` (`$0.03` USDC)
  4. `POST https://novacraft-x402-api-981337528602.us-central1.run.app/api/v1/sbom-license-audit` (`$0.03` USDC)
  5. `POST https://novacraft-x402-api-981337528602.us-central1.run.app/api/v1/openapi-breaking-diff` (`$0.03` USDC)
  6. `POST https://novacraft-x402-api-981337528602.us-central1.run.app/api/v1/ddl-lock-audit` (`$0.02` USDC)
  7. `POST https://novacraft-x402-api-981337528602.us-central1.run.app/api/v1/bigint-json-schema` (`$0.02` USDC)
- **Supported Settlement Rails / 支持结算网络**:
  - **Base Mainnet (`eip155:8453`)**: USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (`eip3009`) → `https://facilitator.payai.network`
  - **Celo Mainnet (`eip155:42220`)**: USDC `0xcebA9300f2b948710d2653dD7B07f33A8B32118C` (`eip3009`) → `https://api.x402.celo.org`
- **Payout Address / 收款地址 (Base & Celo USDC)**: `0x445F7447532d3e9300194E289C7C023A5f3CFc9E`
- **Directory Listing**: [`paidmcp/directory#33`](https://github.com/paidmcp/directory/pull/33) · Companion stdio CLI/MCP: [`z121245017-ai/novacraft-mcp`](https://github.com/z121245017-ai/novacraft-mcp)

---

## 2. Priced MCP Tools & REST Routes / 工具与接口定价 (`v1.2.0`)

| MCP Tool (`POST /mcp`) | REST Route | Price (Base / Celo USDC) | Capability / 能力 |
| :--- | :--- | :--- | :--- |
| `solidity_triage` | `POST /api/v1/solidity-triage` | `$0.05` (`50000` atomic) | Deterministic Solidity static vulnerability triage (reentrancy, `tx.origin`, `delegatecall`, stale Chainlink oracle, unchecked calls) + Gemini remediation plan / Solidity 静态漏洞初筛与修复优先级总结 |
| `token_risk_brief` | `POST /api/v1/token-risk-brief` | `$0.02` (`20000` atomic) | Live DexScreener liquidity + GoPlus honeypot/tax/concentration telemetry + Gemini risk brief / 实时流动性与蜜罐税率权限分析简报 |
| `video_storyboard` | `POST /api/v1/video-storyboard` | `$0.03` (`30000` atomic) | 4-scene Google Flow (Veo 3) / MiniMax-H3 launch video storyboard, visual prompts & Flow Music score / 4 幕启动视频分镜与配乐提示词 |
| `sbom_license_audit` | `POST /api/v1/sbom-license-audit` | `$0.03` (`30000` atomic) | Deterministic `<5ms` lockfile (`package-lock.json` / `pnpm-lock.yaml` / `Cargo.lock` / `poetry.lock` / `uv.lock`) `AGPL`/`SSPL`/`BUSL` SaaS contamination + `postinstall` hook audit + `CycloneDX 1.5` SBOM summary / 锁文件传染性许可证与安装钩子审计 |
| `openapi_breaking_diff` | `POST /api/v1/openapi-breaking-diff` | `$0.03` (`30000` atomic) | Deterministic `<5ms` contravariant/covariant OpenAPI 3.x, Swagger 2.0 & JSON payload breaking-change audit + SemVer bump + RFC 8594 `Sunset` headers / 接口破坏性变更与日落头生成 |
| `ddl_lock_audit` | `POST /api/v1/ddl-lock-audit` | `$0.02` (`20000` atomic) | Deterministic `<5ms` PostgreSQL 14–17 & MySQL 8.0 DDL `ACCESS EXCLUSIVE` lock-queue, table-rewrite & zero-downtime Expand/Contract SQL safety audit / 数据库迁移锁队列与零停机改写审计 |
| `bigint_json_schema` | `POST /api/v1/bigint-json-schema` | `$0.02` (`20000` atomic) | Deterministic `<5ms` lossless `int64` Snowflake JSON/JSONL IEEE-754 rounding hazard scan + 5-target (`TypeScript`, `Zod`, `Go`, `PostgreSQL`, `JSON Schema`) inference / 无损 64 位整数扫描与 5 语言 Schema 推导 |
| `initialize`, `tools/list`, `ping` | `GET /health`, `GET /.well-known/x402.json` | Free / 免费 | Discovery, MCP handshake, health & x402 v2 manifest / 服务发现与健康检查 |

---

## 3. MCP Client Configuration / MCP 客户端接入配置

### Option A: Managed Wallet Mode via `paidmcp-client` (Recommended for Spend Caps / 推荐托管钱包限额模式)

Works in **Claude Desktop**, **Cursor**, and any stdio MCP host using [`paidmcp-client`](https://github.com/paidmcp/client):

```json
{
  "mcpServers": {
    "novacraft-x402-api-981337528602": {
      "command": "npx",
      "args": [
        "paidmcp-client",
        "run",
        "https://novacraft-x402-api-981337528602.us-central1.run.app"
      ]
    }
  }
}
```

### Option B: Direct Streamable HTTP MCP (Cursor / HTTP-Capable MCP Clients / 直连远程 HTTP MCP)

```json
{
  "mcpServers": {
    "novacraft-web3-tools": {
      "url": "https://novacraft-x402-api-981337528602.us-central1.run.app/mcp"
    }
  }
}
```

### Option C: Local Stdio Inspection Bridge (`mcp-proxy` / Glama / Local Stdio Hosts)

```json
{
  "mcpServers": {
    "novacraft-x402-stdio": {
      "command": "node",
      "args": ["./src/mcp-stdio.js"]
    }
  }
}
```

### Quick Verification with `curl` / 命令行快速验证

```bash
# 1. Free discovery / 免费查询目录
curl -sS https://novacraft-x402-api-981337528602.us-central1.run.app/.well-known/x402.json

# 2. Free MCP tools/list (7 paid tools) / 免费列出 MCP 工具
curl -sS -X POST https://novacraft-x402-api-981337528602.us-central1.run.app/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "Mcp-Protocol-Version: 2025-06-18" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# 3. Unpaid DevSecOps REST call returns HTTP 402 + Base & Celo PAYMENT-REQUIRED / 未付费调用返回双链 402 挑战头
curl -i -X POST https://novacraft-x402-api-981337528602.us-central1.run.app/api/v1/ddl-lock-audit \
  -H "Content-Type: application/json" \
  -d '{"sql":"CREATE INDEX idx_orders_user_id ON orders (user_id);","dialect":"pg"}'
```

### Sample request and response pairs / 输入与输出样例

These response excerpts came from local analyzer runs with synthetic input. A live REST request uses an x402 v2 client and an accepted payment to receive the full JSON response.

#### PostgreSQL index migration (`POST /api/v1/ddl-lock-audit`)

Request

```json
{
  "dialect": "pg",
  "tableRows": 10000000,
  "qps": 800,
  "sql": "CREATE INDEX idx_orders_user_id ON orders (user_id);"
}
```

Response excerpt

```json
{
  "ok": true,
  "deterministic": true,
  "analysis": { "dialect": "pg", "verdict": "BLOCK_DEPLOY", "safetyScore": 56, "counts": { "total": 2 } }
}
```

#### SaaS dependency license audit (`POST /api/v1/sbom-license-audit`)

Request

```json
{
  "filenameHint": "package-lock.json",
  "deploymentMode": "saas",
  "lockfileContent": "{\"name\":\"sample-app\",\"lockfileVersion\":3,\"packages\":{\"node_modules/report-engine\":{\"version\":\"1.0.0\",\"license\":\"AGPL-3.0-only\"}}}"
}
```

Response excerpt

```json
{
  "ok": true,
  "deterministic": true,
  "analysis": { "status": "BLOCKED", "complianceScore": 65, "licenseContaminationCount": 1 },
  "cycloneDxSummary": { "bomFormat": "CycloneDX", "specVersion": "1.5", "componentCount": 1 }
}
```

---

## 4. Self-Hosting & Vertex AI Mode / 自部署与原生 Vertex AI 模式

- **\$300 GCP Free Trial** covers Cloud Run / Cloud Build infrastructure;
- **4 Deterministic `<5ms` B2B DevSecOps routes** execute purely in-memory with zero upstream API or LLM cost;
- **Vertex AI ADC** (`GOOGLE_GENAI_USE_VERTEXAI=true`) calls `gemini-2.5-flash` using the Cloud Run service account without managing an AI Studio API key;
- Configured with `--min-instances 0` for scale-to-zero idle cost.

```bash
rm -rf novacraft-x402-api && git clone https://github.com/z121245017-ai/novacraft-x402-api.git && cd novacraft-x402-api && chmod +x deploy-cloudrun.sh
PROJECT_ID="your-gcp-project-id" ./deploy-cloudrun.sh
```

Run local tests / 本地测试:

```bash
npm test
```

---

## 5. Maintainer Contact / 维护者联系方式

- **Maintainer**: `@z121245017-ai`
- **Email**: `z121245017@gmail.com`
- **GitHub**: https://github.com/z121245017-ai/novacraft-x402-api

## Listed on PayAPI Market

- **PayAPI Market Directory (0% fee x402 listing)**: [https://payapi.market/api/novacraft-devsecops-web3-verification-x402-api-2b4a2d11](https://payapi.market/api/novacraft-devsecops-web3-verification-x402-api-2b4a2d11)
