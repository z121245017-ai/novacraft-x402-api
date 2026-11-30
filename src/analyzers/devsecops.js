import {
  DEPLOYMENT_MODES,
  auditLockfile,
  exportCycloneDx15Sbom,
} from "../engines/lockshield.js";
import {
  diffApiContracts,
  inferSchemaFromJsonSample,
} from "../engines/apishield.js";
import { auditSqlMigration } from "../engines/zerolock.js";
import { inspectJsonPayload } from "../engines/jsonsafe.js";

function toHttpDate(isoDate) {
  const m = String(isoDate || "")
    .trim()
    .match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return "Tue, 01 Jun 2027 00:00:00 GMT";
  const dt = new Date(`${m[1]}-${m[2]}-${m[3]}T00:00:00Z`);
  return Number.isNaN(dt.getTime()) ? "Tue, 01 Jun 2027 00:00:00 GMT" : dt.toUTCString();
}

function wrapPayloadWithEndpoint(rawJsonStr, endpointLabel) {
  const parsed = JSON.parse(rawJsonStr);
  if (
    endpointLabel &&
    typeof endpointLabel === "string" &&
    endpointLabel.trim() &&
    !(parsed && typeof parsed === "object" && !Array.isArray(parsed) && parsed.__apishieldEnvelope === true)
  ) {
    return JSON.stringify({
      __apishieldEnvelope: true,
      endpoint: endpointLabel.trim(),
      response: parsed,
    });
  }
  return rawJsonStr;
}

/**
 * 1. Deterministic SBOM, SPDX Copyleft/SaaS Contamination & Supply-Chain Audit ($0.03 USDC)
 */
export function analyzeSbomLicenseAudit(body = {}) {
  const lockfileContent = body?.lockfileContent;
  if (typeof lockfileContent !== "string" || lockfileContent.trim().length < 2) {
    throw new Error(
      "lockfileContent must be a non-empty lockfile string (package-lock.json, pnpm-lock.yaml, Cargo.lock, poetry.lock, or uv.lock)"
    );
  }

  const deploymentMode = DEPLOYMENT_MODES.includes(body.deploymentMode)
    ? body.deploymentMode
    : "saas";
  const includeDev = Boolean(body.includeDev);
  const failOnUnknownLicense = Boolean(body.failOnUnknownLicense);
  const includeFullCycloneDx = Boolean(body.includeFullCycloneDx);

  const report = auditLockfile(lockfileContent, {
    filename: typeof body.filenameHint === "string" ? body.filenameHint : "",
    deploymentMode,
    includeDev,
    failOnUnknownLicense,
    licenseOverrides:
      body.licenseOverrides && typeof body.licenseOverrides === "object"
        ? body.licenseOverrides
        : {},
    allowedPackages: Array.isArray(body.allowedPackages) ? body.allowedPackages : [],
  });

  const sbom = exportCycloneDx15Sbom(report, {
    applicationName:
      typeof body.applicationName === "string" && body.applicationName.trim()
        ? body.applicationName.trim()
        : "novacraft-target-service",
    applicationVersion:
      typeof body.applicationVersion === "string" && body.applicationVersion.trim()
        ? body.applicationVersion.trim()
        : "1.0.0",
    excludeDev: !includeDev,
    referenceTimeIso: "2026-11-29T00:00:00Z",
  });

  const postinstallHooks = report.packages
    .filter((p) => p.hasInstallScript)
    .map((p) => ({
      name: p.name,
      version: p.version,
      dev: Boolean(p.dev),
      hooks: p.lifecycleHooks,
    }));

  const typosquatSuspects = report.packages
    .filter((p) => p.typosquatSuspect)
    .map((p) => ({
      name: p.name,
      version: p.version,
      targetPackage: p.typosquatSuspect.targetPackage,
      technique: p.typosquatSuspect.technique,
    }));

  const licenseContaminationCount = report.findings.filter(
    (f) => f.category === "LICENSE_COMPLIANCE"
  ).length;
  const supplyChainHazardCount = report.findings.filter(
    (f) => f.category === "SUPPLY_CHAIN"
  ).length;

  return {
    ok: true,
    deterministic: true,
    analysis: {
      status: report.status,
      complianceScore: report.complianceScore,
      deploymentMode: report.deploymentMode,
      lockfileFormat: report.lockfileFormat,
      ecosystem: report.ecosystem,
      totalPackages: report.totalPackages,
      prodPackages: report.prodPackages,
      devPackages: report.devPackages,
      counts: report.counts,
      licenseContaminationCount,
      supplyChainHazardCount,
      postinstallHooks,
      typosquatSuspects,
      licenseBreakdown: report.licenseBreakdown,
      findings: report.findings.map((f) => ({
        code: f.code,
        category: f.category,
        severity: f.severity,
        package: `${f.package}@${f.version}`,
        license: f.license,
        title: f.titleEn,
        detail: f.detailEn,
        remediation: f.remedyEn,
      })),
    },
    cycloneDxSummary: {
      bomFormat: sbom.bomFormat,
      specVersion: sbom.specVersion,
      serialNumber: sbom.serialNumber,
      componentCount: sbom.components.length,
      licenseDistribution: report.licenseBreakdown,
      samplePurls: sbom.components
        .slice(0, 12)
        .map((c) => c.purl)
        .filter(Boolean),
      ...(includeFullCycloneDx ? { bom: sbom } : {}),
    },
  };
}

/**
 * 2. Deterministic OpenAPI 3.x / Swagger 2.0 & JSON Payload Breaking-Change Audit + RFC 8594 Sunset ($0.03 USDC)
 */
export function analyzeOpenapiBreakingDiff(body = {}) {
  const hasPayloadPair =
    typeof body?.beforeJson === "string" &&
    body.beforeJson.trim().length > 0 &&
    typeof body?.afterJson === "string" &&
    body.afterJson.trim().length > 0;
  const hasSpecPair =
    typeof body?.baseSpec === "string" &&
    body.baseSpec.trim().length > 0 &&
    typeof body?.headSpec === "string" &&
    body.headSpec.trim().length > 0;

  if (!hasSpecPair && !hasPayloadPair) {
    throw new Error(
      "Provide non-empty baseSpec and headSpec (OpenAPI 3.x / Swagger 2.0 / JSON) or beforeJson and afterJson"
    );
  }

  const requestedMode =
    body?.mode === "openapi" || body?.mode === "payload" || body?.mode === "auto"
      ? body.mode
      : hasPayloadPair && !hasSpecPair
      ? "payload"
      : "auto";

  let rawBase = hasSpecPair ? body.baseSpec : body.beforeJson;
  let rawHead = hasSpecPair ? body.headSpec : body.afterJson;
  let inferredSchemas = undefined;

  if (requestedMode === "payload" || (hasPayloadPair && !hasSpecPair)) {
    const beforeParsed = JSON.parse(rawBase);
    const afterParsed = JSON.parse(rawHead);
    inferredSchemas = {
      before: inferSchemaFromJsonSample(beforeParsed),
      after: inferSchemaFromJsonSample(afterParsed),
    };
    rawBase = wrapPayloadWithEndpoint(rawBase, body.endpointLabel);
    rawHead = wrapPayloadWithEndpoint(rawHead, body.endpointLabel);
  }

  const diff = diffApiContracts(rawBase, rawHead, { mode: requestedMode });
  const sunsetDate =
    typeof body?.sunsetDate === "string" && /^\d{4}-\d{2}-\d{2}$/.test(body.sunsetDate.trim())
      ? body.sunsetDate.trim()
      : "2027-06-01";
  const sunsetHttpDate = toHttpDate(sunsetDate);

  const replaceSunset = (text) =>
    String(text || "")
      .replace(/2027-03-01/g, sunsetDate)
      .replace(/Mon, 01 Mar 2027 00:00:00 GMT/g, sunsetHttpDate);

  const hasBreaking = diff.findings.length > 0;
  const rfc8594Headers = hasBreaking
    ? {
        Deprecation: "true",
        Sunset: sunsetHttpDate,
        Link: '</v2>; rel="successor-version"',
      }
    : null;

  const bffChecklist = diff.findings.map((f, index) => ({
    step: index + 1,
    severity: f.severity,
    ruleId: f.ruleId,
    endpoint: `${f.method} ${f.path}`,
    location: f.location,
    action: f.shimAdviceEn,
  }));

  return {
    ok: true,
    deterministic: true,
    analysis: {
      contractKind: diff.contractKind,
      baseMeta: diff.baseMeta,
      headMeta: diff.headMeta,
      semverRecommendation: diff.semverRecommendation,
      verdict: diff.verdict,
      compatibilityScore: diff.compatibilityScore,
      requiresManualReview: diff.requiresManualReview,
      reviewStatus: diff.reviewStatus,
      reviewIssues: diff.reviewIssues,
      counts: diff.counts,
      topHazard: diff.topHazard,
      ...(inferredSchemas ? { inferredSchemas } : {}),
      findings: diff.findings,
      nonBreakingChanges: body?.onlyBreaking ? [] : diff.nonBreakingChanges,
    },
    sunsetDate: hasBreaking ? sunsetDate : null,
    rfc8594Headers,
    bffChecklist,
    changelogMarkdown: replaceSunset(diff.changelogMarkdown?.en || ""),
  };
}

/**
 * 3. Deterministic PostgreSQL 14-17 / MySQL 8.0 DDL Lock-Queue & Table-Rewrite Safety Audit ($0.02 USDC)
 */
export function analyzeDdlLockAudit(body = {}) {
  const sql = body?.sql;
  if (typeof sql !== "string" || sql.trim().length < 5) {
    throw new Error("sql must be a non-empty PostgreSQL or MySQL DDL migration string");
  }

  const dialect =
    body?.dialect === "pg" || body?.dialect === "mysql" || body?.dialect === "auto"
      ? body.dialect
      : "auto";
  const tableRows =
    typeof body?.tableRows === "number" && Number.isFinite(body.tableRows) && body.tableRows >= 1000
      ? body.tableRows
      : 10000000;
  const qps =
    typeof body?.qps === "number" && Number.isFinite(body.qps) && body.qps >= 1 ? body.qps : 800;

  const audit = auditSqlMigration(sql, { dialect, tableRows, qps });

  return {
    ok: true,
    deterministic: true,
    analysis: {
      dialect: audit.dialect,
      statementCount: audit.statementCount,
      verdict: audit.blastRadius.verdict,
      safetyScore: audit.blastRadius.safetyScore,
      connectionPoolRisk: audit.blastRadius.connectionPoolRisk,
      hasAccessExclusiveLock: audit.findings.some((f) =>
        /EXCLUSIVE/i.test(String(f.lockMode || ""))
      ),
      hasTableRewrite: audit.findings.some((f) => Boolean(f.causesRewrite)),
      counts: audit.counts,
      findings: audit.findings.map((f) => ({
        id: f.id,
        ruleId: f.ruleId,
        severity: f.severity,
        line: f.line,
        table: f.table || null,
        lockMode: f.lockMode,
        causesRewrite: Boolean(f.causesRewrite),
        title: f.titleEn,
        detail: f.detailEn,
        remediation: f.safeActionEn,
      })),
      blastRadius: audit.blastRadius,
    },
    zeroDowntimePlan: {
      phase1ExpandSql: audit.safePlan.phase1ExpandSql,
      phase2ValidateContractSql: audit.safePlan.phase2ValidateContractSql,
      rollbackSql: audit.safePlan.rollbackSql,
      combinedSafeScript: audit.safePlan.combinedSafeScript,
    },
  };
}

/**
 * 4. Deterministic Lossless int64 Snowflake JSON/JSONL Hazard Scan + 5-Target Schema Inference ($0.02 USDC)
 */
export function analyzeBigintJsonSchema(body = {}) {
  const rawPayload =
    typeof body?.payloadContent === "string" && body.payloadContent.trim().length > 0
      ? body.payloadContent
      : typeof body?.json === "string" && body.json.trim().length > 0
      ? body.json
      : "";

  if (!rawPayload) {
    throw new Error("payloadContent must be a non-empty JSON or multi-line JSONL string");
  }

  const format =
    body?.format === "json" || body?.format === "jsonl" || body?.format === "auto"
      ? body.format
      : "auto";
  const expandUnescaped = body?.expandUnescaped !== false;
  const includeSafeQuoted = body?.includeSafeQuoted !== false;
  const rootName =
    typeof body?.rootName === "string" && body.rootName.trim()
      ? body.rootName.trim()
      : "RootRecord";
  const tableName =
    typeof body?.tableName === "string" && body.tableName.trim()
      ? body.tableName.trim()
      : "json_records";

  const inspected = inspectJsonPayload(rawPayload, {
    format,
    expandUnescaped,
    rootName,
    tableName,
  });

  const allTargets = ["typescript", "zod", "go", "postgres", "jsonSchema"];
  const selectedTargets =
    Array.isArray(body?.targets) && body.targets.length > 0
      ? allTargets.filter((t) => body.targets.includes(t))
      : allTargets;

  const codegen = {};
  for (const target of selectedTargets) {
    codegen[target] = inspected.schema[target];
  }

  return {
    ok: true,
    deterministic: true,
    analysis: {
      format: inspected.format,
      rowCount: inspected.rowCount,
      sampleCount: inspected.schema.sampleCount,
      fieldCount: inspected.schema.fieldCount,
      hazardCount: inspected.hazards.length,
      snowflakeCount: inspected.snowflakes.length,
      duplicateKeyCount: inspected.duplicateKeys.length,
      unescapedFieldCount: inspected.unescapedStrings.length,
      hazards: inspected.hazards,
      snowflakes: inspected.snowflakes,
      duplicateKeys: inspected.duplicateKeys,
      lineErrors: inspected.lineErrors,
      ...(includeSafeQuoted ? { formattedSafeQuoted: inspected.formattedSafeQuoted } : {}),
    },
    codegen,
  };
}
