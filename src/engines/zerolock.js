import fs from 'node:fs';
import path from 'node:path';

/**
 * ZeroLock DDL Engine — Deterministic PostgreSQL (14–17) & MySQL (8.0 / 8.4)
 * Production Migration Lock-Queue, Table-Rewrite & Zero-Downtime SQL Auditor.
 * Zero external dependencies, 100% offline isomorphic ES module.
 */

export const HAZARD_RULES_CATALOG = [
  {
    id: 'PG_INDEX_NOT_CONCURRENT',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'SHARE',
    causesRewrite: false,
    titleZh: 'CREATE INDEX 未加 CONCURRENTLY（锁死全表写入）',
    titleEn: 'CREATE INDEX without CONCURRENTLY (Blocks All Writes)'
  },
  {
    id: 'PG_CONCURRENT_INSIDE_TX',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'RUNTIME_TX_ABORT',
    causesRewrite: false,
    titleZh: 'CONCURRENTLY 被包裹在事务块内（上线直接报错中断）',
    titleEn: 'CONCURRENTLY Wrapped Inside BEGIN...COMMIT (Runtime Error)'
  },
  {
    id: 'PG_MISSING_LOCK_TIMEOUT',
    dialect: 'pg',
    defaultSeverity: 'HIGH',
    lockMode: 'LOCK_QUEUE_PILEUP',
    causesRewrite: false,
    titleZh: '高危锁 DDL 缺少 SET LOCAL lock_timeout（排队阻塞 100% SELECT）',
    titleEn: 'Heavy-Lock DDL Missing lock_timeout (FIFO Queue Blocks All SELECTs)'
  },
  {
    id: 'PG_ADD_COLUMN_VOLATILE_DEFAULT',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'ACCESS EXCLUSIVE',
    causesRewrite: true,
    titleZh: 'ADD COLUMN 携带易变函数 DEFAULT（触发全表重写）',
    titleEn: 'ADD COLUMN with Volatile DEFAULT (Forces Full Table Rewrite)'
  },
  {
    id: 'PG_ALTER_COLUMN_TYPE_REWRITE',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'ACCESS EXCLUSIVE',
    causesRewrite: true,
    titleZh: 'ALTER COLUMN TYPE 触发全表重写与索引重建',
    titleEn: 'ALTER COLUMN TYPE Triggers Full Table Rewrite & Index Rebuild'
  },
  {
    id: 'PG_ADD_FK_WITHOUT_NOT_VALID',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'SHARE ROW EXCLUSIVE (2 Tables)',
    causesRewrite: false,
    titleZh: 'ADD FOREIGN KEY 未加 NOT VALID（双表加锁 + 全表扫描）',
    titleEn: 'ADD FOREIGN KEY without NOT VALID (Locks Parent & Child + Full Scan)'
  },
  {
    id: 'PG_SET_NOT_NULL_FULL_SCAN',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'ACCESS EXCLUSIVE',
    causesRewrite: false,
    titleZh: '直接 SET NOT NULL 触发排他锁全表扫描',
    titleEn: 'Direct SET NOT NULL Full Scan Under ACCESS EXCLUSIVE'
  },
  {
    id: 'PG_ADD_UNIQUE_WITHOUT_USING_INDEX',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'SHARE',
    causesRewrite: false,
    titleZh: '直接 ADD CONSTRAINT UNIQUE 同步建索引锁写',
    titleEn: 'ADD CONSTRAINT UNIQUE without USING INDEX (Synchronous Write Lock)'
  },
  {
    id: 'DESTRUCTIVE_DROP_OR_RENAME_BREAKING_ROLLOUT',
    dialect: 'any',
    defaultSeverity: 'HIGH',
    lockMode: 'ACCESS EXCLUSIVE / MDL EXCLUSIVE',
    causesRewrite: false,
    titleZh: 'DROP / RENAME / TRUNCATE 破坏滚动发布旧节点或丢数据',
    titleEn: 'Destructive DROP / RENAME / TRUNCATE Breaks N-1 Rolling Pods'
  },
  {
    id: 'MYSQL_INSTANT_VS_COPY_REWRITE',
    dialect: 'mysql',
    defaultSeverity: 'CRITICAL',
    lockMode: 'MDL SHARED_NO_WRITE / COPY',
    causesRewrite: true,
    titleZh: 'MySQL 8.0 大表变更缺 ALGORITHM=INPLACE, LOCK=NONE 或触发 COPY 重建',
    titleEn: 'MySQL 8.0 DDL Missing ALGORITHM=INPLACE, LOCK=NONE or Forces COPY'
  },
  {
    id: 'PG_DROP_INDEX_NOT_CONCURRENT',
    dialect: 'pg',
    defaultSeverity: 'HIGH',
    lockMode: 'ACCESS EXCLUSIVE',
    causesRewrite: false,
    titleZh: 'DROP INDEX 未加 CONCURRENTLY（获取排他锁）',
    titleEn: 'DROP INDEX without CONCURRENTLY (Acquires ACCESS EXCLUSIVE)'
  },
  {
    id: 'PG_ADD_CHECK_WITHOUT_NOT_VALID',
    dialect: 'pg',
    defaultSeverity: 'HIGH',
    lockMode: 'SHARE ROW EXCLUSIVE',
    causesRewrite: false,
    titleZh: 'ADD CHECK 约束未加 NOT VALID（同步扫描全表锁写）',
    titleEn: 'ADD CHECK Constraint without NOT VALID (Full Scan Blocks Writes)'
  },
  {
    id: 'PG_VACUUM_FULL_OR_CLUSTER_LOCK',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'ACCESS EXCLUSIVE',
    causesRewrite: true,
    titleZh: 'VACUUM FULL / CLUSTER / 非并发 REINDEX 锁死读写并重写磁盘',
    titleEn: 'VACUUM FULL / CLUSTER / Blocking REINDEX Rewrites Table Under Exclusive Lock'
  },
  {
    id: 'PG_ADD_COLUMN_INLINE_UNIQUE_OR_PK',
    dialect: 'pg',
    defaultSeverity: 'CRITICAL',
    lockMode: 'ACCESS EXCLUSIVE',
    causesRewrite: true,
    titleZh: 'ADD COLUMN 内联 PRIMARY KEY / UNIQUE 排他锁建索引',
    titleEn: 'ADD COLUMN with Inline PRIMARY KEY / UNIQUE Under ACCESS EXCLUSIVE'
  },
  {
    id: 'MYSQL_ADD_COLUMN_POSITION_REWRITE',
    dialect: 'mysql',
    defaultSeverity: 'HIGH',
    lockMode: 'INPLACE / ROW REBUILD',
    causesRewrite: true,
    titleZh: 'MySQL ADD COLUMN 指定 FIRST / AFTER 破坏通用 INSTANT 秒加列',
    titleEn: 'MySQL ADD COLUMN FIRST / AFTER Breaks Pre-8.0.29 INSTANT Metadata Add'
  },
  {
    id: 'MYSQL_ADD_FK_OR_FULLTEXT_LOCK',
    dialect: 'mysql',
    defaultSeverity: 'CRITICAL',
    lockMode: 'MDL SHARED_NO_WRITE (Parent+Child)',
    causesRewrite: false,
    titleZh: 'MySQL 在线添加外键或无锁声明索引阻塞线上写入',
    titleEn: 'MySQL Online ADD FOREIGN KEY or Unguarded CREATE INDEX Blocks Writes'
  }
];

export const MIGRATION_PRESETS = [
  {
    id: 'prisma_pg_orders_lock',
    dialect: 'pg',
    tableRows: 12000000,
    qps: 1200,
    labelZh: 'Prisma PostgreSQL 千万级订单表加索引与外键锁库',
    labelEn: 'Prisma PG 12M Orders: Blocking Index + FK + Volatile Default',
    badgeZh: 'P0 锁库典型事故',
    badgeEn: 'P0 Lockout Case',
    sql: `-- Generated by Prisma Migrate (PostgreSQL 16 · 12M rows orders table, 1,200 QPS)
BEGIN;

-- 1. Blocks 100% of INSERT/UPDATE/DELETE on orders during B-Tree build
CREATE INDEX "orders_user_id_created_at_idx" ON "orders"("user_id", "created_at" DESC);

-- 2. Volatile gen_random_uuid() rewrites all 12M heap rows + locks parent merchants & child orders
ALTER TABLE "orders"
  ADD COLUMN "trace_token" TEXT NOT NULL DEFAULT gen_random_uuid(),
  ADD CONSTRAINT "orders_merchant_id_fkey"
    FOREIGN KEY ("merchant_id") REFERENCES "merchants"("id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

COMMIT;`
  },
  {
    id: 'pg_alter_type_not_null_rewrite',
    dialect: 'pg',
    tableRows: 25000000,
    qps: 1500,
    labelZh: 'PG 修改字段类型与 SET NOT NULL 全表重写',
    labelEn: 'PG 25M Ledger: Type Rewrite + SET NOT NULL + Concurrent-in-TX',
    badgeZh: '全表重写高危',
    badgeEn: 'Full Table Rewrite',
    sql: `-- Payment ledger migration (PostgreSQL 15 · 25M rows, 1,500 QPS)
BEGIN;

-- Fatal: CONCURRENTLY inside explicit BEGIN...COMMIT aborts immediately
CREATE UNIQUE INDEX CONCURRENTLY idx_ledger_ext_ref ON payment_ledger (ext_ref);

-- Rewrites 25M rows on disk, scans full table for NOT NULL, synchronous UNIQUE index, breaks N-1 pods
ALTER TABLE payment_ledger
  ALTER COLUMN amount TYPE numeric(18, 4),
  ALTER COLUMN currency SET NOT NULL,
  ADD CONSTRAINT uq_ledger_tenant_idem UNIQUE (tenant_id, idempotency_key),
  DROP COLUMN legacy_batch_no;

COMMIT;`
  },
  {
    id: 'mysql8_missing_inplace_lock_none',
    dialect: 'mysql',
    tableRows: 18000000,
    qps: 950,
    labelZh: 'MySQL 8.0 大表变更缺 ALGORITHM=INPLACE, LOCK=NONE',
    labelEn: 'MySQL 8.0 18M Table: Missing ALGORITHM=INPLACE, LOCK=NONE',
    badgeZh: 'MySQL MDL 锁表',
    badgeEn: 'MySQL COPY Rewrite',
    sql: `-- Flyway V42__alter_invoice_items.sql (MySQL 8.0 · 18M rows, 950 QPS)
ALTER TABLE \`invoice_items\`
  ADD COLUMN \`tax_region\` VARCHAR(16) NOT NULL DEFAULT 'CN' AFTER \`merchant_id\`;

ALTER TABLE \`invoice_items\`
  MODIFY COLUMN \`unit_price\` DECIMAL(16, 4) NOT NULL;

CREATE INDEX \`idx_invoice_items_sku_created\`
  ON \`invoice_items\` (\`sku_code\`, \`created_at\`);

ALTER TABLE \`invoice_items\`
  ADD CONSTRAINT \`fk_invoice_items_header\`
  FOREIGN KEY (\`invoice_id\`) REFERENCES \`invoices\`(\`id\`);`
  },
  {
    id: 'zero_downtime_gold_baseline',
    dialect: 'pg',
    tableRows: 20000000,
    qps: 1800,
    labelZh: '零停机满分通过基准迁移',
    labelEn: '100/100 Zero-Downtime Gold Baseline Migration',
    badgeZh: '100 分安全范式',
    badgeEn: '100/100 Safe Gold',
    sql: `-- prisma-migrate-disable-next-transaction
-- Phase 1: Non-blocking concurrent index outside transaction block
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_tenant_status
  ON orders (tenant_id, status);

-- Phase 2: Fast metadata-only DDL guarded by strict 2s lock_timeout
BEGIN;
SET LOCAL lock_timeout = '2s';

ALTER TABLE orders
  ADD COLUMN IF NOT EXISTS fulfillment_channel varchar(32) DEFAULT 'direct',
  ALTER COLUMN buyer_note TYPE text;

ALTER TABLE orders
  ADD CONSTRAINT fk_orders_warehouse
  FOREIGN KEY (warehouse_id) REFERENCES warehouses(id) NOT VALID;

ALTER TABLE orders
  ADD CONSTRAINT chk_orders_region_nn
  CHECK (region_code IS NOT NULL) NOT VALID;
COMMIT;

-- Phase 3: Validate under SHARE UPDATE EXCLUSIVE (0 read/write blocking) + instant SET NOT NULL
ALTER TABLE orders VALIDATE CONSTRAINT fk_orders_warehouse;
ALTER TABLE orders VALIDATE CONSTRAINT chk_orders_region_nn;

BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE orders ALTER COLUMN region_code SET NOT NULL;
ALTER TABLE orders DROP CONSTRAINT chk_orders_region_nn;
COMMIT;`
  }
];

/**
 * Detect SQL dialect (`pg` vs `mysql`) when `preferredDialect` is `'auto'` or omitted.
 */
export function detectSqlDialect(sql, preferredDialect = 'auto') {
  const norm = String(preferredDialect || 'auto').trim().toLowerCase();
  if (norm === 'pg' || norm === 'postgres' || norm === 'postgresql') return 'pg';
  if (norm === 'mysql' || norm === 'mariadb') return 'mysql';

  const sample = String(sql || '');
  let mysqlSignals = 0;
  let pgSignals = 0;

  if (/`[A-Za-z0-9_]+`/.test(sample)) mysqlSignals += 2;
  if (/\bALGORITHM\s*=\s*(?:INSTANT|INPLACE|COPY)\b/i.test(sample)) mysqlSignals += 3;
  if (/\bLOCK\s*=\s*(?:NONE|SHARED|DEFAULT|EXCLUSIVE)\b/i.test(sample)) mysqlSignals += 3;
  if (/\bENGINE\s*=\s*InnoDB\b/i.test(sample)) mysqlSignals += 3;
  if (/\b(?:MODIFY|CHANGE)\s+COLUMN\b/i.test(sample)) mysqlSignals += 2;
  if (/\bAUTO_INCREMENT\b/i.test(sample)) mysqlSignals += 2;
  if (/\bADD\s+(?:COLUMN\s+)?[`"A-Za-z0-9_]+[\s\S]{1,80}\bAFTER\s+[`"A-Za-z0-9_]+/i.test(sample)) mysqlSignals += 2;

  if (/\bCONCURRENTLY\b/i.test(sample)) pgSignals += 3;
  if (/\bNOT\s+VALID\b|\bVALIDATE\s+CONSTRAINT\b/i.test(sample)) pgSignals += 3;
  if (/\block_timeout\b/i.test(sample)) pgSignals += 3;
  if (/\$[A-Za-z0-9_]*\$/.test(sample)) pgSignals += 3;
  if (/::[a-zA-Z_]+/.test(sample) || /\bgen_random_uuid\s*\(/i.test(sample)) pgSignals += 2;

  return mysqlSignals > pgSignals ? 'mysql' : 'pg';
}

/**
 * Comment- and string-aware SQL statement splitter.
 * Safely handles:
 *   - `--` line comments (and MySQL `#` comments when dialect === 'mysql')
 *   - `/* ... *\/` block comments (including nested PostgreSQL block comments)
 *   - `'single''quoted'` string literals (and `\'` in MySQL mode)
 *   - `"double""quoted"` and `` `backtick` `` quoted identifiers
 *   - PostgreSQL `$$...$$` and `$tag$...$tag$` dollar-quoted PL/pgSQL bodies
 */
export function splitSqlStatements(sqlText, options = {}) {
  const src = String(sqlText || '');
  const dialect = detectSqlDialect(src, options.dialect || 'auto');
  const len = src.length;

  const statements = [];
  let rawBuf = '';
  let cleanBuf = '';
  let maskedBuf = '';
  let stmtStartLine = null;
  let line = 1;
  let i = 0;

  let pendingDisableTxHint = false;

  const markContentStart = () => {
    if (stmtStartLine === null) stmtStartLine = line;
  };

  const flushStatement = (endLine) => {
    const cleanTrimmed = cleanBuf.trim();
    const rawTrimmed = rawBuf.trim();
    if (cleanTrimmed.length > 0) {
      statements.push({
        index: statements.length + 1,
        rawSql: rawTrimmed,
        cleanSql: cleanTrimmed,
        maskedSql: maskedBuf.trim(),
        startLine: stmtStartLine || endLine,
        endLine,
        hasDisableTxDirective: pendingDisableTxHint
      });
      pendingDisableTxHint = false;
    }
    rawBuf = '';
    cleanBuf = '';
    maskedBuf = '';
    stmtStartLine = null;
  };

  while (i < len) {
    const ch = src[i];
    const next = i + 1 < len ? src[i + 1] : '';

    // Newline tracking on whitespace before statement starts
    if (ch === '\n') {
      rawBuf += '\n';
      cleanBuf += '\n';
      maskedBuf += '\n';
      line += 1;
      i += 1;
      continue;
    }

    if (/\s/.test(ch)) {
      rawBuf += ch;
      cleanBuf += ch;
      maskedBuf += ch;
      i += 1;
      continue;
    }

    // 1. Line comment `-- ...`
    if (ch === '-' && next === '-') {
      let comment = '';
      while (i < len && src[i] !== '\n') {
        comment += src[i];
        i += 1;
      }
      if (/prisma-migrate-disable-next-transaction|zerolock-disable-tx|no-transaction|flyway:executeInTransaction\s*=\s*false/i.test(comment)) {
        pendingDisableTxHint = true;
      }
      rawBuf += comment;
      cleanBuf += ' ';
      maskedBuf += ' ';
      continue;
    }

    // 1b. MySQL `# ...` line comment
    if (dialect === 'mysql' && ch === '#') {
      let comment = '';
      while (i < len && src[i] !== '\n') {
        comment += src[i];
        i += 1;
      }
      rawBuf += comment;
      cleanBuf += ' ';
      maskedBuf += ' ';
      continue;
    }

    // 2. Block comment `/* ... */` (supports nested `/* /* */ */` in PG)
    if (ch === '/' && next === '*') {
      let depth = 1;
      let comment = '/*';
      let nlCount = 0;
      i += 2;
      while (i < len && depth > 0) {
        if (src[i] === '/' && src[i + 1] === '*') {
          depth += 1;
          comment += '/*';
          i += 2;
        } else if (src[i] === '*' && src[i + 1] === '/') {
          depth -= 1;
          comment += '*/';
          i += 2;
        } else {
          if (src[i] === '\n') {
            line += 1;
            nlCount += 1;
          }
          comment += src[i];
          i += 1;
        }
      }
      if (/prisma-migrate-disable-next-transaction|zerolock-disable-tx|no-transaction/i.test(comment)) {
        pendingDisableTxHint = true;
      }
      const preservedLines = nlCount > 0 ? '\n'.repeat(nlCount) : ' ';
      rawBuf += comment;
      cleanBuf += preservedLines;
      maskedBuf += preservedLines;
      continue;
    }

    // 3. Single-quoted string literal `'...'`
    if (ch === "'") {
      markContentStart();
      let lit = "'";
      let nlCount = 0;
      i += 1;
      while (i < len) {
        const c = src[i];
        if (c === '\n') {
          line += 1;
          nlCount += 1;
        }
        if (dialect === 'mysql' && c === '\\' && i + 1 < len) {
          lit += c + src[i + 1];
          if (src[i + 1] === '\n') {
            line += 1;
            nlCount += 1;
          }
          i += 2;
          continue;
        }
        if (c === "'" && src[i + 1] === "'") {
          lit += "''";
          i += 2;
          continue;
        }
        lit += c;
        i += 1;
        if (c === "'") break;
      }
      rawBuf += lit;
      cleanBuf += lit;
      maskedBuf += `'__STR_LIT__'${nlCount > 0 ? '\n'.repeat(nlCount) : ''}`;
      continue;
    }

    // 4. Double-quoted identifier `"..."` or MySQL backtick `` `...` ``
    if (ch === '"' || ch === '`') {
      markContentStart();
      const quote = ch;
      let ident = quote;
      i += 1;
      while (i < len) {
        const c = src[i];
        if (c === '\n') line += 1;
        if (c === quote && src[i + 1] === quote) {
          ident += quote + quote;
          i += 2;
          continue;
        }
        ident += c;
        i += 1;
        if (c === quote) break;
      }
      rawBuf += ident;
      cleanBuf += ident;
      maskedBuf += ident;
      continue;
    }

    // 5. PostgreSQL Dollar-Quoted String `$tag$...$tag$` or `$$...$$`
    if (ch === '$') {
      const rest = src.slice(i);
      const tagMatch = rest.match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        markContentStart();
        const tag = tagMatch[0];
        let body = tag;
        let nlCount = 0;
        i += tag.length;
        while (i < len) {
          if (src.startsWith(tag, i)) {
            body += tag;
            i += tag.length;
            break;
          }
          if (src[i] === '\n') {
            line += 1;
            nlCount += 1;
          }
          body += src[i];
          i += 1;
        }
        rawBuf += body;
        cleanBuf += body;
        maskedBuf += `'__DOLLAR_BODY__'${nlCount > 0 ? '\n'.repeat(nlCount) : ''}`;
        continue;
      }
    }

    // 6. Statement terminator `;`
    if (ch === ';') {
      flushStatement(line);
      i += 1;
      continue;
    }

    // 7. Regular SQL token character
    markContentStart();
    rawBuf += ch;
    cleanBuf += ch;
    maskedBuf += ch;
    i += 1;
  }

  flushStatement(line);
  return statements;
}

/**
 * Split multi-action `ALTER TABLE <tbl> action1, action2, ...` at top-level commas
 * while respecting nested parentheses, single-quoted strings, and quoted identifiers.
 */
export function splitTopLevelCommaClauses(bodyText) {
  const src = String(bodyText || '');
  const clauses = [];
  let cur = '';
  let depth = 0;
  let i = 0;

  while (i < src.length) {
    const ch = src[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      const q = ch;
      cur += ch;
      i += 1;
      while (i < src.length) {
        const c = src[i];
        if (c === q && src[i + 1] === q) {
          cur += q + q;
          i += 2;
          continue;
        }
        cur += c;
        i += 1;
        if (c === q) break;
      }
      continue;
    }
    if (ch === '(') {
      depth += 1;
      cur += ch;
      i += 1;
      continue;
    }
    if (ch === ')') {
      depth = Math.max(0, depth - 1);
      cur += ch;
      i += 1;
      continue;
    }
    if (ch === ',' && depth === 0) {
      if (cur.trim()) clauses.push(cur.trim());
      cur = '';
      i += 1;
      continue;
    }
    cur += ch;
    i += 1;
  }
  if (cur.trim()) clauses.push(cur.trim());
  return clauses;
}

function unquoteIdent(raw) {
  if (!raw) return '';
  return String(raw)
    .trim()
    .replace(/^(?:[`"']?([A-Za-z0-9_]+)[`"']?\.)?[`"']?([A-Za-z0-9_]+)[`"']?$/, (_, schema, tbl) =>
      schema && schema.toLowerCase() !== 'public' ? `${schema}.${tbl}` : tbl
    )
    .replace(/^[`"']|[`"']$/g, '');
}

function sanitizeIdentSlug(raw) {
  return String(raw || 'table')
    .replace(/[^A-Za-z0-9_]/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_|_$/g, '')
    .toLowerCase() || 'tbl';
}

function isBinaryCoerciblePgTypeChange(targetTypeRaw) {
  const t = String(targetTypeRaw || '').trim().toLowerCase();
  // Widening anything string-like to unconstrained `text` or `varchar` / `character varying` without length limit
  if (/^(?:pg_catalog\.)?(?:text|varchar|character\s+varying|citext)$/.test(t)) {
    return true;
  }
  // Unconstrained `numeric` / `decimal` without precision limit
  if (/^(?:pg_catalog\.)?(?:numeric|decimal)$/.test(t)) {
    return true;
  }
  return false;
}

function classifyPgDefaultExpression(defaultExprClean, defaultExprMasked) {
  const expr = String(defaultExprClean || '').trim();
  const masked = String(defaultExprMasked || '').trim();
  if (!expr) return { isVolatile: false, reason: 'none' };

  // Constant literals (strings, numbers, booleans, null, typed literal casts like '{}'::jsonb)
  if (
    /^'__STR_LIT__'(?:::[A-Za-z0-9_.\s[\]]+)?$/i.test(masked) ||
    /^[+-]?\d+(?:\.\d+)?(?:::[A-Za-z0-9_.\s]+)?$/i.test(masked) ||
    /^(?:true|false|null|current_timestamp|now\s*\(\s*\)|transaction_timestamp\s*\(\s*\)|current_date|current_time|localtime|localtimestamp)(?:::[A-Za-z0-9_.\s]+)?$/i.test(masked)
  ) {
    return { isVolatile: false, reason: 'pg11_fast_default' };
  }

  // Known volatile functions in PostgreSQL 14-17 that evaluate per-row and force a full heap rewrite
  if (
    /\b(?:random|gen_random_uuid|uuid_generate_v1|uuid_generate_v1mc|uuid_generate_v4|clock_timestamp|timeofday|txid_current|pg_current_xact_id|nextval)\s*\(/i.test(
      masked
    )
  ) {
    return { isVolatile: true, reason: 'volatile_builtin', sample: expr };
  }

  // Arbitrary function call `fn(...)` not in PG11+ stable/immutable fast-default allowlist
  if (/^[A-Za-z_][A-Za-z0-9_.]*\s*\(/.test(masked)) {
    return { isVolatile: true, reason: 'custom_or_volatile_fn', sample: expr };
  }

  return { isVolatile: false, reason: 'expression_constant' };
}

function parseNonZeroLockTimeout(cleanStmt) {
  const m = cleanStmt.match(/\bSET\s+(LOCAL\s+|SESSION\s+)?lock_timeout\s*(?:=|TO)\s*(['"]?[A-Za-z0-9_.\s]+['"]?)/i);
  if (!m) return null;
  const scope = (m[1] || '').trim().toUpperCase() === 'LOCAL' ? 'local' : 'session';
  const rawVal = m[2].replace(/^['"]|['"]$/g, '').trim().toLowerCase();
  const isZero = rawVal === '0' || rawVal === '0ms' || rawVal === '0s' || rawVal === 'default';
  return { scope, value: rawVal, active: !isZero };
}

/**
 * Estimate production outage blast radius given detected findings, table rows, and QPS.
 */
export function estimateBlastRadius(findings, options = {}) {
  const tableRows = Math.max(1000, Number(options.tableRows) || 10000000);
  const qps = Math.max(1, Number(options.qps) || 800);
  const readRatio = typeof options.readRatio === 'number' ? options.readRatio : 0.78;
  const writeRatio = Math.max(0.05, 1 - readRatio);
  const avgActiveQueryTailSec = typeof options.avgLongQuerySec === 'number' ? options.avgLongQuerySec : 3.5;

  const millions = tableRows / 1_000_000;

  let rewriteSeconds = 0;
  let scanOrIndexSeconds = 0;
  let lockQueueWaitSeconds = 0;
  let blocksAllReads = false;
  let blocksAllWrites = false;
  let hasRuntimeAbort = false;

  for (const f of findings) {
    if (f.ruleId === 'PG_CONCURRENT_INSIDE_TX') {
      hasRuntimeAbort = true;
    }
    if (f.causesRewrite) {
      rewriteSeconds += Math.max(0.6, millions * 1.85);
      blocksAllWrites = true;
      if (String(f.lockMode).includes('ACCESS EXCLUSIVE') || String(f.lockMode).includes('COPY')) {
        blocksAllReads = true;
      }
    } else if (
      f.ruleId === 'PG_INDEX_NOT_CONCURRENT' ||
      f.ruleId === 'PG_ADD_UNIQUE_WITHOUT_USING_INDEX' ||
      f.ruleId === 'MYSQL_ADD_FK_OR_FULLTEXT_LOCK'
    ) {
      scanOrIndexSeconds += Math.max(0.4, millions * 0.95);
      blocksAllWrites = true;
    } else if (
      f.ruleId === 'PG_ADD_FK_WITHOUT_NOT_VALID' ||
      f.ruleId === 'PG_SET_NOT_NULL_FULL_SCAN' ||
      f.ruleId === 'PG_ADD_CHECK_WITHOUT_NOT_VALID'
    ) {
      scanOrIndexSeconds += Math.max(0.35, millions * 0.75);
      blocksAllWrites = true;
      if (f.ruleId === 'PG_SET_NOT_NULL_FULL_SCAN') {
        blocksAllReads = true;
      }
    }

    if (f.ruleId === 'PG_MISSING_LOCK_TIMEOUT') {
      lockQueueWaitSeconds = Math.max(lockQueueWaitSeconds, avgActiveQueryTailSec);
      blocksAllReads = true;
      blocksAllWrites = true;
    }

    if (String(f.lockMode).includes('ACCESS EXCLUSIVE')) {
      blocksAllReads = true;
      blocksAllWrites = true;
    }
  }

  const totalLockSeconds = Number((rewriteSeconds + scanOrIndexSeconds + lockQueueWaitSeconds).toFixed(2));
  const blockedReads = blocksAllReads ? Math.round(totalLockSeconds * qps * readRatio) : 0;
  const blockedWrites = blocksAllWrites ? Math.round(totalLockSeconds * qps * writeRatio) : 0;
  const blockedQueriesTotal = blockedReads + blockedWrites;

  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') penalty += 28;
    else if (f.severity === 'HIGH') penalty += 16;
    else penalty += 8;
  }
  const safetyScore = Math.max(0, 100 - penalty);

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;

  let verdict = 'READY_TO_SHIP';
  if (criticalCount > 0 || hasRuntimeAbort) verdict = 'BLOCK_DEPLOY';
  else if (highCount > 0 || findings.length > 0) verdict = 'NEEDS_GUARD';

  let connectionPoolRisk = 'ZERO_DOWNTIME_SAFE';
  if (blockedQueriesTotal >= 250 || totalLockSeconds >= 4 || hasRuntimeAbort) {
    connectionPoolRisk = 'POOL_EXHAUSTION_P0';
  } else if (blockedQueriesTotal > 0 || findings.length > 0) {
    connectionPoolRisk = 'ELEVATED_LATENCY';
  }

  return {
    tableRows,
    qps,
    estimatedLockSeconds: totalLockSeconds,
    rewriteSeconds: Number(rewriteSeconds.toFixed(2)),
    scanOrIndexSeconds: Number(scanOrIndexSeconds.toFixed(2)),
    lockQueueWaitSeconds: Number(lockQueueWaitSeconds.toFixed(2)),
    blockedReads,
    blockedWrites,
    blockedQueriesTotal,
    blocksAllReads,
    blocksAllWrites,
    hasRuntimeAbort,
    safetyScore,
    verdict,
    connectionPoolRisk
  };
}

/**
 * Audit a SQL migration string and return parsed statements, statement lock modes,
 * hazard findings, blast-radius simulation, and ready-to-run safe multi-step SQL scripts.
 */
export function auditSqlMigration(sqlText, options = {}) {
  const dialect = detectSqlDialect(sqlText, options.dialect || 'auto');
  const statements = splitSqlStatements(sqlText, { dialect });

  const findings = [];
  const statementSummaries = [];

  let inExplicitTx = false;
  let txStartLine = 1;
  let sessionLockTimeoutActive = false;
  let txLockTimeoutActive = false;

  // Track safe 3-step NOT NULL pattern: constraintName -> { table, column, validated }
  const notNullCheckConstraints = new Map();
  const validatedNotNullColumns = new Set();

  const phase1Steps = [];
  const phase2Steps = [];
  const rollbackSteps = [];
  let needsNoTxHeader = false;

  const pushFinding = (f) => {
    findings.push({
      id: `F${findings.length + 1}`,
      ...f
    });
  };

  for (const stmt of statements) {
    const clean = stmt.cleanSql;
    const masked = stmt.maskedSql;
    const upper = masked.toUpperCase().replace(/\s+/g, ' ').trim();

    // Transaction boundaries
    if (/^(?:BEGIN(?:\s+WORK|\s+TRANSACTION)?|START\s+TRANSACTION)\b/.test(upper)) {
      inExplicitTx = true;
      txStartLine = stmt.startLine;
      txLockTimeoutActive = false;
      statementSummaries.push({
        index: stmt.index,
        startLine: stmt.startLine,
        kind: 'TX_BEGIN',
        lockMode: 'NONE',
        sqlPreview: clean.slice(0, 96)
      });
      continue;
    }

    if (/^(?:COMMIT(?:\s+WORK|\s+TRANSACTION)?|END(?:\s+WORK|\s+TRANSACTION)?|ROLLBACK)\b/.test(upper)) {
      inExplicitTx = false;
      txLockTimeoutActive = false;
      statementSummaries.push({
        index: stmt.index,
        startLine: stmt.startLine,
        kind: 'TX_END',
        lockMode: 'NONE',
        sqlPreview: clean.slice(0, 96)
      });
      continue;
    }

    if (/^RESET\s+lock_timeout\b/i.test(clean)) {
      sessionLockTimeoutActive = false;
      txLockTimeoutActive = false;
      statementSummaries.push({
        index: stmt.index,
        startLine: stmt.startLine,
        kind: 'SET_CONFIG',
        lockMode: 'NONE',
        sqlPreview: clean.slice(0, 96)
      });
      continue;
    }

    const lt = parseNonZeroLockTimeout(clean);
    if (lt) {
      if (lt.scope === 'local') {
        txLockTimeoutActive = lt.active;
      } else {
        sessionLockTimeoutActive = lt.active;
      }
      statementSummaries.push({
        index: stmt.index,
        startLine: stmt.startLine,
        kind: 'SET_LOCK_TIMEOUT',
        lockMode: 'NONE',
        sqlPreview: clean.slice(0, 96)
      });
      continue;
    }

    const hasEffectiveLockTimeout = sessionLockTimeoutActive || (inExplicitTx && txLockTimeoutActive);

    // =========================================================================
    // PostgreSQL Rules (`14..17`)
    // =========================================================================
    if (dialect === 'pg') {
      // 1 & 2. CREATE [UNIQUE] INDEX [CONCURRENTLY]
      const createIdxMatch = clean.match(
        /^CREATE\s+(UNIQUE\s+)?INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([`"A-Za-z0-9_.]+)?\s*ON\s+(?:ONLY\s+)?([`"A-Za-z0-9_.]+)\s*([\s\S]+)$/i
      );
      if (createIdxMatch) {
        const isUnique = Boolean(createIdxMatch[1]);
        const isConcurrent = Boolean(createIdxMatch[2]);
        const rawIdxName = unquoteIdent(createIdxMatch[3] || '');
        const tableName = unquoteIdent(createIdxMatch[4]);
        const idxTail = createIdxMatch[5].trim();
        const safeIdxName = rawIdxName || `idx_${sanitizeIdentSlug(tableName)}_${stmt.index}`;

        statementSummaries.push({
          index: stmt.index,
          startLine: stmt.startLine,
          kind: 'CREATE_INDEX',
          table: tableName,
          lockMode: isConcurrent ? 'SHARE UPDATE EXCLUSIVE' : 'SHARE',
          sqlPreview: clean.slice(0, 96)
        });

        if (isConcurrent && inExplicitTx) {
          needsNoTxHeader = true;
          pushFinding({
            ruleId: 'PG_CONCURRENT_INSIDE_TX',
            severity: 'CRITICAL',
            line: stmt.startLine,
            table: tableName,
            lockMode: 'RUNTIME_TX_ABORT',
            causesRewrite: false,
            titleZh: `CREATE INDEX CONCURRENTLY 位于 BEGIN...COMMIT 事务内（行 ${txStartLine}）`,
            titleEn: `CREATE INDEX CONCURRENTLY inside BEGIN...COMMIT (started line ${txStartLine})`,
            detailZh: `PostgreSQL 严禁在显式事务块内执行 CONCURRENTLY，上线执行将立即抛出 ERROR 25001 中断发布。`,
            detailEn: `PostgreSQL aborts immediately with ERROR: CREATE INDEX CONCURRENTLY cannot run inside a transaction block.`,
            safeActionZh: `移出 BEGIN...COMMIT 并在迁移文件首行声明禁用外层事务（如 -- prisma-migrate-disable-next-transaction）。`,
            safeActionEn: `Move outside BEGIN...COMMIT and disable migration wrapper transactions (-- prisma-migrate-disable-next-transaction).`
          });
          phase1Steps.push(
            `-- [Outside Transaction] Build index concurrently without blocking writes\nCREATE ${isUnique ? 'UNIQUE ' : ''}INDEX CONCURRENTLY IF NOT EXISTS ${safeIdxName} ON ${tableName} ${idxTail};`
          );
          rollbackSteps.push(`DROP INDEX CONCURRENTLY IF EXISTS ${safeIdxName};`);
        } else if (!isConcurrent) {
          needsNoTxHeader = true;
          if (!hasEffectiveLockTimeout) {
            pushFinding({
              ruleId: 'PG_MISSING_LOCK_TIMEOUT',
              severity: 'HIGH',
              line: stmt.startLine,
              table: tableName,
              lockMode: 'LOCK_QUEUE_PILEUP',
              causesRewrite: false,
              titleZh: `表 ${tableName} 执行锁表建索引前未设置 lock_timeout`,
              titleEn: `DDL on ${tableName} executes without preceding SET LOCAL lock_timeout`,
              detailZh: `若表上存在慢查询，请求 SHARE 锁也会进入等待队列并阻塞后续并发修改。`,
              detailEn: `Acquiring SHARE lock without lock_timeout risks queueing behind long transactions.`,
              safeActionZh: `改用 CREATE INDEX CONCURRENTLY，并在所有剩余元数据 DDL 前加 SET LOCAL lock_timeout = '2s'。`,
              safeActionEn: `Switch to CREATE INDEX CONCURRENTLY and guard metadata DDL with SET LOCAL lock_timeout = '2s'.`
            });
          }
          pushFinding({
            ruleId: 'PG_INDEX_NOT_CONCURRENT',
            severity: 'CRITICAL',
            line: stmt.startLine,
            table: tableName,
            lockMode: 'SHARE',
            causesRewrite: false,
            titleZh: `表 ${tableName} 创建索引 ${safeIdxName} 未加 CONCURRENTLY`,
            titleEn: `Index ${safeIdxName} on ${tableName} omits CONCURRENTLY`,
            detailZh: `普通 CREATE INDEX 全程持有 SHARE 锁，在大表构建 B-Tree 期间 100% 阻塞 INSERT / UPDATE / DELETE。`,
            detailEn: `Standard CREATE INDEX holds a SHARE lock across the full build, blocking 100% of INSERT/UPDATE/DELETE traffic.`,
            safeActionZh: `改为事务外执行 CREATE ${isUnique ? 'UNIQUE ' : ''}INDEX CONCURRENTLY IF NOT EXISTS，并核验 pg_index.indisvalid。`,
            safeActionEn: `Run CREATE ${isUnique ? 'UNIQUE ' : ''}INDEX CONCURRENTLY IF NOT EXISTS outside a transaction block and verify pg_index.indisvalid.`
          });
          phase1Steps.push(
            `-- [Outside Transaction] Non-blocking online index build (SHARE UPDATE EXCLUSIVE)\nCREATE ${isUnique ? 'UNIQUE ' : ''}INDEX CONCURRENTLY IF NOT EXISTS ${safeIdxName} ON ${tableName} ${idxTail};`
          );
          phase2Steps.push(
            `-- Verify concurrent index completed cleanly (expect indisvalid = true)\nSELECT indexrelid::regclass AS index_name, indisvalid FROM pg_index WHERE indexrelid = '${safeIdxName}'::regclass;`
          );
          rollbackSteps.push(`DROP INDEX CONCURRENTLY IF EXISTS ${safeIdxName};`);
        } else {
          // Already clean concurrent index outside TX
          phase1Steps.push(`${clean};`);
          rollbackSteps.push(`DROP INDEX CONCURRENTLY IF EXISTS ${safeIdxName};`);
        }
        continue;
      }

      // 11. DROP INDEX [CONCURRENTLY]
      const dropIdxMatch = clean.match(/^DROP\s+INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+EXISTS\s+)?([`"A-Za-z0-9_.]+)/i);
      if (dropIdxMatch) {
        const isConcurrent = Boolean(dropIdxMatch[1]);
        const idxName = unquoteIdent(dropIdxMatch[2]);
        statementSummaries.push({
          index: stmt.index,
          startLine: stmt.startLine,
          kind: 'DROP_INDEX',
          table: idxName,
          lockMode: isConcurrent ? 'SHARE UPDATE EXCLUSIVE' : 'ACCESS EXCLUSIVE',
          sqlPreview: clean.slice(0, 96)
        });
        if (isConcurrent && inExplicitTx) {
          needsNoTxHeader = true;
          pushFinding({
            ruleId: 'PG_CONCURRENT_INSIDE_TX',
            severity: 'CRITICAL',
            line: stmt.startLine,
            table: idxName,
            lockMode: 'RUNTIME_TX_ABORT',
            causesRewrite: false,
            titleZh: `DROP INDEX CONCURRENTLY 位于事务块内`,
            titleEn: `DROP INDEX CONCURRENTLY cannot run inside BEGIN...COMMIT`,
            detailZh: `PostgreSQL 会在运行时报错终止迁移。`,
            detailEn: `PostgreSQL aborts DROP INDEX CONCURRENTLY inside explicit transaction blocks.`,
            safeActionZh: `移出 BEGIN...COMMIT 独立执行 DROP INDEX CONCURRENTLY IF EXISTS ${idxName};`,
            safeActionEn: `Execute DROP INDEX CONCURRENTLY IF EXISTS ${idxName}; outside any transaction block.`
          });
        } else if (!isConcurrent) {
          needsNoTxHeader = true;
          pushFinding({
            ruleId: 'PG_DROP_INDEX_NOT_CONCURRENT',
            severity: 'HIGH',
            line: stmt.startLine,
            table: idxName,
            lockMode: 'ACCESS EXCLUSIVE',
            causesRewrite: false,
            titleZh: `DROP INDEX ${idxName} 未加 CONCURRENTLY`,
            titleEn: `DROP INDEX ${idxName} acquires ACCESS EXCLUSIVE without CONCURRENTLY`,
            detailZh: `直接 DROP INDEX 会对所属表申请 ACCESS EXCLUSIVE 排他锁，遇到慢查询时阻塞全表 SELECT。`,
            detailEn: `Non-concurrent DROP INDEX requests ACCESS EXCLUSIVE on the table and queues behind active queries.`,
            safeActionZh: `改为事务外执行 DROP INDEX CONCURRENTLY IF EXISTS ${idxName};`,
            safeActionEn: `Use DROP INDEX CONCURRENTLY IF EXISTS ${idxName}; outside a transaction block.`
          });
          phase2Steps.push(`DROP INDEX CONCURRENTLY IF EXISTS ${idxName};`);
        }
        continue;
      }

      // 13. VACUUM FULL / CLUSTER / REINDEX without CONCURRENTLY
      if (/^(?:VACUUM\s*\(?[^)]*FULL|VACUUM\s+FULL|CLUSTER\b|REINDEX\s+(?:TABLE|INDEX|SCHEMA|DATABASE)\s+(?!CONCURRENTLY\b))/i.test(clean)) {
        const reindexConcInTx = /^REINDEX\b[\s\S]*\bCONCURRENTLY\b/i.test(clean) && inExplicitTx;
        if (!reindexConcInTx) {
          statementSummaries.push({
            index: stmt.index,
            startLine: stmt.startLine,
            kind: 'MAINTENANCE_REWRITE',
            lockMode: 'ACCESS EXCLUSIVE',
            sqlPreview: clean.slice(0, 96)
          });
          pushFinding({
            ruleId: 'PG_VACUUM_FULL_OR_CLUSTER_LOCK',
            severity: 'CRITICAL',
            line: stmt.startLine,
            table: 'database_object',
            lockMode: 'ACCESS EXCLUSIVE',
            causesRewrite: true,
            titleZh: `检测到 VACUUM FULL / CLUSTER / 非并发 REINDEX 排他重写`,
            titleEn: `VACUUM FULL / CLUSTER / Blocking REINDEX Locks Out All Traffic`,
            detailZh: `该命令在磁盘重整全表或索引期间全程持有 ACCESS EXCLUSIVE，读写请求 100% 挂死。`,
            detailEn: `Holds ACCESS EXCLUSIVE while rewriting heap/index files on disk, causing total read/write outage.`,
            safeActionZh: `索引维护改用 REINDEX INDEX CONCURRENTLY；表膨胀回收改用 pg_repack 在线重整。`,
            safeActionEn: `Use REINDEX INDEX CONCURRENTLY for indexes or pg_repack for online table compaction.`
          });
          continue;
        }
      }

      // 9a. DROP TABLE / TRUNCATE TABLE
      const dropOrTruncMatch = clean.match(/^(DROP\s+TABLE|TRUNCATE(?:\s+TABLE)?)\s+(?:IF\s+EXISTS\s+)?([`"A-Za-z0-9_.]+)/i);
      if (dropOrTruncMatch) {
        const verb = dropOrTruncMatch[1].toUpperCase();
        const tbl = unquoteIdent(dropOrTruncMatch[2]);
        statementSummaries.push({
          index: stmt.index,
          startLine: stmt.startLine,
          kind: verb.replace(/\s+/g, '_'),
          table: tbl,
          lockMode: 'ACCESS EXCLUSIVE',
          sqlPreview: clean.slice(0, 96)
        });
        if (!hasEffectiveLockTimeout) {
          pushFinding({
            ruleId: 'PG_MISSING_LOCK_TIMEOUT',
            severity: 'HIGH',
            line: stmt.startLine,
            table: tbl,
            lockMode: 'LOCK_QUEUE_PILEUP',
            causesRewrite: false,
            titleZh: `${verb} ${tbl} 前缺少 SET LOCAL lock_timeout`,
            titleEn: `${verb} ${tbl} missing preceding SET LOCAL lock_timeout`,
            detailZh: `申请 ACCESS EXCLUSIVE 排他锁未设超时阈值。`,
            detailEn: `Acquires ACCESS EXCLUSIVE without a lock_timeout safety fuse.`,
            safeActionZh: `前置执行 SET LOCAL lock_timeout = '2s'; 失败快速退避重试。`,
            safeActionEn: `Precede with SET LOCAL lock_timeout = '2s'; and retry with backoff.`
          });
        }
        pushFinding({
          ruleId: 'DESTRUCTIVE_DROP_OR_RENAME_BREAKING_ROLLOUT',
          severity: 'CRITICAL',
          line: stmt.startLine,
          table: tbl,
          lockMode: 'ACCESS EXCLUSIVE',
          causesRewrite: false,
          titleZh: `破坏性操作 ${verb} ${tbl} 导致滚动发布报错且不可逆丢数据`,
          titleEn: `Destructive ${verb} on ${tbl} Breaks N-1 Pods & Causes Irreversible Data Loss`,
          detailZh: `滚动升级期间旧版实例仍在读写 ${tbl}，直接删除或清空会引发生产 500 雪崩。`,
          detailEn: `Running N-1 application pods still querying ${tbl} will crash immediately during rollout.`,
          safeActionZh: `先在应用层下线对该表的全部读写并观测 24h，再在独立收缩窗口备份后执行删除。`,
          safeActionEn: `Remove all application reads/writes in Release N, verify 0 queries in pg_stat_user_tables, then drop in Release N+1.`
        });
        continue;
      }

      // PostgreSQL ALTER TABLE (including multi-action comma chains!)
      const alterMatch = clean.match(/^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([`"A-Za-z0-9_.]+)\s+([\s\S]+)$/i);
      const alterMaskedMatch = masked.match(/^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([`"A-Za-z0-9_.]+)\s+([\s\S]+)$/i);
      if (alterMatch && alterMaskedMatch) {
        const tableName = unquoteIdent(alterMatch[1]);
        const actionsClean = splitTopLevelCommaClauses(alterMatch[2]);
        const actionsMasked = splitTopLevelCommaClauses(alterMaskedMatch[2]);

        let stmtWorstLock = 'SHARE UPDATE EXCLUSIVE';
        let stmtNeedsLockTimeout = false;

        for (let aIdx = 0; aIdx < actionsClean.length; aIdx += 1) {
          const actClean = actionsClean[aIdx];
          const actMasked = actionsMasked[aIdx] || actClean;

          // Validate Constraint -> SHARE UPDATE EXCLUSIVE (safe!)
          const valMatch = actClean.match(/^VALIDATE\s+CONSTRAINT\s+([`"A-Za-z0-9_]+)/i);
          if (valMatch) {
            const cName = unquoteIdent(valMatch[1]).toLowerCase();
            if (notNullCheckConstraints.has(cName)) {
              const info = notNullCheckConstraints.get(cName);
              validatedNotNullColumns.add(`${info.table.toLowerCase()}.${info.column.toLowerCase()}`);
            }
            phase2Steps.push(`ALTER TABLE ${tableName} VALIDATE CONSTRAINT ${unquoteIdent(valMatch[1])};`);
            continue;
          }

          // Drop Constraint -> ACCESS EXCLUSIVE (fast metadata, check lock_timeout)
          if (/^DROP\s+CONSTRAINT\b/i.test(actClean)) {
            stmtWorstLock = 'ACCESS EXCLUSIVE';
            stmtNeedsLockTimeout = true;
            phase2Steps.push(`BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ${actClean};\nCOMMIT;`);
            continue;
          }

          // RENAME TO / RENAME COLUMN
          if (/^RENAME\s+(?:COLUMN\s+|TO\s+)/i.test(actClean)) {
            stmtWorstLock = 'ACCESS EXCLUSIVE';
            stmtNeedsLockTimeout = true;
            pushFinding({
              ruleId: 'DESTRUCTIVE_DROP_OR_RENAME_BREAKING_ROLLOUT',
              severity: 'HIGH',
              line: stmt.startLine,
              table: tableName,
              lockMode: 'ACCESS EXCLUSIVE',
              causesRewrite: false,
              titleZh: `表 ${tableName} 执行 ${actClean.slice(0, 40)} 破坏滚动发布兼容性`,
              titleEn: `In-place RENAME on ${tableName} Breaks N-1 Rolling Application Pods`,
              detailZh: `直接重命名字段或表名会让尚未下线的旧版容器立刻报 undefined_column / relation does not exist。`,
              detailEn: `Live N-1 pods referencing the old column/table name fail immediately during zero-downtime deploys.`,
              safeActionZh: `采用 Expand/Contract 三步法：新增新字段并双写 -> 回填历史数据切换读取 -> 下一版本删除旧字段。`,
              safeActionEn: `Use Expand/Contract: 1) ADD new column + dual-write, 2) backfill & switch reads, 3) DROP old column in next release.`
            });
            phase1Steps.push(`-- [Expand Phase] Add new column alongside existing column for dual-write instead of in-place RENAME on ${tableName}`);
            continue;
          }

          // DROP COLUMN
          const dropColMatch = actClean.match(/^DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?([`"A-Za-z0-9_]+)/i);
          if (dropColMatch && !/^DROP\s+CONSTRAINT\b/i.test(actClean)) {
            const colName = unquoteIdent(dropColMatch[1]);
            stmtWorstLock = 'ACCESS EXCLUSIVE';
            stmtNeedsLockTimeout = true;
            pushFinding({
              ruleId: 'DESTRUCTIVE_DROP_OR_RENAME_BREAKING_ROLLOUT',
              severity: 'HIGH',
              line: stmt.startLine,
              table: tableName,
              lockMode: 'ACCESS EXCLUSIVE',
              causesRewrite: false,
              titleZh: `表 ${tableName} 直接 DROP COLUMN ${colName}（破坏 N-1 旧实例查询）`,
              titleEn: `DROP COLUMN ${colName} on ${tableName} Breaks N-1 ORM SELECT * / Column Lists`,
              detailZh: `Prisma / Drizzle / TypeORM 默认在 SELECT 中显式列出所有旧字段，同批发布删列会导致滚动窗口期全量报错。`,
              detailEn: `ORMs like Prisma/Drizzle explicitly SELECT all schema columns; dropping ${colName} before N-1 pods drain triggers 500 errors.`,
              safeActionZh: `阶段 1 在 ORM 中标记忽略该列并完成发布；阶段 2 再在带 lock_timeout 的独立迁移中 DROP COLUMN。`,
              safeActionEn: `Phase 1: Ignore/remove column from ORM queries and deploy pods. Phase 2: Run guarded DROP COLUMN in follow-up migration.`
            });
            phase2Steps.push(
              `-- [Contract Phase - Run ONLY after 100% of app pods stop selecting ${colName}]\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} DROP COLUMN IF EXISTS ${colName};\nCOMMIT;`
            );
            continue;
          }

          // ADD COLUMN
          const addColMatch = actClean.match(
            /^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([`"A-Za-z0-9_]+)\s+([\s\S]+)$/i
          );
          const addColMaskedMatch = actMasked.match(
            /^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([`"A-Za-z0-9_]+)\s+([\s\S]+)$/i
          );
          if (addColMatch && !/^ADD\s+(?:CONSTRAINT|FOREIGN\s+KEY|UNIQUE|PRIMARY\s+KEY|CHECK|EXCLUDE)\b/i.test(actClean)) {
            const colName = unquoteIdent(addColMatch[1]);
            const colSpecClean = addColMatch[2].trim();
            const colSpecMasked = (addColMaskedMatch ? addColMaskedMatch[2] : colSpecClean).trim();
            stmtWorstLock = 'ACCESS EXCLUSIVE';
            stmtNeedsLockTimeout = true;

            const baseTypeMatch = colSpecClean.match(/^([A-Za-z0-9_]+(?:\s+varying)?(?:\s*\([^)]+\))?)/i);
            const colType = baseTypeMatch ? baseTypeMatch[1] : 'text';

            // Rule 14: Inline PRIMARY KEY or UNIQUE inside ADD COLUMN
            if (/\b(?:PRIMARY\s+KEY|UNIQUE)\b/i.test(colSpecMasked)) {
              needsNoTxHeader = true;
              const uqIdx = `idx_${sanitizeIdentSlug(tableName)}_${sanitizeIdentSlug(colName)}_uq`;
              pushFinding({
                ruleId: 'PG_ADD_COLUMN_INLINE_UNIQUE_OR_PK',
                severity: 'CRITICAL',
                line: stmt.startLine,
                table: tableName,
                lockMode: 'ACCESS EXCLUSIVE',
                causesRewrite: true,
                titleZh: `表 ${tableName} 新增列 ${colName} 内联声明 UNIQUE / PRIMARY KEY`,
                titleEn: `ADD COLUMN ${colName} on ${tableName} Includes Inline UNIQUE / PRIMARY KEY`,
                detailZh: `在 ADD COLUMN 中内联唯一或主键约束会在 ACCESS EXCLUSIVE 排他锁下同步构建索引乃至重写全表。`,
                detailEn: `Inline UNIQUE/PRIMARY KEY on ADD COLUMN builds an index synchronously under ACCESS EXCLUSIVE.`,
                safeActionZh: `拆分为：1) 先加普通可空列；2) 批量回填；3) CREATE UNIQUE INDEX CONCURRENTLY；4) ADD CONSTRAINT ... USING INDEX。`,
                safeActionEn: `Split into: 1) ADD nullable column, 2) batch backfill, 3) CREATE UNIQUE INDEX CONCURRENTLY, 4) ADD CONSTRAINT USING INDEX.`
              });
              phase1Steps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ADD COLUMN IF NOT EXISTS ${colName} ${colType};\nCOMMIT;\nCREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${uqIdx} ON ${tableName} (${colName});`
              );
              rollbackSteps.push(
                `DROP INDEX CONCURRENTLY IF EXISTS ${uqIdx};\nALTER TABLE ${tableName} DROP COLUMN IF EXISTS ${colName};`
              );
            }

            // Rule 4: Volatile DEFAULT check
            const defCleanMatch = colSpecClean.match(/\bDEFAULT\s+([\s\S]+?)(?:\s+(?:NOT\s+NULL|NULL|CONSTRAINT|CHECK|REFERENCES|UNIQUE|PRIMARY\s+KEY)\b|$)/i);
            const defMaskedMatch = colSpecMasked.match(/\bDEFAULT\s+([\s\S]+?)(?:\s+(?:NOT\s+NULL|NULL|CONSTRAINT|CHECK|REFERENCES|UNIQUE|PRIMARY\s+KEY)\b|$)/i);
            if (defCleanMatch && defMaskedMatch) {
              const defCheck = classifyPgDefaultExpression(defCleanMatch[1], defMaskedMatch[1]);
              if (defCheck.isVolatile) {
                const hasNotNull = /\bNOT\s+NULL\b/i.test(colSpecMasked);
                const chkName = `chk_${sanitizeIdentSlug(tableName)}_${sanitizeIdentSlug(colName)}_nn`;
                pushFinding({
                  ruleId: 'PG_ADD_COLUMN_VOLATILE_DEFAULT',
                  severity: 'CRITICAL',
                  line: stmt.startLine,
                  table: tableName,
                  lockMode: 'ACCESS EXCLUSIVE',
                  causesRewrite: true,
                  titleZh: `表 ${tableName} 新增列 ${colName} 使用易变默认值 ${defCleanMatch[1].trim()}`,
                  titleEn: `ADD COLUMN ${colName} on ${tableName} Uses Volatile DEFAULT (${defCleanMatch[1].trim()})`,
                  detailZh: `PostgreSQL 11–17 仅对常量和固定事务时间戳支持元数据秒加列；易变函数必须逐行计算，触发 ACCESS EXCLUSIVE 全表重写！`,
                  detailEn: `PostgreSQL 11–17 fast-default optimization does NOT apply to volatile functions (${defCleanMatch[1].trim()}), forcing a full heap rewrite under ACCESS EXCLUSIVE!`,
                  safeActionZh: `先新增不带旧行重写的可空列并设置后续新行 DEFAULT，分批 UPDATE 回填存量行，最后用 NOT VALID CHECK 升格 NOT NULL。`,
                  safeActionEn: `Add nullable column first, ALTER COLUMN SET DEFAULT for future inserts, backfill existing rows in batches, then validate NOT NULL via NOT VALID CHECK.`
                });
                phase1Steps.push(
                  `-- [Expand Phase] Metadata-only column add + default for future inserts (0 table rewrite)\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ADD COLUMN IF NOT EXISTS ${colName} ${colType};\nALTER TABLE ${tableName} ALTER COLUMN ${colName} SET DEFAULT ${defCleanMatch[1].trim()};\nCOMMIT;`
                );
                phase2Steps.push(
                  `-- [Backfill + Validate Phase] Backfill existing NULL rows in small batches, then enforce NOT NULL safely\n-- UPDATE ${tableName} SET ${colName} = ${defCleanMatch[1].trim()} WHERE id IN (SELECT id FROM ${tableName} WHERE ${colName} IS NULL LIMIT 5000);${
                    hasNotNull
                      ? `\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ADD CONSTRAINT ${chkName} CHECK (${colName} IS NOT NULL) NOT VALID;\nCOMMIT;\nALTER TABLE ${tableName} VALIDATE CONSTRAINT ${chkName};\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ALTER COLUMN ${colName} SET NOT NULL;\nALTER TABLE ${tableName} DROP CONSTRAINT ${chkName};\nCOMMIT;`
                      : ''
                  }`
                );
                rollbackSteps.push(
                  `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} DROP COLUMN IF EXISTS ${colName};\nCOMMIT;`
                );
                continue;
              }
            }

            // Safe metadata-only ADD COLUMN
            phase1Steps.push(
              `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ${actClean};\nCOMMIT;`
            );
            rollbackSteps.push(
              `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} DROP COLUMN IF EXISTS ${colName};\nCOMMIT;`
            );
            continue;
          }

          // Rule 5: ALTER [COLUMN] col [SET DATA] TYPE ...
          const alterTypeMatch = actClean.match(
            /^ALTER\s+(?:COLUMN\s+)?([`"A-Za-z0-9_]+)\s+(?:SET\s+DATA\s+)?TYPE\s+([\s\S]+)$/i
          );
          if (alterTypeMatch) {
            const colName = unquoteIdent(alterTypeMatch[1]);
            const targetType = alterTypeMatch[2].replace(/\s+USING\s+[\s\S]+$/i, '').trim();
            const hasUsingExpr = /\bUSING\b/i.test(alterTypeMatch[2]);
            stmtWorstLock = 'ACCESS EXCLUSIVE';
            stmtNeedsLockTimeout = true;

            if (!hasUsingExpr && isBinaryCoerciblePgTypeChange(targetType)) {
              phase1Steps.push(
                `-- Binary-coercible metadata-only widening (${colName} -> ${targetType})\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ALTER COLUMN ${colName} TYPE ${targetType};\nCOMMIT;`
              );
            } else {
              const shadowCol = `${colName}_v2`;
              pushFinding({
                ruleId: 'PG_ALTER_COLUMN_TYPE_REWRITE',
                severity: 'CRITICAL',
                line: stmt.startLine,
                table: tableName,
                lockMode: 'ACCESS EXCLUSIVE',
                causesRewrite: true,
                titleZh: `表 ${tableName} 修改列 ${colName} 类型为 ${targetType}（全表重写 + 重建索引）`,
                titleEn: `ALTER COLUMN ${colName} TYPE ${targetType} on ${tableName} Rewrites Full Table & Indexes`,
                detailZh: `非二进制兼容的类型变更会在 ACCESS EXCLUSIVE 锁下重写整张数据表并重建相关索引，千万行级大表将长时间停服。`,
                detailEn: `Changing ${colName} to ${targetType} rewrites every heap page and rebuilds dependent indexes under ACCESS EXCLUSIVE.`,
                safeActionZh: `采用影子列双写方案：新增 ${shadowCol} ${targetType} -> 触发器/应用层双写与分批回填 -> 切换读取后下线旧列。`,
                safeActionEn: `Use Expand/Contract shadow column: 1) ADD ${shadowCol} ${targetType}, 2) dual-write & batch backfill, 3) cut over reads & drop legacy column.`
              });
              phase1Steps.push(
                `-- [Expand Phase] Add shadow column ${shadowCol} without rewriting ${tableName}\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ADD COLUMN IF NOT EXISTS ${shadowCol} ${targetType};\nCOMMIT;`
              );
              phase2Steps.push(
                `-- [Backfill & Cutover Phase] Backfill ${shadowCol} in 5,000-row batches, switch app reads to ${shadowCol}, then drop old column in N+1\n-- UPDATE ${tableName} SET ${shadowCol} = ${colName}::${targetType} WHERE ${shadowCol} IS NULL AND id >= $1 AND id < $2;`
              );
              rollbackSteps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} DROP COLUMN IF EXISTS ${shadowCol};\nCOMMIT;`
              );
            }
            continue;
          }

          // Rule 7: ALTER [COLUMN] col SET NOT NULL
          const setNotNullMatch = actClean.match(/^ALTER\s+(?:COLUMN\s+)?([`"A-Za-z0-9_]+)\s+SET\s+NOT\s+NULL\b/i);
          if (setNotNullMatch) {
            const colName = unquoteIdent(setNotNullMatch[1]);
            stmtWorstLock = 'ACCESS EXCLUSIVE';
            stmtNeedsLockTimeout = true;
            const colKey = `${tableName.toLowerCase()}.${colName.toLowerCase()}`;
            if (!validatedNotNullColumns.has(colKey)) {
              const chkName = `chk_${sanitizeIdentSlug(tableName)}_${sanitizeIdentSlug(colName)}_nn`;
              pushFinding({
                ruleId: 'PG_SET_NOT_NULL_FULL_SCAN',
                severity: 'CRITICAL',
                line: stmt.startLine,
                table: tableName,
                lockMode: 'ACCESS EXCLUSIVE',
                causesRewrite: false,
                titleZh: `表 ${tableName}.${colName} 直接 SET NOT NULL 触发排他锁全表扫描`,
                titleEn: `Direct SET NOT NULL on ${tableName}.${colName} Scans Full Table Under ACCESS EXCLUSIVE`,
                detailZh: `在无已验证非空 CHECK 约束前提下直接 SET NOT NULL，PostgreSQL 会持有 ACCESS EXCLUSIVE 扫描全表每一行阻塞全部 SELECT/写入。`,
                detailEn: `Without a pre-validated CHECK (${colName} IS NOT NULL) constraint, PostgreSQL scans every row under ACCESS EXCLUSIVE.`,
                safeActionZh: `先 ADD CONSTRAINT ${chkName} CHECK (${colName} IS NOT NULL) NOT VALID，再 VALIDATE CONSTRAINT（不锁读写），最后秒级 SET NOT NULL。`,
                safeActionEn: `1) ADD CONSTRAINT ${chkName} CHECK (${colName} IS NOT NULL) NOT VALID, 2) VALIDATE CONSTRAINT (SHARE UPDATE EXCLUSIVE), 3) instant SET NOT NULL.`
              });
              phase1Steps.push(
                `-- [Step 1] Instant metadata CHECK constraint (NOT VALID)\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ADD CONSTRAINT ${chkName} CHECK (${colName} IS NOT NULL) NOT VALID;\nCOMMIT;`
              );
              phase2Steps.push(
                `-- [Step 2] Online scan under SHARE UPDATE EXCLUSIVE (0 read/write blocking), then instant SET NOT NULL\nALTER TABLE ${tableName} VALIDATE CONSTRAINT ${chkName};\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ALTER COLUMN ${colName} SET NOT NULL;\nALTER TABLE ${tableName} DROP CONSTRAINT ${chkName};\nCOMMIT;`
              );
              rollbackSteps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ALTER COLUMN ${colName} DROP NOT NULL;\nALTER TABLE ${tableName} DROP CONSTRAINT IF EXISTS ${chkName};\nCOMMIT;`
              );
            } else {
              phase2Steps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ALTER COLUMN ${colName} SET NOT NULL;\nCOMMIT;`
              );
            }
            continue;
          }

          // Rule 6: ADD [CONSTRAINT name] FOREIGN KEY ... [NOT VALID]
          const addFkMatch = actClean.match(
            /^ADD\s+(?:CONSTRAINT\s+([`"A-Za-z0-9_]+)\s+)?FOREIGN\s+KEY\s*(\([^)]+\))\s*REFERENCES\s+([`"A-Za-z0-9_.]+)\s*([\s\S]+)$/i
          );
          if (addFkMatch) {
            const hasNotValid = /\bNOT\s+VALID\b/i.test(actMasked);
            const cName = unquoteIdent(
              addFkMatch[1] || `fk_${sanitizeIdentSlug(tableName)}_${stmt.index}_${aIdx + 1}`
            );
            const fkCols = addFkMatch[2];
            const parentTable = unquoteIdent(addFkMatch[3]);
            const refTail = addFkMatch[4].replace(/\bNOT\s+VALID\b/gi, '').trim();
            stmtWorstLock = 'SHARE ROW EXCLUSIVE';
            stmtNeedsLockTimeout = true;

            if (!hasNotValid) {
              pushFinding({
                ruleId: 'PG_ADD_FK_WITHOUT_NOT_VALID',
                severity: 'CRITICAL',
                line: stmt.startLine,
                table: `${tableName} -> ${parentTable}`,
                lockMode: 'SHARE ROW EXCLUSIVE (2 Tables)',
                causesRewrite: false,
                titleZh: `表 ${tableName} 添加外键 ${cName} 未加 NOT VALID（同时锁死父表 ${parentTable} 与子表）`,
                titleEn: `ADD FOREIGN KEY ${cName} (${tableName} -> ${parentTable}) Omits NOT VALID`,
                detailZh: `直接添加外键会同时持有子表 ${tableName} 与父表 ${parentTable} 的 SHARE ROW EXCLUSIVE 锁并扫描全表，阻塞双表写入。`,
                detailEn: `Locks BOTH ${tableName} and ${parentTable} in SHARE ROW EXCLUSIVE mode while scanning all child rows.`,
                safeActionZh: `拆为两步：先带 NOT VALID 秒级注册外键约束并提交，再执行 VALIDATE CONSTRAINT 在线校验历史数据。`,
                safeActionEn: `Two-step zero-downtime FK: 1) ADD CONSTRAINT ${cName} ... NOT VALID; COMMIT; 2) VALIDATE CONSTRAINT ${cName};`
              });
              phase1Steps.push(
                `-- [Step 1] Metadata-only FK registration with NOT VALID\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ADD CONSTRAINT ${cName} FOREIGN KEY ${fkCols} REFERENCES ${parentTable}${refTail ? ' ' + refTail : ''} NOT VALID;\nCOMMIT;`
              );
              phase2Steps.push(
                `-- [Step 2] Validate existing rows under SHARE UPDATE EXCLUSIVE (0 write blocking)\nALTER TABLE ${tableName} VALIDATE CONSTRAINT ${cName};`
              );
              rollbackSteps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} DROP CONSTRAINT IF EXISTS ${cName};\nCOMMIT;`
              );
            } else {
              phase1Steps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ${actClean};\nCOMMIT;`
              );
              rollbackSteps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} DROP CONSTRAINT IF EXISTS ${cName};\nCOMMIT;`
              );
            }
            continue;
          }

          // Rule 8: ADD [CONSTRAINT name] UNIQUE (...) without USING INDEX
          const addUqMatch = actClean.match(
            /^ADD\s+(?:CONSTRAINT\s+([`"A-Za-z0-9_]+)\s+)?UNIQUE\s+(?!USING\s+INDEX\b)(\([^)]+\))/i
          );
          if (addUqMatch) {
            needsNoTxHeader = true;
            const cName = unquoteIdent(addUqMatch[1] || `uq_${sanitizeIdentSlug(tableName)}_${stmt.index}`);
            const uqCols = addUqMatch[2];
            const concIdxName = `idx_${cName}`;
            stmtWorstLock = 'SHARE';
            stmtNeedsLockTimeout = true;

            pushFinding({
              ruleId: 'PG_ADD_UNIQUE_WITHOUT_USING_INDEX',
              severity: 'CRITICAL',
              line: stmt.startLine,
              table: tableName,
              lockMode: 'SHARE',
              causesRewrite: false,
              titleZh: `表 ${tableName} 直接 ADD CONSTRAINT ${cName} UNIQUE 阻塞全表写入`,
              titleEn: `ADD CONSTRAINT ${cName} UNIQUE on ${tableName} Omits USING INDEX`,
              detailZh: `直接添加 UNIQUE 约束会在持有 SHARE 锁期间同步扫描全表创建唯一索引，阻塞一切写入。`,
              detailEn: `Synchronously builds a unique B-Tree index under SHARE lock, blocking all INSERT/UPDATE/DELETE operations.`,
              safeActionZh: `先在事务外 CREATE UNIQUE INDEX CONCURRENTLY ${concIdxName}，再通过 UNIQUE USING INDEX 瞬间挂载约束。`,
              safeActionEn: `Pre-build CREATE UNIQUE INDEX CONCURRENTLY ${concIdxName} outside TX, then attach via ADD CONSTRAINT ${cName} UNIQUE USING INDEX ${concIdxName}.`
            });
            phase1Steps.push(
              `-- [Step 1 - Outside Transaction] Pre-build unique index concurrently\nCREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${concIdxName} ON ${tableName} ${uqCols};`
            );
            phase2Steps.push(
              `-- [Step 2] Instant metadata promotion to UNIQUE constraint\nBEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ADD CONSTRAINT ${cName} UNIQUE USING INDEX ${concIdxName};\nCOMMIT;`
            );
            rollbackSteps.push(
              `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} DROP CONSTRAINT IF EXISTS ${cName};\nCOMMIT;\nDROP INDEX CONCURRENTLY IF EXISTS ${concIdxName};`
            );
            continue;
          }

          // Rule 12: ADD [CONSTRAINT name] CHECK (...) [NOT VALID]
          const addChkMatch = actClean.match(
            /^ADD\s+(?:CONSTRAINT\s+([`"A-Za-z0-9_]+)\s+)?CHECK\s*(\([\s\S]+\))(?:\s+(NOT\s+VALID))?$/i
          );
          if (addChkMatch) {
            const cName = unquoteIdent(addChkMatch[1] || `chk_${sanitizeIdentSlug(tableName)}_${stmt.index}`);
            const chkExpr = addChkMatch[2].trim();
            const hasNotValid = Boolean(addChkMatch[3]) || /\bNOT\s+VALID\b/i.test(actMasked);
            stmtWorstLock = 'SHARE ROW EXCLUSIVE';
            stmtNeedsLockTimeout = true;

            const nnColMatch = chkExpr.match(/^\(\s*[`"']?([A-Za-z0-9_]+)[`"']?\s+IS\s+NOT\s+NULL\s*\)$/i);
            if (nnColMatch && hasNotValid) {
              notNullCheckConstraints.set(cName.toLowerCase(), {
                table: tableName,
                column: nnColMatch[1]
              });
            }

            if (!hasNotValid) {
              pushFinding({
                ruleId: 'PG_ADD_CHECK_WITHOUT_NOT_VALID',
                severity: 'HIGH',
                line: stmt.startLine,
                table: tableName,
                lockMode: 'SHARE ROW EXCLUSIVE',
                causesRewrite: false,
                titleZh: `表 ${tableName} 添加 CHECK 约束 ${cName} 未加 NOT VALID`,
                titleEn: `ADD CHECK Constraint ${cName} on ${tableName} Omits NOT VALID`,
                detailZh: `未加 NOT VALID 的 CHECK 约束会同步全表扫描并阻塞所有写入。`,
                detailEn: `Scans all existing rows while holding SHARE ROW EXCLUSIVE, blocking concurrent writes.`,
                safeActionZh: `先执行 ADD CONSTRAINT ${cName} CHECK ${chkExpr} NOT VALID，再独立执行 VALIDATE CONSTRAINT ${cName}。`,
                safeActionEn: `1) ADD CONSTRAINT ${cName} CHECK ${chkExpr} NOT VALID; 2) VALIDATE CONSTRAINT ${cName};`
              });
              phase1Steps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ADD CONSTRAINT ${cName} CHECK ${chkExpr} NOT VALID;\nCOMMIT;`
              );
              phase2Steps.push(`ALTER TABLE ${tableName} VALIDATE CONSTRAINT ${cName};`);
              rollbackSteps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} DROP CONSTRAINT IF EXISTS ${cName};\nCOMMIT;`
              );
            } else {
              phase1Steps.push(
                `BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE ${tableName} ${actClean};\nCOMMIT;`
              );
            }
            continue;
          }

          // Any other ALTER TABLE sub-action (e.g. SET DEFAULT, DROP DEFAULT, ATTACH PARTITION)
          if (!/^SET\s+\(/i.test(actClean)) {
            stmtWorstLock = 'ACCESS EXCLUSIVE';
            stmtNeedsLockTimeout = true;
          }
        }

        statementSummaries.push({
          index: stmt.index,
          startLine: stmt.startLine,
          kind: 'ALTER_TABLE',
          table: tableName,
          lockMode: stmtWorstLock,
          sqlPreview: clean.slice(0, 96)
        });

        // Rule 3: Missing lock_timeout on heavy PostgreSQL ALTER TABLE
        if (stmtNeedsLockTimeout && !hasEffectiveLockTimeout) {
          pushFinding({
            ruleId: 'PG_MISSING_LOCK_TIMEOUT',
            severity: 'HIGH',
            line: stmt.startLine,
            table: tableName,
            lockMode: 'LOCK_QUEUE_PILEUP',
            causesRewrite: false,
            titleZh: `表 ${tableName} 执行 ALTER TABLE（${stmtWorstLock}）前未设置 lock_timeout`,
            titleEn: `ALTER TABLE ${tableName} (${stmtWorstLock}) Missing Preceding SET LOCAL lock_timeout`,
            detailZh: `哪怕 5ms 的元数据改表，只要排在一条慢查询后面等待排他锁，后续所有普通 SELECT 查询都会排在它后面瞬间把连接池打满！`,
            detailEn: `Even a 5ms metadata ALTER TABLE waiting behind one active query forms an ACCESS EXCLUSIVE FIFO queue that blocks 100% of subsequent SELECTs!`,
            safeActionZh: `在事务首行加入 SET LOCAL lock_timeout = '2s'; 超时立即放弃并带退避重试，绝不阻塞线上读流量。`,
            safeActionEn: `Prepend SET LOCAL lock_timeout = '2s'; inside a short transaction with retry backoff so reads never pile up.`
          });
        }
        continue;
      }
    }

    // =========================================================================
    // MySQL (`8.0` / `8.4`) Rules
    // =========================================================================
    if (dialect === 'mysql') {
      // Destructive DROP TABLE / TRUNCATE
      const myDropMatch = clean.match(/^(DROP\s+TABLE|TRUNCATE(?:\s+TABLE)?)\s+(?:IF\s+EXISTS\s+)?([`"A-Za-z0-9_.]+)/i);
      if (myDropMatch) {
        const verb = myDropMatch[1].toUpperCase();
        const tbl = unquoteIdent(myDropMatch[2]);
        statementSummaries.push({
          index: stmt.index,
          startLine: stmt.startLine,
          kind: verb.replace(/\s+/g, '_'),
          table: tbl,
          lockMode: 'MDL EXCLUSIVE',
          sqlPreview: clean.slice(0, 96)
        });
        pushFinding({
          ruleId: 'DESTRUCTIVE_DROP_OR_RENAME_BREAKING_ROLLOUT',
          severity: 'CRITICAL',
          line: stmt.startLine,
          table: tbl,
          lockMode: 'MDL EXCLUSIVE',
          causesRewrite: false,
          titleZh: `MySQL 破坏性语句 ${verb} ${tbl} 影响滚动发布旧节点并清空数据`,
          titleEn: `MySQL Destructive ${verb} on ${tbl} Breaks Rolling Pods & Deletes Data`,
          detailZh: `未下线的 N-1 应用节点查询 ${tbl} 将直接抛出 Table doesn't exist。`,
          detailEn: `Active N-1 pods querying ${tbl} fail immediately and Buffer Pool eviction spikes mutex contention.`,
          safeActionZh: `先排空应用层读写并重命名归档观察，确认零流量后再低峰期清理。`,
          safeActionEn: `Drain all app reads/writes first, archive/quarantine for 24h, then drop off-peak.`
        });
        continue;
      }

      // MySQL CREATE INDEX without ALGORITHM=INPLACE, LOCK=NONE
      const myIdxMatch = clean.match(
        /^CREATE\s+(UNIQUE\s+|FULLTEXT\s+)?INDEX\s+([`"A-Za-z0-9_]+)\s+ON\s+([`"A-Za-z0-9_.]+)\s*(\([^)]+\))([\s\S]*)$/i
      );
      if (myIdxMatch) {
        const idxKind = (myIdxMatch[1] || '').trim().toUpperCase();
        const idxName = unquoteIdent(myIdxMatch[2]);
        const tbl = unquoteIdent(myIdxMatch[3]);
        const idxCols = myIdxMatch[4];
        const tail = myIdxMatch[5] || '';
        const hasLockNone = /\bLOCK\s*=\s*NONE\b/i.test(tail);
        const hasInplace = /\bALGORITHM\s*=\s*INPLACE\b/i.test(tail);

        statementSummaries.push({
          index: stmt.index,
          startLine: stmt.startLine,
          kind: 'MYSQL_CREATE_INDEX',
          table: tbl,
          lockMode: hasLockNone && hasInplace ? 'MDL ONLINE (LOCK=NONE)' : 'MDL UNGUARDED INDEX',
          sqlPreview: clean.slice(0, 96)
        });

        if (!hasLockNone || !hasInplace || idxKind === 'FULLTEXT') {
          pushFinding({
            ruleId: 'MYSQL_ADD_FK_OR_FULLTEXT_LOCK',
            severity: idxKind === 'FULLTEXT' ? 'CRITICAL' : 'HIGH',
            line: stmt.startLine,
            table: tbl,
            lockMode: idxKind === 'FULLTEXT' ? 'MDL SHARED_NO_WRITE' : 'MDL UNGUARDED',
            causesRewrite: false,
            titleZh: `MySQL 表 ${tbl} 创建索引 ${idxName} 未显式锁定 ALGORITHM=INPLACE, LOCK=NONE`,
            titleEn: `MySQL CREATE INDEX ${idxName} on ${tbl} Omits Explicit ALGORITHM=INPLACE, LOCK=NONE`,
            detailZh: `未显式声明 ALGORITHM=INPLACE, LOCK=NONE 时，一旦遇到不支持在线构建的索引类型（如 FULLTEXT 或前缀变更）会静默退化锁写。`,
            detailEn: `Without explicit ALGORITHM=INPLACE, LOCK=NONE, MySQL can silently fall back to write-blocking index builds.`,
            safeActionZh: `改用 ALTER TABLE ${tbl} ADD ${idxKind ? idxKind + ' ' : ''}INDEX ${idxName} ${idxCols}, ALGORITHM=INPLACE, LOCK=NONE;`,
            safeActionEn: `Use ALTER TABLE ${tbl} ADD ${idxKind ? idxKind + ' ' : ''}INDEX ${idxName} ${idxCols}, ALGORITHM=INPLACE, LOCK=NONE;`
          });
          phase1Steps.push(
            `-- Explicit non-blocking online secondary index assertion (MySQL 8.0+)\nSET SESSION lock_wait_timeout = 3;\nALTER TABLE \`${tbl}\` ADD ${idxKind && idxKind !== 'FULLTEXT' ? idxKind + ' ' : ''}INDEX \`${idxName}\` ${idxCols}, ALGORITHM=INPLACE, LOCK=NONE;`
          );
          rollbackSteps.push(
            `ALTER TABLE \`${tbl}\` DROP INDEX \`${idxName}\`, ALGORITHM=INPLACE, LOCK=NONE;`
          );
        }
        continue;
      }

      // MySQL ALTER TABLE
      const myAlterMatch = clean.match(/^ALTER\s+TABLE\s+([`"A-Za-z0-9_.]+)\s+([\s\S]+)$/i);
      const myAlterMasked = masked.match(/^ALTER\s+TABLE\s+([`"A-Za-z0-9_.]+)\s+([\s\S]+)$/i);
      if (myAlterMatch && myAlterMasked) {
        const tbl = unquoteIdent(myAlterMatch[1]);
        const bodyClean = myAlterMatch[2];
        const bodyMasked = myAlterMasked[2];
        const hasInstant = /\bALGORITHM\s*=\s*INSTANT\b/i.test(bodyMasked);
        const hasInplace = /\bALGORITHM\s*=\s*INPLACE\b/i.test(bodyMasked);
        const hasCopy = /\bALGORITHM\s*=\s*COPY\b/i.test(bodyMasked);
        const hasLockNone = /\bLOCK\s*=\s*NONE\b/i.test(bodyMasked);

        const clauses = splitTopLevelCommaClauses(bodyClean);
        let flaggedModifyCopy = false;

        for (const cl of clauses) {
          if (/^(?:ALGORITHM|LOCK)\s*=/i.test(cl)) continue;

          // Destructive DROP / RENAME COLUMN in MySQL
          if (/^(?:DROP\s+(?:COLUMN\s+)?[`"A-Za-z0-9_]+|RENAME\s+(?:COLUMN|TO)\b)/i.test(cl) && !/^DROP\s+(?:INDEX|KEY|FOREIGN\s+KEY)\b/i.test(cl)) {
            pushFinding({
              ruleId: 'DESTRUCTIVE_DROP_OR_RENAME_BREAKING_ROLLOUT',
              severity: 'HIGH',
              line: stmt.startLine,
              table: tbl,
              lockMode: 'MDL EXCLUSIVE (Metadata)',
              causesRewrite: false,
              titleZh: `MySQL 表 ${tbl} 执行 ${cl.slice(0, 36)} 破坏滚动发布旧实例`,
              titleEn: `MySQL ${cl.slice(0, 36)} on ${tbl} Breaks N-1 Application Pods`,
              detailZh: `应用层旧容器仍在读取该列时会触发 Unknown column 异常。`,
              detailEn: `Running N-1 pods still referencing the dropped/renamed column fail with ER_BAD_FIELD_ERROR.`,
              safeActionZh: `先发版移除 ORM 对该列的读写引用，下一版本再带 lock_wait_timeout=3 清理。`,
              safeActionEn: `Deploy app version ignoring the column first, then drop with lock_wait_timeout=3 in Release N+1.`
            });
          }

          // Rule 15: ADD COLUMN ... FIRST / AFTER
          const myAddPosMatch = cl.match(/^ADD\s+(?:COLUMN\s+)?([`"A-Za-z0-9_]+)\s+([\s\S]+?)\s+(FIRST|AFTER\s+[`"A-Za-z0-9_]+)\s*$/i);
          if (myAddPosMatch) {
            const col = unquoteIdent(myAddPosMatch[1]);
            const colDef = myAddPosMatch[2].trim();
            pushFinding({
              ruleId: 'MYSQL_ADD_COLUMN_POSITION_REWRITE',
              severity: 'HIGH',
              line: stmt.startLine,
              table: tbl,
              lockMode: 'INPLACE / ROW REBUILD (<8.0.29)',
              causesRewrite: true,
              titleZh: `MySQL 表 ${tbl} 新增列 ${col} 指定了 ${myAddPosMatch[3]} 位置重排`,
              titleEn: `MySQL ADD COLUMN ${col} Uses ${myAddPosMatch[3]} Position Reordering`,
              detailZh: `在 MySQL 8.0.12–8.0.28（及部分云 RDS 小版本）中，FIRST/AFTER 会导致 ALGORITHM=INSTANT 失效退化为整表重建，并存在主从列序错位风险。`,
              detailEn: `FIRST/AFTER disables ALGORITHM=INSTANT on MySQL <8.0.29 (forcing full table rebuild) and risks binlog replica column-order drift.`,
              safeActionZh: `去掉 FIRST/AFTER 追加在表尾，并显式声明 ALGORITHM=INSTANT;`,
              safeActionEn: `Omit FIRST/AFTER so the column appends at table tail and assert ALGORITHM=INSTANT.`
            });
            phase1Steps.push(
              `-- Append column at end of table for guaranteed metadata-only INSTANT execution\nSET SESSION lock_wait_timeout = 3;\nALTER TABLE \`${tbl}\` ADD COLUMN \`${col}\` ${colDef}, ALGORITHM=INSTANT;`
            );
            rollbackSteps.push(
              `SET SESSION lock_wait_timeout = 3;\nALTER TABLE \`${tbl}\` DROP COLUMN \`${col}\`, ALGORITHM=INSTANT;`
            );
          }

          // Rule 16: MySQL ADD FOREIGN KEY
          const myFkMatch = cl.match(/^ADD\s+(?:CONSTRAINT\s+([`"A-Za-z0-9_]+)\s+)?FOREIGN\s+KEY\b/i);
          if (myFkMatch) {
            const fkName = unquoteIdent(myFkMatch[1] || `fk_${sanitizeIdentSlug(tbl)}_${stmt.index}`);
            pushFinding({
              ruleId: 'MYSQL_ADD_FK_OR_FULLTEXT_LOCK',
              severity: 'CRITICAL',
              line: stmt.startLine,
              table: tbl,
              lockMode: 'MDL SHARED_NO_WRITE (Parent+Child)',
              causesRewrite: false,
              titleZh: `MySQL 表 ${tbl} 在线添加外键 ${fkName} 阻塞双表并发写入`,
              titleEn: `MySQL Online ADD FOREIGN KEY ${fkName} on ${tbl} Blocks Concurrent Writes`,
              detailZh: `开启 foreign_key_checks=1 时 MySQL 拒绝 LOCK=NONE，会对父子双表加 MDL 锁并全表校验，极易引发连接雪崩。`,
              detailEn: `With foreign_key_checks=1, MySQL disallows LOCK=NONE on ADD FOREIGN KEY and holds MDL locks across both tables.`,
              safeActionZh: `高并发大表改由应用层/异步巡检保证引用一致性，或使用 gh-ost 在线影子表迁移。`,
              safeActionEn: `Enforce referential integrity at application/service layer + secondary index, or migrate via gh-ost online shadow table.`
            });
            phase1Steps.push(
              `-- Prefer online secondary index instead of MDL-blocking FOREIGN KEY on high-QPS MySQL table \`${tbl}\`\n-- (If FK is strictly required, execute via gh-ost --alter="${cl.replace(/"/g, '\\"')}")`
            );
          }

          // Rule 10a: MODIFY / CHANGE COLUMN datatype change -> forces ALGORITHM=COPY
          const myModMatch = cl.match(/^(?:MODIFY|CHANGE)\s+(?:COLUMN\s+)?([`"A-Za-z0-9_]+)\s+([\s\S]+)$/i);
          if (myModMatch) {
            flaggedModifyCopy = true;
            const col = unquoteIdent(myModMatch[1]);
            const newDef = myModMatch[2].trim();
            pushFinding({
              ruleId: 'MYSQL_INSTANT_VS_COPY_REWRITE',
              severity: 'CRITICAL',
              line: stmt.startLine,
              table: tbl,
              lockMode: 'MDL SHARED_NO_WRITE (ALGORITHM=COPY)',
              causesRewrite: true,
              titleZh: `MySQL 表 ${tbl} 修改列 ${col} 定义触发 ALGORITHM=COPY 锁写拷表`,
              titleEn: `MySQL MODIFY/CHANGE COLUMN ${col} on ${tbl} Forces ALGORITHM=COPY Table Rebuild`,
              detailZh: `修改列数据类型/精度（如 DECIMAL/INT/字符集变更）在 MySQL 8.0 中会退化为 ALGORITHM=COPY，拷贝整张 10M+ 大表期间全表禁止写入！`,
              detailEn: `Changing column data type/precision (${newDef}) forces MySQL ALGORITHM=COPY, blocking 100% of writes while copying the entire table.`,
              safeActionZh: `使用 gh-ost / pt-online-schema-change 无锁影子表迁移，或采用新增影子列 + 双写回填方案。`,
              safeActionEn: `Run via gh-ost --execute (shadow table + binlog stream) or Expand/Contract shadow column (${col}_v2).`
            });
            phase1Steps.push(
              `-- Zero-downtime MySQL datatype migration via Expand shadow column (or gh-ost)\nSET SESSION lock_wait_timeout = 3;\nALTER TABLE \`${tbl}\` ADD COLUMN \`${col}_v2\` ${newDef}, ALGORITHM=INSTANT;`
            );
            phase2Steps.push(
              `-- Backfill \`${col}_v2\` in 5,000-row PK chunks, switch app reads/writes, or execute via gh-ost:\n-- gh-ost --database=app --table=${tbl} --alter="MODIFY COLUMN ${col} ${newDef}" --execute`
            );
          }
        }

        // Rule 10b: Missing explicit ALGORITHM=INSTANT or ALGORITHM=INPLACE, LOCK=NONE guard on MySQL ALTER TABLE
        if ((!hasInstant && !(hasInplace && hasLockNone)) || hasCopy) {
          if (!flaggedModifyCopy) {
            pushFinding({
              ruleId: 'MYSQL_INSTANT_VS_COPY_REWRITE',
              severity: hasCopy ? 'CRITICAL' : 'HIGH',
              line: stmt.startLine,
              table: tbl,
              lockMode: hasCopy ? 'ALGORITHM=COPY (Write Lock)' : 'UNGUARDED MDL ALTER',
              causesRewrite: hasCopy,
              titleZh: hasCopy
                ? `MySQL 表 ${tbl} 显式使用了 ALGORITHM=COPY 锁表重建`
                : `MySQL 表 ${tbl} 执行 ALTER TABLE 未显式声明 ALGORITHM=INSTANT 或 INPLACE, LOCK=NONE`,
              titleEn: hasCopy
                ? `MySQL ALTER TABLE ${tbl} Explicitly Requests Blocking ALGORITHM=COPY`
                : `MySQL ALTER TABLE ${tbl} Missing Explicit ALGORITHM=INSTANT or ALGORITHM=INPLACE, LOCK=NONE`,
              detailZh: `未加显式算法与 LOCK=NONE 断言时，MySQL 遇到不满足秒改条件的操作会自动降级为锁表拷贝，上线前无法在测试阶段第一时间暴露。`,
              detailEn: `Without explicit ALGORITHM=INSTANT or ALGORITHM=INPLACE, LOCK=NONE, MySQL silently degrades to blocking COPY/SHARED locks in production.`,
              safeActionZh: `在语句末尾强制追加 , ALGORITHM=INSTANT 或 , ALGORITHM=INPLACE, LOCK=NONE 及 SET SESSION lock_wait_timeout = 3;`,
              safeActionEn: `Append explicit , ALGORITHM=INSTANT or , ALGORITHM=INPLACE, LOCK=NONE with SET SESSION lock_wait_timeout = 3;`
            });
            if (phase1Steps.length === 0) {
              phase1Steps.push(
                `SET SESSION lock_wait_timeout = 3;\n${clean}, ALGORITHM=INPLACE, LOCK=NONE;`
              );
            }
          }
        }

        statementSummaries.push({
          index: stmt.index,
          startLine: stmt.startLine,
          kind: 'MYSQL_ALTER_TABLE',
          table: tbl,
          lockMode: hasInstant ? 'INSTANT (Metadata)' : hasInplace && hasLockNone ? 'INPLACE (LOCK=NONE)' : 'MDL SHARED_NO_WRITE / COPY',
          sqlPreview: clean.slice(0, 96)
        });
        continue;
      }
    }

    // Fallback statement summary (SELECT, INSERT, DO $$, CREATE FUNCTION, etc.)
    statementSummaries.push({
      index: stmt.index,
      startLine: stmt.startLine,
      kind: 'OTHER_SQL',
      lockMode: 'ROW / NONE',
      sqlPreview: clean.slice(0, 96)
    });
  }

  const blastRadius = estimateBlastRadius(findings, options);

  // Build deterministic ready-to-run Phase 1 / Phase 2 / Rollback scripts
  const noTxBanner = needsNoTxHeader
    ? `-- prisma-migrate-disable-next-transaction\n-- [IMPORTANT] Run CONCURRENTLY statements outside explicit BEGIN...COMMIT blocks\n`
    : '';

  const phase1ExpandSql =
    phase1Steps.length > 0
      ? `${noTxBanner}${phase1Steps.join('\n\n')}`
      : dialect === 'mysql'
        ? `-- Migration already satisfies MySQL online DDL checks\nSET SESSION lock_wait_timeout = 3;\n${String(sqlText || '').trim()}`
        : `-- Migration already satisfies PostgreSQL zero-downtime lock checks\n${String(sqlText || '').trim()}`;

  const phase2ValidateContractSql =
    phase2Steps.length > 0
      ? phase2Steps.join('\n\n')
      : `-- No Phase 2 backfill / VALIDATE / Contract steps required.`;

  const rollbackSql =
    rollbackSteps.length > 0
      ? `${needsNoTxHeader ? '-- Run CONCURRENTLY drops outside transaction blocks\n' : ''}${rollbackSteps.join('\n\n')}`
      : `-- No destructive state changes requiring automated DDL rollback.`;

  const combinedSafeScript = [
    `-- ============================================================================`,
    `-- ZeroLock DDL Safe Migration Runbook (${dialect === 'mysql' ? 'MySQL 8.0/8.4' : 'PostgreSQL 14-17'})`,
    `-- Safety Score: ${blastRadius.safetyScore}/100 · Verdict: ${blastRadius.verdict}`,
    `-- ============================================================================`,
    ``,
    `-- [PHASE 1: Zero-Downtime Expand / Online Index / NOT VALID Metadata]`,
    phase1ExpandSql,
    ``,
    `-- [PHASE 2: Online Validate / Chunked Backfill / Post-Deploy Contract]`,
    phase2ValidateContractSql,
    ``,
    `-- [EMERGENCY ROLLBACK SCRIPT]`,
    rollbackSql
  ].join('\n');

  return {
    dialect,
    statementCount: statements.length,
    statements: statementSummaries,
    findings,
    counts: {
      total: findings.length,
      critical: findings.filter((f) => f.severity === 'CRITICAL').length,
      high: findings.filter((f) => f.severity === 'HIGH').length,
      medium: findings.filter((f) => f.severity === 'MEDIUM').length
    },
    blastRadius,
    safePlan: {
      phase1ExpandSql,
      phase2ValidateContractSql,
      rollbackSql,
      combinedSafeScript
    }
  };
}

const DEFAULT_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  "vendor",
  ".next",
  ".turbo",
  "target"
]);

function detectMigrationFramework(rootDir, relFiles) {
  if (fs.existsSync(path.join(rootDir, "migration_lock.toml")) || relFiles.some((f) => /(^|\/)migration\.sql$/i.test(f))) {
    return "prisma";
  }
  if (fs.existsSync(path.join(rootDir, "meta", "_journal.json")) || relFiles.some((f) => /^\d{4}_.+\.sql$/i.test(path.basename(f)))) {
    return "drizzle";
  }
  if (relFiles.some((f) => /^[VRU]\d+(?:[._]\d+)*__.+\.sql$/i.test(path.basename(f)))) {
    return "flyway";
  }
  return "raw-sql";
}

/**
 * Recursively scan Prisma, Drizzle, Flyway, or raw .sql migration directories
 * for production lock-queue pileups and full-table rewrites.
 */
export function auditMigrationDirectory(directoryPath, options = {}) {
  const absRoot = path.resolve(String(directoryPath || "."));
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Migration directory not found: ${directoryPath}`);
  }
  const rootStat = fs.statSync(absRoot);
  const ignoreDirs = new Set([
    ...DEFAULT_SKIP_DIRS,
    ...(Array.isArray(options.ignoreDirs) ? options.ignoreDirs : [])
  ]);

  const sqlFiles = [];
  function walk(curPath) {
    const st = fs.statSync(curPath);
    if (st.isFile()) {
      if (/\.sql$/i.test(curPath)) sqlFiles.push(curPath);
      return;
    }
    if (!st.isDirectory()) return;
    const entries = fs.readdirSync(curPath, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (ent.name.startsWith(".") && ent.name !== ".") continue;
      if (ent.isDirectory()) {
        if (ignoreDirs.has(ent.name)) continue;
        walk(path.join(curPath, ent.name));
      } else if (ent.isFile() && /\.sql$/i.test(ent.name)) {
        sqlFiles.push(path.join(curPath, ent.name));
      }
    }
  }

  walk(absRoot);

  const baseDir = rootStat.isDirectory() ? absRoot : path.dirname(absRoot);
  const relFiles = sqlFiles.map((f) => path.relative(baseDir, f).replace(/\\/g, "/"));
  const frameworkDetected = rootStat.isDirectory() ? detectMigrationFramework(absRoot, relFiles) : "single-sql";

  const dialectPref = options.dialect || "auto";
  const tableRows = Number(options.tableRows) > 0 ? Number(options.tableRows) : 10000000;
  const qps = Number(options.qps) > 0 ? Number(options.qps) : 800;
  const strict = Boolean(options.strict);
  const onlyFlaggedFiles = Boolean(options.onlyFlaggedFiles);

  let totalCritical = 0;
  let totalHigh = 0;
  let totalMedium = 0;
  let totalFindings = 0;
  let worstSafetyScore = 100;
  let maxBlockedQueries = 0;
  let maxEstimatedLockSeconds = 0;

  const fileReports = [];
  for (let i = 0; i < sqlFiles.length; i += 1) {
    const absFile = sqlFiles[i];
    const relFile = relFiles[i] || path.basename(absFile);
    const sqlText = fs.readFileSync(absFile, "utf8");
    const result = auditSqlMigration(sqlText, {
      dialect: dialectPref,
      tableRows,
      qps
    });

    totalCritical += result.counts.critical;
    totalHigh += result.counts.high;
    totalMedium += result.counts.medium;
    totalFindings += result.counts.total;
    worstSafetyScore = Math.min(worstSafetyScore, result.blastRadius.safetyScore);
    maxBlockedQueries = Math.max(maxBlockedQueries, result.blastRadius.blockedQueriesTotal);
    maxEstimatedLockSeconds = Math.max(maxEstimatedLockSeconds, result.blastRadius.estimatedLockSeconds);

    if (onlyFlaggedFiles && result.counts.total === 0) {
      continue;
    }

    fileReports.push({
      file: relFile,
      dialect: result.dialect,
      statementCount: result.statementCount,
      verdict: result.blastRadius.verdict,
      safetyScore: result.blastRadius.safetyScore,
      connectionPoolRisk: result.blastRadius.connectionPoolRisk,
      estimatedLockSeconds: result.blastRadius.estimatedLockSeconds,
      blockedQueriesTotal: result.blastRadius.blockedQueriesTotal,
      counts: result.counts,
      findings: result.findings.map((f) => ({
        id: f.id,
        ruleId: f.ruleId,
        severity: f.severity,
        line: f.line,
        table: f.table || null,
        lockMode: f.lockMode,
        causesRewrite: Boolean(f.causesRewrite),
        title: f.titleEn,
        detail: f.detailEn,
        remediation: f.safeActionEn
      }))
    });
  }

  const blocked = totalCritical > 0 || (strict && totalFindings > 0);
  return {
    frameworkDetected,
    scannedFiles: sqlFiles.length,
    strictMode: strict,
    status: blocked ? "BLOCKED" : "PASS",
    worstSafetyScore,
    maxEstimatedLockSeconds,
    maxBlockedQueries,
    totals: {
      findings: totalFindings,
      critical: totalCritical,
      high: totalHigh,
      medium: totalMedium
    },
    files: fileReports
  };
}

