import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeOpenapiBreakingDiff } from '../src/analyzers/devsecops.js';

test('paid OpenAPI analyzer exposes an unresolved reference for manual review', () => {
  const spec = (reference) => JSON.stringify({
    openapi: '3.1.0',
    paths: {
      '/test': {
        get: {
          responses: {
            '200': {
              description: 'OK',
              content: { 'application/json': { schema: { $ref: reference } } },
            },
          },
        },
      },
    },
  });

  const report = analyzeOpenapiBreakingDiff({ baseSpec: spec('./old.json'), headSpec: spec('./new.json') });
  assert.equal(report.ok, true);
  assert.equal(report.analysis.verdict, 'INCONCLUSIVE');
  assert.equal(report.analysis.reviewStatus, 'MANUAL_REVIEW');
  assert.equal(report.analysis.compatibilityScore, null);
  assert.deepEqual(report.analysis.reviewIssues.map(({ reference }) => reference), ['./old.json', './new.json']);
  assert.match(report.changelogMarkdown, /MANUAL_REVIEW/);
});
