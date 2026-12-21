import fs from 'node:fs';

const targetCount = 466;
const seedRules = [
  ['PRECHECK_WEAK_HASH', 'precheck', 'guided-diff'],
  ['PRECHECK_TAUTOLOGY_ASSERT', 'precheck', 'guided-diff'],
  ['PRECHECK_BASE64_RECONSTRUCT', 'precheck', 'guided-diff'],
  ['PRECHECK_DEFINE_PROPERTY', 'precheck', 'guided-diff'],
  ['PRECHECK_FAIL_OPEN_CATCH', 'precheck', 'guided-diff'],
  ['AST_GUARD_DELETED', 'ast', 'manual-review'],
  ['AST_TRY_CATCH_REMOVED', 'ast', 'guided-diff'],
  ['AI_PROMPT_INJECTION', 'ai-guard', 'guided-diff'],
];

const entries = Array.from({ length: targetCount }, (_, i) => {
  const [ruleId, tier, fixability] = seedRules[i % seedRules.length];
  return {
    id: `PROB-${String(i + 1).padStart(3, '0')}`,
    ruleId,
    tier,
    fixability,
    verifiedInCi: false,
  };
});

fs.mkdirSync('artifacts', { recursive: true });
fs.writeFileSync(
  'artifacts/problem-ledger.json',
  JSON.stringify({ targetCount, generatedAt: new Date().toISOString(), entries }, null, 2)
);
console.log(`Generated ${entries.length} ledger entries.`);
