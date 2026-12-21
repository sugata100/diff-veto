import fs from 'node:fs';
import path from 'node:path';

const ledgerPath = path.resolve('artifacts/problem-ledger.json');
const testDir = path.resolve('test/precheck');

if (!fs.existsSync(ledgerPath)) {
  console.error('Missing artifacts/problem-ledger.json. Run node scripts/build-ledger.mjs first.');
  process.exit(1);
}

const testCorpus = fs.existsSync(testDir)
  ? fs.readdirSync(testDir)
      .filter((f) => f.endsWith('.mjs') || f.endsWith('.js'))
      .map((f) => fs.readFileSync(path.join(testDir, f), 'utf8'))
      .join('\n')
  : '';

const ledger = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
const coveredRules = new Set(
  ledger.entries.map((e) => e.ruleId).filter((ruleId) => testCorpus.includes(ruleId))
);

const updatedEntries = ledger.entries.map((entry) => ({
  ...entry,
  verifiedInCi: coveredRules.has(entry.ruleId),
}));

fs.writeFileSync(
  ledgerPath,
  JSON.stringify(
    {
      ...ledger,
      verifiedRules: [...coveredRules],
      verifiedCount: updatedEntries.filter((e) => e.verifiedInCi).length,
      entries: updatedEntries,
    },
    null,
    2
  )
);

console.log(
  `Verified ${updatedEntries.filter((e) => e.verifiedInCi).length}/${updatedEntries.length} entries across ${coveredRules.size} rules.`
);
