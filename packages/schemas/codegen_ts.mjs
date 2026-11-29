import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileFromFile } from 'json-schema-to-typescript';

const __dirname = dirname(fileURLToPath(import.meta.url));
const OUT_DIR = resolve(__dirname, 'generated/ts');
const CHECK_MODE = process.argv.includes('--check');

const BANNER = `/* eslint-disable */\n/**\n * AUTO-GENERATED from packages/schemas/*.schema.json.\n * Do not edit manually. Run \`npm run schemas:ts\` to regenerate.\n */\n\n`;

function normalizeLf(text) {
  return text.replace(/\r\n/g, '\n');
}

async function main() {
  const files = readdirSync(__dirname)
    .filter((f) => f.endsWith('.schema.json'))
    .sort();

  if (!CHECK_MODE) {
    mkdirSync(OUT_DIR, { recursive: true });
  }

  const exports = [];
  let drifted = false;

  for (const file of files) {
    const stem = file.replace(/\.schema\.json$/, '');
    const outPath = join(OUT_DIR, `${stem}.ts`);
    const ts = await compileFromFile(join(__dirname, file), {
      bannerComment: '',
      additionalProperties: false,
      style: {
        singleQuote: true,
      },
    });
    const content = normalizeLf(BANNER + ts.trimEnd() + '\n');
    exports.push(`export * from './${stem}';`);

    if (CHECK_MODE) {
      let existing = '';
      try {
        existing = normalizeLf(readFileSync(outPath, 'utf8'));
      } catch {
        existing = '';
      }
      if (existing !== content) {
        console.error(`Schema drift detected in ${outPath}`);
        drifted = true;
      }
    } else {
      writeFileSync(outPath, content, 'utf8');
    }
  }

  const indexPath = join(OUT_DIR, 'index.ts');
  const indexContent = normalizeLf(BANNER + exports.join('\n') + '\n');

  if (CHECK_MODE) {
    let existingIndex = '';
    try {
      existingIndex = normalizeLf(readFileSync(indexPath, 'utf8'));
    } catch {
      existingIndex = '';
    }
    if (existingIndex !== indexContent) {
      console.error(`Schema drift detected in ${indexPath}`);
      drifted = true;
    }
    if (drifted) {
      process.exit(1);
    }
    console.log(`TypeScript schemas up to date (${files.length} schemas).`);
  } else {
    writeFileSync(indexPath, indexContent, 'utf8');
    console.log(`Generated TypeScript types for ${files.length} schemas.`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
