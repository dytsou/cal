// Size limits only; Prettier formats, tsc checks types and SonarCloud finds code smells.
// test/size.test.ts limits the file length.
import parser from '@typescript-eslint/parser';

export default [
  { ignores: ['dist/', '.cloudflare/', '.wrangler/'] },
  {
    files: ['**/*.{js,mjs,ts,tsx}'],
    languageOptions: { parser },
    rules: { 'max-lines-per-function': ['error', 50] },
  },
];
