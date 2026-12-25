// Size limits only; Prettier formats and SonarCloud finds code smells.
// test/size.test.mjs applies the file limit to HTML and CSS too.
export default [
  { ignores: ['dist/', '.cloudflare/', '.wrangler/'] },
  { rules: { 'max-lines-per-function': ['error', 50] } },
];
