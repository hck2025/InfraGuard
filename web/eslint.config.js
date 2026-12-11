import js from '@eslint/js';
import ts from 'typescript';
export default [
  { ignores: ['dist/**', 'node_modules/**', 'src/**/*.d.ts'] },
  js.configs.recommended,
  { files: ['*.js'], languageOptions: { ecmaVersion: 'latest', sourceType: 'module', globals: { console: 'readonly' } } },
  // Analyze executable TS/TSX as JSX without downloading a separate parser.
  // The strict TypeScript compiler validates types and unused declarations.
  { files: ['src/**/*.{ts,tsx}'], processor: {
    preprocess(source) { return [{ text: ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, jsx: ts.JsxEmit.Preserve } }).outputText, filename: 'source.jsx' }]; },
    postprocess(messages) { return messages.flat(); },
  } },
  { files: ['**/*.jsx'], languageOptions: { parserOptions: { ecmaFeatures: { jsx: true } }, globals: { window: 'readonly', document: 'readonly', fetch: 'readonly', AbortController: 'readonly', __HAS_RECHARTS__: 'readonly' } }, rules: { 'no-unused-vars': ['error', { varsIgnorePattern: '^[A-Z_]' }] } },
];
