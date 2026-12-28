// Shared ESLint 9 flat config for the lint kit. lint.py copies this file beside a link to
// the node_modules it installed from package.json (so the imports below resolve there, never in
// the repo) and runs ESLint in a folder laid out like the repo with --config pointing at that copy.
import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import globals from 'globals';
import * as espree from 'espree'; // ESLint's own parser, installed with it

const JS = ['**/*.js', '**/*.mjs', '**/*.cjs', '**/*.jsx'];
const TS = ['**/*.ts', '**/*.tsx', '**/*.mts', '**/*.cts'];
const APPS_SCRIPT = Object.fromEntries([ // what Google gives a script; the globals package has no such list
  'CacheService', 'CalendarApp', 'Charts', 'ContentService', 'DocumentApp', 'DriveApp', 'FormApp', 'GmailApp',
  'HtmlService', 'LockService', 'Logger', 'MailApp', 'PropertiesService', 'ScriptApp', 'Session', 'SlidesApp',
  'SpreadsheetApp', 'UrlFetchApp', 'Utilities',
].map((name) => [name, 'readonly']));
const unused = {
  argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrors: 'none',
  destructuredArrayIgnorePattern: '^_', ignoreRestSiblings: true,
};

// A .js file may be a module or a plain script (a top-level return, sloppy mode): it is right when it reads as either.
const moduleOrScript = {
  parse(code, options) {
    try {
      return espree.parse(code, options);
    } catch (asModule) {
      try {
        return espree.parse(code, { ...options, sourceType: 'commonjs' });
      } catch {
        throw asModule;
      }
    }
  },
};

// Marks what JSX names as used, <Button /> and the React that older builds turn it into: core ESLint does not.
const jsxUses = {
  create: ({ sourceCode }) => ({
    JSXOpeningElement(node) {
      let { name } = node;
      while (name.object) name = name.object;
      sourceCode.markVariableAsUsed(name.name, node);
      sourceCode.markVariableAsUsed('React', node);
    },
    JSXOpeningFragment: (node) => sourceCode.markVariableAsUsed('React', node),
  }),
};

export default [
  { ignores: ['**/node_modules/**', '**/dist/**', '**/build/**', '**/*.min.js', '.lint/**'] },
  { ...js.configs.recommended, files: [...JS, ...TS] },
  {
    files: JS, // read by ESLint's own parser: TypeScript's takes an await outside an async function, or a type, for fine
    plugins: { '@typescript-eslint': tseslint.plugin, kit: { rules: { 'jsx-uses': jsxUses } } },
    rules: { 'kit/jsx-uses': 'error' },
  },
  ...tseslint.configs.recommended.map((c) => ({ ...c, files: TS })),
  {
    files: [...JS, ...TS],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      parserOptions: { ecmaFeatures: { jsx: true } },
      globals: { ...globals.browser, ...globals.node, ...globals.serviceworker, ...APPS_SCRIPT },
    },
    rules: {
      'no-unused-vars': 'off',
      '@typescript-eslint/no-unused-vars': ['error', unused],
      'no-redeclare': ['error', { builtinGlobals: false }], // const crypto = require('crypto') is fine
      'no-control-regex': 'off', // ours look for control characters on purpose
      'no-unexpected-multiline': 'off', // it.each([...]) with the call on the next line, as Prettier writes it
      'no-empty': ['error', { allowEmptyCatch: true }],
      'no-irregular-whitespace': ['error', { skipRegExps: true, skipStrings: true }],
    },
  },
  { files: ['**/*.cjs'], languageOptions: { sourceType: 'commonjs' } },
  { files: ['**/*.js'], languageOptions: { parser: moduleOrScript } },
  {
    files: ['**/*.test.*', '**/*.spec.*', '**/__tests__/**', '**/test/**', '**/tests/**'],
    languageOptions: { globals: { ...globals.jest, ...globals.mocha } },
  },
  {
    files: TS,
    rules: {
      'no-redeclare': 'off', // overloads, and a type and a const of one name; tsc reports a real one
      '@typescript-eslint/no-explicit-any': 'off', // any is often chosen on purpose (JSON, dynamic imports)
    },
  },
];
