// Bundle the extension with esbuild. Tests are compiled by tsc (see tsconfig).
const { build } = require('esbuild');
const watch = process.argv.includes('--watch');

const config = {
  entryPoints: ['src/extension.ts'],
  outfile: 'dist/extension.js',
  bundle: true,
  platform: 'node',
  target: 'node18',
  external: ['vscode'],
  format: 'cjs',
  sourcemap: true,
  minify: !watch,
  logLevel: 'info',
};

if (watch) {
  build({ ...config, watch: true }).catch(() => {});
} else {
  build(config).then(() => console.log('build complete'));
}