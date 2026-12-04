// Offline-only bundling. Never load credentials or contact a deployment API.
import {build} from 'esbuild';
import {mkdir,copyFile} from 'node:fs/promises';
await mkdir('.dry-run/free',{recursive:true});
await build({entryPoints:['src/worker.mjs'],bundle:true,format:'esm',platform:'browser',target:'es2022',outfile:'.dry-run/worker.js'});
await copyFile('.dry-run/worker.js','.dry-run/free/worker.js');
console.log('Offline Worker bundles written (default and Free use identical source).');
