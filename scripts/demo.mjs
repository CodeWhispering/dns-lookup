// Demonstração sem internet: o laboratório DNS (zonas inventadas em ".test") e o painel usando
// esses servidores. npm run build && npm run demo → http://127.0.0.1:3031
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startLab } from './laboratorio.mjs';
import { createDnsServer } from '../server/app.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const i = process.argv.indexOf('--porta');
const port = Number(i >= 0 ? process.argv[i + 1] : 3031);
const lab = await startLab();
const servers = Object.fromEntries(lab.servers.map((s) => [s.id, { label: s.label, addresses: s.addresses }]));
const dist = resolve(root, 'dist');
const server = createDnsServer({ servers, allowCustom: false, staticDir: existsSync(dist) ? dist : null, examples: ['loja-exemplo.test', 'mal-configurado.test', 'sem-email.test', '192.0.2.10'], rateLimit: { limit: 600, windowMs: 60_000 } });
server.listen(port, '127.0.0.1', () => {
  console.log(`Demonstração em http://127.0.0.1:${port} — servidores do laboratório: ${lab.servers.map((s) => s.addresses[0]).join(', ')}`);
  process.send?.({ ready: true, port });
});
const stop = async () => {
  await lab.close();
  server.close(() => process.exit(0));
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
