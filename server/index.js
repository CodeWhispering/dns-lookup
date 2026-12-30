/**
 * Inicia a consulta DNS (API + painel). Variáveis em .env.
 */
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadEnvFile } from './http.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
await loadEnvFile(resolve(root, '.env'));
const { createDnsServer } = await import('./app.js');

const env = process.env;
const fail = (m) => {
  console.error(m);
  process.exit(1);
};
const host = env.HOST || '127.0.0.1';
const port = Number(env.PORT || 3031);
if (!Number.isInteger(port) || port < 1 || port > 65535) fail('PORT inválida.');
const adminKey = (env.ADMIN_KEY ?? '').trim();
if (adminKey && adminKey.length < 16) fail('ADMIN_KEY precisa ter pelo menos 16 caracteres.');
const local = ['127.0.0.1', 'localhost', '::1'].includes(host);
if (!local && !adminKey) fail('HOST não é local: defina ADMIN_KEY (16+ caracteres).');
const allowCustom = env.SERVIDOR_PERSONALIZADO ? env.SERVIDOR_PERSONALIZADO === '1' : local;
const dist = resolve(root, 'dist');
const staticDir = env.SERVE_STATIC === 'false' ? null : existsSync(dist) ? dist : null;
const server = createDnsServer({ allowCustom, adminKey, staticDir, corsOrigins: (env.CORS_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean) });
server.listen(port, host, () => {
  console.log(`Consulta DNS em http://${host}:${port}${staticDir ? '' : ' (só a API; o painel roda com npm run dev)'}`);
  process.send?.({ ready: true, port });
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
