#!/usr/bin/env node
// Consulta DNS — linha de comando.
//   dns-consulta exemplo.com.br                    registros principais
//   dns-consulta exemplo.com.br -t MX,TXT --servidor google
//   dns-consulta 8.8.8.8                           DNS reverso (PTR)
//   dns-consulta email exemplo.com.br              SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA
//   dns-consulta comparar exemplo.com.br -t A      mesma consulta em vários servidores
import { parseArgs } from 'node:util';
import { SERVERS, TYPES, DEFAULT_TYPES, lookup, compareServers, createResolver, LookupError } from '../core/lookup.js';
import { emailReport } from '../core/email.js';

const HELP = `Uso:
  dns-consulta <domínio|IP> [-t TIPOS] [--servidor S] [--json]
  dns-consulta email <domínio> [--servidor S] [--json]
  dns-consulta comparar <domínio> [-t TIPO] [--servidores S1,S2,…] [--json]

Tipos: ${TYPES.join(', ')} (padrão: ${DEFAULT_TYPES.join(',')})
Servidores: ${Object.keys(SERVERS).join(', ')} ou um IP (ex.: 1.1.1.1, 10.0.0.2:5353)

Código de saída: 0 ok · 1 domínio inexistente / problema na configuração de e-mail · 2 erro de uso`;

let parsed;
try {
  parsed = parseArgs({ allowPositionals: true, options: { tipos: { type: 'string', short: 't' }, servidor: { type: 'string', short: 's' }, servidores: { type: 'string' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } });
} catch (err) {
  console.error(`${err.message}\n\n${HELP}`);
  process.exit(2);
}
const { values: o, positionals: pos } = parsed;
if (o.help) {
  console.log(HELP);
  process.exit(0);
}
const fail = (m) => {
  console.error(m);
  process.exit(2);
};
const serverFor = (s) => {
  if (!s) return { id: 'sistema', label: 'do sistema', addresses: null };
  if (SERVERS[s]) return { id: s, ...SERVERS[s] };
  if (/^[\d.]+(:\d+)?$|^\[[0-9a-f:]+\](:\d+)?$|^[0-9a-f:]+$/i.test(s)) return { id: s, label: s, addresses: [s] };
  fail(`Servidor desconhecido: ${s}`);
};
const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, t) => (tty ? `\x1b[${code}m${t}\x1b[0m` : t);
const MARK = { ok: c('32', '✓'), atencao: c('33', '!'), problema: c('31', '✕'), ausente: c('2', '–'), na: c('2', '·') };

const [first, second] = pos;
if (!first) fail(HELP);
try {
  if (first === 'email') {
    if (!second) fail('Informe o domínio.');
    const s = serverFor(o.servidor);
    const r = await emailReport(createResolver(s.addresses), (await import('../core/lookup.js')).normalizeName(second));
    if (o.json) console.log(JSON.stringify(r, null, 2));
    else {
      console.log(`${c('1', r.domain)} — ${r.score.ok}/${r.score.total} ok\n`);
      const names = { mx: 'MX', spf: 'SPF', dmarc: 'DMARC', dkim: 'DKIM', mtaSts: 'MTA-STS', tlsRpt: 'TLS-RPT', caa: 'CAA' };
      for (const [k, label] of Object.entries(names)) {
        const x = r[k];
        console.log(`${MARK[x.status]} ${c('1', label.padEnd(8))}${x.record ? c('2', x.record) : ''}`);
        for (const n of x.notes) console.log(`           ${n}`);
      }
    }
    process.exit(r.score.problems ? 1 : 0);
  }
  if (first === 'comparar') {
    if (!second) fail('Informe o domínio.');
    const type = (o.tipos ?? 'A').toUpperCase();
    const list = (o.servidores ? o.servidores.split(',') : ['sistema', 'cloudflare', 'google', 'quad9']).map((x) => serverFor(x.trim()));
    const r = await compareServers(second, type, list);
    if (o.json) console.log(JSON.stringify(r, null, 2));
    else {
      for (const a of r.answers) console.log(`${a.agrees === false ? c('31', '≠') : a.agrees ? c('32', '=') : c('2', '?')} ${a.label.padEnd(24)} ${a.status === 'ok' ? a.records.map((x) => x.value).join(', ') : c('2', a.message ?? 'sem registro')}${a.records[0]?.ttl !== undefined ? c('2', `  (TTL ${a.records[0].ttl}s)`) : ''}`);
      console.log(r.consistent ? c('32', '\nTodos iguais.') : c('31', `\n${r.distinct} respostas diferentes — a mudança ainda não propagou para todos.`));
    }
    process.exit(0);
  }
  const types = o.tipos ? o.tipos.toUpperCase().split(',').map((t) => t.trim()) : DEFAULT_TYPES;
  const s = serverFor(o.servidor);
  const r = await lookup(first, { types, servers: s.addresses });
  if (o.json) console.log(JSON.stringify(r, null, 2));
  else {
    if (r.nxdomain) console.log(c('31', `${r.name}: o domínio não existe (NXDOMAIN).`));
    for (const x of r.results) {
      if (x.status === 'ok') for (const rec of x.records) console.log(`${c('36', x.type.padEnd(6))} ${x.type === 'MX' ? `${rec.priority} ` : ''}${x.type === 'TXT' ? JSON.stringify(rec.value) : rec.value || '.'}${rec.ttl !== undefined ? c('2', `  TTL ${rec.ttl}s`) : ''}`);
      else if (x.status === 'erro') console.log(`${c('33', x.type.padEnd(6))} ${x.message}`);
    }
  }
  process.exit(r.nxdomain ? 1 : 0);
} catch (err) {
  fail(err instanceof LookupError ? err.message : `Erro: ${err.message}`);
}
