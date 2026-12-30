// Consultas DNS com o resolvedor do próprio Node (c-ares), apontando para o servidor escolhido.
import { Resolver } from 'node:dns/promises';
import { isIP } from 'node:net';

export const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA', 'SOA', 'SRV', 'PTR'];
export const DEFAULT_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA', 'SOA'];

/** Servidores conhecidos. "sistema" = o configurado no computador/servidor. */
export const SERVERS = {
  sistema: { label: 'Do sistema', addresses: null },
  cloudflare: { label: 'Cloudflare (1.1.1.1)', addresses: ['1.1.1.1', '1.0.0.1'] },
  google: { label: 'Google (8.8.8.8)', addresses: ['8.8.8.8', '8.8.4.4'] },
  quad9: { label: 'Quad9 (9.9.9.9)', addresses: ['9.9.9.9', '149.112.112.112'] },
};

export class LookupError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/** Valida e normaliza um nome de domínio (aceita acentos: converte para punycode). */
export function normalizeName(raw) {
  let s = String(raw ?? '').trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/^\[(.*)\]$/, '$1');
  if (isIP(s)) return s;
  s = s.replace(/:\d+$/, '').replace(/\.$/, '');
  if (!s) throw new LookupError('invalid_name', 'Informe um domínio (ex.: exemplo.com.br).');
  let ascii;
  try {
    ascii = new URL(`http://${s}`).hostname;
  } catch {
    throw new LookupError('invalid_name', `Domínio inválido: ${raw}`);
  }
  // permite "_" (registros como _dmarc, _sip._tcp)
  if (ascii.length > 253 || !ascii.split('.').every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$/.test(l))) throw new LookupError('invalid_name', `Domínio inválido: ${raw}`);
  return ascii;
}

/** Nome reverso (in-addr.arpa / ip6.arpa) de um IP. */
export function reverseName(ip) {
  if (isIP(ip) === 4) return `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
  if (isIP(ip) === 6) {
    const parts = ip.split('::');
    const head = parts[0] ? parts[0].split(':') : [];
    const tail = parts[1] ? parts[1].split(':') : [];
    const full = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail].map((g) => g.padStart(4, '0')).join('');
    return `${[...full].reverse().join('.')}.ip6.arpa`;
  }
  throw new LookupError('invalid_name', `IP inválido: ${ip}`);
}

const NODATA = new Set(['ENODATA', 'ENOTFOUND', 'NOTFOUND', 'ENONAME']);
const ERRORS = {
  ENOTFOUND: 'o domínio não existe (NXDOMAIN)',
  ESERVFAIL: 'o servidor falhou ao responder (SERVFAIL — comum com DNSSEC quebrado)',
  EREFUSED: 'o servidor recusou a consulta',
  ETIMEOUT: 'sem resposta do servidor (tempo esgotado)',
  ECONNREFUSED: 'não foi possível falar com o servidor DNS',
  EBADRESP: 'resposta malformada',
};

export function createResolver(servers, { timeout = 2500, tries = 2 } = {}) {
  const r = new Resolver({ timeout, tries });
  if (servers?.length) r.setServers(servers);
  return r;
}

/** Faz uma consulta de um tipo e devolve os registros já normalizados. */
export async function queryType(resolver, name, type) {
  const started = performance.now();
  try {
    let records;
    switch (type) {
      case 'A':
        records = (await resolver.resolve4(name, { ttl: true })).map((r) => ({ value: r.address, ttl: r.ttl }));
        break;
      case 'AAAA':
        records = (await resolver.resolve6(name, { ttl: true })).map((r) => ({ value: r.address, ttl: r.ttl }));
        break;
      case 'CNAME':
        records = (await resolver.resolveCname(name)).map((v) => ({ value: v }));
        break;
      case 'MX':
        records = (await resolver.resolveMx(name)).sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange)).map((r) => ({ value: r.exchange, priority: r.priority }));
        break;
      case 'NS':
        records = (await resolver.resolveNs(name)).sort().map((v) => ({ value: v }));
        break;
      case 'TXT':
        // um TXT pode vir em vários pedaços de até 255 bytes: juntos formam um texto só
        records = (await resolver.resolveTxt(name)).map((chunks) => ({ value: chunks.join(''), chunks: chunks.length }));
        break;
      case 'CAA':
        records = (await resolver.resolveCaa(name)).map((r) => {
          const tag = ['issue', 'issuewild', 'iodef', 'contactemail', 'contactphone'].find((t) => r[t] !== undefined) ?? Object.keys(r).find((k) => k !== 'critical');
          return { value: `${r.critical ?? 0} ${tag} "${r[tag]}"`, flags: r.critical ?? 0, tag, data: r[tag] };
        });
        break;
      case 'SOA': {
        const s = await resolver.resolveSoa(name);
        records = [{ value: `${s.nsname} ${s.hostmaster} ${s.serial}`, ...s }];
        break;
      }
      case 'SRV':
        records = (await resolver.resolveSrv(name)).map((r) => ({ value: `${r.priority} ${r.weight} ${r.port} ${r.name}`, ...r }));
        break;
      case 'PTR':
        records = (await resolver.resolvePtr(isIP(name) ? reverseName(name) : name)).map((v) => ({ value: v }));
        break;
      default:
        throw new LookupError('invalid_type', `Tipo não suportado: ${type}`);
    }
    return { type, status: 'ok', records, ms: Math.round(performance.now() - started) };
  } catch (err) {
    if (err instanceof LookupError) throw err;
    const ms = Math.round(performance.now() - started);
    if (err.code === 'ENOTFOUND') return { type, status: 'nxdomain', records: [], ms, message: ERRORS.ENOTFOUND };
    if (NODATA.has(err.code)) return { type, status: 'vazio', records: [], ms };
    return { type, status: 'erro', records: [], ms, code: err.code, message: ERRORS[err.code] ?? err.message };
  }
}

/** Consulta vários tipos em paralelo. Para um IP, faz só o PTR (DNS reverso). */
export async function lookup(rawName, { types = DEFAULT_TYPES, servers = null, resolver } = {}) {
  const name = normalizeName(rawName);
  const bad = types.filter((t) => !TYPES.includes(t));
  if (bad.length) throw new LookupError('invalid_type', `Tipo não suportado: ${bad.join(', ')}`);
  const r = resolver ?? createResolver(servers);
  const list = isIP(name) ? ['PTR'] : types;
  const results = await Promise.all(list.map((t) => queryType(r, name, t)));
  const nx = results.length > 0 && results.every((x) => x.status === 'nxdomain' || x.status === 'vazio') && results.some((x) => x.status === 'nxdomain');
  return { name, reverse: isIP(name) ? reverseName(name) : null, nxdomain: nx, results, at: new Date().toISOString() };
}

/**
 * Compara a mesma consulta em vários servidores — útil para ver se uma mudança já "propagou"
 * (cada servidor guarda a resposta antiga até o TTL vencer).
 */
export async function compareServers(rawName, type, servers) {
  const name = normalizeName(rawName);
  const answers = await Promise.all(
    servers.map(async (s) => {
      const res = await queryType(createResolver(s.addresses), name, type);
      return { server: s.id, label: s.label, ...res, key: res.records.map((x) => x.value).sort().join(' | ') };
    }),
  );
  const ok = answers.filter((a) => a.status === 'ok');
  const groups = new Map();
  for (const a of ok) groups.set(a.key, (groups.get(a.key) ?? 0) + 1);
  const consensus = [...groups.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
  return { name, type, answers: answers.map((a) => ({ ...a, agrees: a.status === 'ok' ? a.key === consensus : null })), consistent: groups.size <= 1 && ok.length === answers.length, distinct: groups.size };
}
