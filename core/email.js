// Segurança de e-mail e certificados a partir do DNS: SPF, DMARC, MTA-STS, TLS-RPT, DKIM e CAA.
// Cada verificação devolve { status: 'ok' | 'atencao' | 'problema' | 'ausente', ... , notes: [] }.
import { queryType } from './lookup.js';

const txt = async (resolver, name) => {
  const r = await queryType(resolver, name, 'TXT');
  return { ...r, texts: r.records.map((x) => x.value) };
};

// ───────────────────────────────────────── SPF
const SPF_LOOKUP_MECHS = new Set(['include', 'a', 'mx', 'ptr', 'exists', 'redirect']);

export function parseSpf(record) {
  const terms = record.trim().split(/\s+/).slice(1);
  const out = { mechanisms: [], all: null, redirect: null, unknown: [] };
  for (const raw of terms) {
    const m = /^([+\-~?]?)([a-z0-9]+)(?:[:=](.*))?$/i.exec(raw);
    if (!m) {
      out.unknown.push(raw);
      continue;
    }
    const [, q, mech, value] = m;
    const name = mech.toLowerCase();
    if (name === 'redirect') out.redirect = value;
    else if (name === 'exp') continue;
    else if (name === 'all') out.all = q || '+';
    else if (['include', 'a', 'mx', 'ptr', 'exists', 'ip4', 'ip6'].includes(name)) out.mechanisms.push({ qualifier: q || '+', type: name, value: value ?? null });
    else out.unknown.push(raw);
  }
  return out;
}

/**
 * Analisa o SPF e conta as consultas DNS que ele gera (a RFC 7208 limita a 10; acima disso o
 * resultado é "permerror" e muitos provedores tratam o e-mail como não autenticado).
 */
export async function analyzeSpf(resolver, domain, { maxDepth = 10 } = {}) {
  const notes = [];
  const root = await txt(resolver, domain);
  const spfs = root.texts.filter((t) => /^v=spf1(\s|$)/i.test(t));
  if (!spfs.length) return { status: 'ausente', notes: ['Sem registro SPF: qualquer servidor pode mandar e-mail "em nome" do domínio sem ser barrado pelo SPF.'] };
  if (spfs.length > 1) return { status: 'problema', record: spfs.join(' / '), notes: [`${spfs.length} registros SPF — a RFC exige exatamente um; com dois, o resultado é erro (permerror).`] };
  const record = spfs[0];
  let lookups = 0;
  let voidLookups = 0;
  const tree = [];
  const seen = new Set();

  async function walk(name, rec, depth, into) {
    const p = parseSpf(rec);
    for (const m of p.mechanisms) {
      if (SPF_LOOKUP_MECHS.has(m.type)) lookups += 1;
      const node = { term: `${m.qualifier === '+' ? '' : m.qualifier}${m.type}${m.value ? `:${m.value}` : ''}`, children: [] };
      into.push(node);
      if (m.type === 'ptr') notes.push('Usa o mecanismo "ptr", que a RFC 7208 desaconselha (lento e pouco confiável).');
      if (m.type === 'include' && m.value) {
        if (seen.has(m.value)) {
          node.error = 'incluído de novo (laço)';
          continue;
        }
        seen.add(m.value);
        if (depth >= maxDepth) {
          node.error = 'profundidade máxima';
          continue;
        }
        const sub = await txt(resolver, m.value);
        const subSpf = sub.texts.find((t) => /^v=spf1(\s|$)/i.test(t));
        if (!subSpf) {
          voidLookups += 1;
          node.error = sub.status === 'nxdomain' ? 'domínio não existe' : 'sem SPF';
          continue;
        }
        node.record = subSpf;
        await walk(m.value, subSpf, depth + 1, node.children);
      }
    }
    if (p.redirect) {
      lookups += 1;
      const node = { term: `redirect=${p.redirect}`, children: [] };
      into.push(node);
      const sub = await txt(resolver, p.redirect);
      const subSpf = sub.texts.find((t) => /^v=spf1(\s|$)/i.test(t));
      if (subSpf && depth < maxDepth) {
        node.record = subSpf;
        await walk(p.redirect, subSpf, depth + 1, node.children);
      } else node.error = 'sem SPF';
    }
    return p;
  }
  const parsed = await walk(domain, record, 0, tree);
  let status = 'ok';
  const all = parsed.all ?? (parsed.redirect ? 'redirect' : null);
  if (all === '+') {
    status = 'problema';
    notes.push('Termina em "+all": autoriza QUALQUER servidor do mundo — o SPF não protege nada.');
  } else if (all === '?') {
    status = 'atencao';
    notes.push('Termina em "?all" (neutro): servidores não listados não são barrados.');
  } else if (all === '~') notes.push('Termina em "~all" (softfail): não listados são marcados como suspeitos. Com DMARC em quarantine/reject, é o recomendado.');
  else if (all === '-') notes.push('Termina em "-all": servidores não listados são recusados.');
  else if (!all) {
    status = 'atencao';
    notes.push('Sem "all" no final: o padrão é neutro, então servidores não listados não são barrados.');
  }
  if (lookups > 10) {
    status = 'problema';
    notes.push(`${lookups} consultas DNS — passa do limite de 10 da RFC 7208: o SPF dá erro (permerror). Troque includes por ip4/ip6 ou use subdomínios.`);
  } else if (lookups >= 8) {
    if (status === 'ok') status = 'atencao';
    notes.push(`${lookups} de 10 consultas DNS: perto do limite; um include novo pode quebrar o SPF.`);
  } else notes.push(`${lookups} de 10 consultas DNS permitidas.`);
  if (voidLookups > 2) {
    status = 'problema';
    notes.push(`${voidLookups} includes que não resolvem (o limite é 2).`);
  } else if (voidLookups) {
    if (status === 'ok') status = 'atencao';
    notes.push(`${voidLookups} include(s) apontando para domínio sem SPF.`);
  }
  if (parsed.unknown.length) {
    if (status === 'ok') status = 'atencao';
    notes.push(`Termos não reconhecidos: ${parsed.unknown.join(' ')}`);
  }
  if (record.length > 255 && root.records.find((r) => r.value === record)?.chunks === 1) notes.push('Registro com mais de 255 caracteres numa string só.');
  return { status, record, all, lookups, voidLookups, tree, notes };
}

// ───────────────────────────────────────── DMARC
export function parseTags(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim().toLowerCase();
    if (k) tags[k] = part.slice(i + 1).trim();
  }
  return tags;
}

export async function analyzeDmarc(resolver, domain, { organizational } = {}) {
  let r = await txt(resolver, `_dmarc.${domain}`);
  let list = r.texts.filter((t) => /^v=DMARC1\s*(;|$)/i.test(t));
  let inherited = null;
  // subdomínio sem DMARC herda o do domínio organizacional (p=sp=)
  if (!list.length && organizational && organizational !== domain) {
    r = await txt(resolver, `_dmarc.${organizational}`);
    list = r.texts.filter((t) => /^v=DMARC1\s*(;|$)/i.test(t));
    if (list.length) inherited = organizational;
  }
  if (!list.length) return { status: 'ausente', notes: ['Sem DMARC: os provedores não sabem o que fazer com e-mails que falham no SPF/DKIM, e você não recebe relatórios de quem usa seu domínio.'] };
  if (list.length > 1) return { status: 'problema', record: list.join(' / '), notes: ['Mais de um registro DMARC: os provedores ignoram todos.'] };
  const record = list[0];
  const t = parseTags(record);
  const notes = [];
  const policy = inherited ? (t.sp ?? t.p) : t.p;
  let status = 'ok';
  if (!['none', 'quarantine', 'reject'].includes(policy)) {
    status = 'problema';
    notes.push(`Política "p" inválida ou ausente (${policy ?? 'vazia'}).`);
  } else if (policy === 'none') {
    status = 'atencao';
    notes.push('p=none: só monitora. E-mail falso com seu domínio ainda chega na caixa de entrada — depois de conferir os relatórios, suba para quarantine e reject.');
  } else notes.push(policy === 'reject' ? 'p=reject: e-mail que falha é recusado — a proteção máxima.' : 'p=quarantine: e-mail que falha vai para o spam.');
  if (inherited) notes.push(`Herdado de _dmarc.${inherited} (política de subdomínio: ${t.sp ? `sp=${t.sp}` : `p=${t.p}`}).`);
  const pct = t.pct === undefined ? 100 : Number(t.pct);
  if (pct < 100) {
    if (status === 'ok') status = 'atencao';
    notes.push(`pct=${pct}: a política vale só para ${pct}% das mensagens.`);
  }
  if (t.sp && t.sp === 'none' && policy !== 'none' && !inherited) notes.push('sp=none: subdomínios ficam sem proteção.');
  if (!t.rua) notes.push('Sem rua=: você não recebe os relatórios agregados (quem está mandando e-mail pelo seu domínio).');
  if (t.adkim === 's' || t.aspf === 's') notes.push('Alinhamento estrito (adkim/aspf=s): o domínio precisa bater exatamente, sem subdomínios.');
  return { status, record, tags: t, policy, pct, inherited, notes };
}

// ───────────────────────────────────────── MTA-STS, TLS-RPT, DKIM, CAA
export async function analyzeMtaSts(resolver, domain) {
  const r = await txt(resolver, `_mta-sts.${domain}`);
  const rec = r.texts.find((t) => /^v=STSv1\s*;/i.test(t));
  if (!rec) return { status: 'ausente', notes: ['Sem MTA-STS: outros servidores podem entregar e-mail para você sem TLS se alguém interferir na conexão.'] };
  const tags = parseTags(rec);
  if (!tags.id) return { status: 'problema', record: rec, notes: ['Registro sem "id=".'] };
  return { status: 'ok', record: rec, tags, notes: [`Política publicada (id ${tags.id}). Confira também https://mta-sts.${domain}/.well-known/mta-sts.txt.`] };
}

export async function analyzeTlsRpt(resolver, domain) {
  const r = await txt(resolver, `_smtp._tls.${domain}`);
  const rec = r.texts.find((t) => /^v=TLSRPTv1\s*;/i.test(t));
  if (!rec) return { status: 'ausente', notes: ['Sem TLS-RPT: você não fica sabendo quando a entrega com TLS falha.'] };
  const tags = parseTags(rec);
  return tags.rua ? { status: 'ok', record: rec, tags, notes: [`Relatórios para ${tags.rua}.`] } : { status: 'problema', record: rec, notes: ['Sem "rua=" — não há para onde mandar os relatórios.'] };
}

/** Seletores DKIM mais comuns (Google, Microsoft 365, Mailchimp, Amazon SES, Zoho…). */
export const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'mail', 'dkim', 's1', 's2', 'zoho', 'smtp', 'mxvault'];
export async function findDkim(resolver, domain, selectors = DKIM_SELECTORS) {
  const found = [];
  await Promise.all(
    selectors.map(async (sel) => {
      const r = await txt(resolver, `${sel}._domainkey.${domain}`);
      const rec = r.texts.find((t) => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(t));
      if (!rec) return;
      const tags = parseTags(rec);
      const keyBits = tags.p ? Math.floor((Buffer.from(tags.p, 'base64').length - 38) * 8) : 0; // RSA: ~38 bytes de cabeçalho DER
      found.push({ selector: sel, record: rec, revoked: tags.p === '', type: tags.k ?? 'rsa', approxBits: tags.k === 'ed25519' ? 256 : keyBits > 0 ? Math.round(keyBits / 1024) * 1024 || keyBits : null });
    }),
  );
  found.sort((a, b) => a.selector.localeCompare(b.selector));
  const notes = [];
  let status = found.length ? 'ok' : 'ausente';
  if (!found.length) notes.push(`Nenhuma chave nos seletores comuns (${selectors.slice(0, 6).join(', ')}…). O DKIM pode existir com outro seletor — veja o cabeçalho DKIM-Signature (s=) de um e-mail enviado.`);
  for (const f of found) {
    if (!f.revoked && !(f.type === 'rsa' && f.approxBits && f.approxBits < 2048)) notes.push(`${f.selector}: chave ${f.type.toUpperCase()}${f.approxBits ? ` de ~${f.approxBits} bits` : ''}.`);
    if (f.revoked) notes.push(`${f.selector}: chave revogada (p= vazio).`);
    else if (f.type === 'rsa' && f.approxBits && f.approxBits < 2048) {
      status = 'atencao';
      notes.push(`${f.selector}: chave RSA de ~${f.approxBits} bits — troque por 2048.`);
    }
  }
  return { status, found, notes };
}

export async function analyzeCaa(resolver, domain) {
  // CAA vale para o nome e é herdado dos domínios-pai: sobe até achar
  const labels = domain.split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const name = labels.slice(i).join('.');
    const r = await queryType(resolver, name, 'CAA');
    if (r.records.length) {
      const issue = r.records.filter((x) => x.tag === 'issue').map((x) => x.data.split(';')[0].trim());
      const wild = r.records.filter((x) => x.tag === 'issuewild').map((x) => x.data.split(';')[0].trim());
      const iodef = r.records.find((x) => x.tag === 'iodef')?.data;
      const notes = [issue.length ? `Só ${issue.filter(Boolean).join(', ') || 'ninguém'} pode emitir certificados${name !== domain ? ` (herdado de ${name})` : ''}.` : 'Sem "issue": qualquer autoridade pode emitir certificados comuns.'];
      if (wild.length) notes.push(`Curinga (*.${domain}): ${wild.filter(Boolean).join(', ') || 'ninguém'}.`);
      if (iodef) notes.push(`Avisos de pedidos recusados vão para ${iodef}.`);
      return { status: issue.length ? 'ok' : 'atencao', name, records: r.records.map((x) => x.value), issue, notes };
    }
  }
  return { status: 'ausente', notes: ['Sem CAA: qualquer autoridade certificadora pode emitir certificado para o domínio. Um registro CAA restringe às que você usa.'] };
}

/** Domínio "organizacional" aproximado (sem a lista de sufixos públicos): trata .com.br, .co.uk etc. */
export function organizationalDomain(domain) {
  const l = domain.split('.');
  const two = /^(com|net|org|gov|edu|co|ac|mil|art|blog|eco|eng|ind|inf|med|nom|adv|arq|tur|ong|app|dev)$/;
  if (l.length >= 3 && l.at(-1).length === 2 && two.test(l.at(-2))) return l.slice(-3).join('.');
  return l.slice(-2).join('.');
}

export async function emailReport(resolver, domain) {
  const org = organizationalDomain(domain);
  const [mx, spf, dmarc, mtaSts, tlsRpt, dkim, caa] = await Promise.all([queryType(resolver, domain, 'MX'), analyzeSpf(resolver, domain), analyzeDmarc(resolver, domain, { organizational: org }), analyzeMtaSts(resolver, domain), analyzeTlsRpt(resolver, domain), findDkim(resolver, domain), analyzeCaa(resolver, domain)]);
  const nullMx = mx.records.length === 1 && mx.records[0].value === '' && mx.records[0].priority === 0;
  const mxCheck = nullMx
    ? { status: 'ok', records: [], notes: ['MX nulo (RFC 7505): o domínio declara que não recebe e-mail.'] }
    : mx.records.length
      ? { status: 'ok', records: mx.records, notes: [`${mx.records.length} servidor(es) de e-mail.`] }
      : { status: 'ausente', records: [], notes: [mx.status === 'nxdomain' ? 'O domínio não existe.' : 'Sem MX: e-mails para este domínio vão para o endereço A (ou falham).'] };
  // domínio que não manda nem recebe e-mail: DKIM, MTA-STS e TLS-RPT não se aplicam
  const noMail = nullMx && spf.all === '-' && spf.lookups === 0;
  const na = { status: 'na', notes: ['Não se aplica: o domínio declara que não manda nem recebe e-mail.'] };
  const report = { domain, organizational: org, noMail, mx: mxCheck, spf, dmarc, mtaSts: noMail && mtaSts.status === 'ausente' ? na : mtaSts, tlsRpt: noMail && tlsRpt.status === 'ausente' ? na : tlsRpt, dkim: noMail && dkim.status === 'ausente' ? na : dkim, caa };
  if (noMail) spf.notes.unshift('Domínio que não manda e-mail: "v=spf1 -all" é exatamente o recomendado.');
  const checks = ['mx', 'spf', 'dmarc', 'dkim', 'mtaSts', 'tlsRpt', 'caa'].map((k) => report[k].status);
  report.score = { ok: checks.filter((x) => x === 'ok' || x === 'na').length, total: checks.length, problems: checks.filter((x) => x === 'problema').length, warnings: checks.filter((x) => x === 'atencao' || x === 'ausente').length };
  return report;
}
