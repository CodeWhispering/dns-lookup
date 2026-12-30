import { domainToASCII } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startLab, answer, buildZones } from '../scripts/laboratorio.mjs';
import { lookup, normalizeName, reverseName, compareServers, createResolver, queryType, TYPES } from '../core/lookup.js';
import { parseSpf, parseTags, analyzeSpf, analyzeDmarc, emailReport, organizationalDomain } from '../core/email.js';

let lab;
let srv;
beforeAll(async () => {
  lab = await startLab();
  srv = lab.servers[0].addresses;
});
afterAll(() => lab.close());

describe('nomes', () => {
  it('normaliza URL, maiúsculas, ponto final e acentos (punycode)', () => {
    expect(normalizeName(' https://Exemplo.COM.br/pagina?x=1 ')).toBe('exemplo.com.br');
    expect(normalizeName('exemplo.com.')).toBe('exemplo.com');
    expect(normalizeName('pão.com.br')).toBe(domainToASCII('pão.com.br'));
    expect(normalizeName('pão.com.br')).toMatch(/^xn--/);
    expect(normalizeName('_dmarc.exemplo.com')).toBe('_dmarc.exemplo.com');
    expect(normalizeName('2001:db8::1')).toBe('2001:db8::1');
    expect(() => normalizeName('')).toThrow(/Informe/);
    expect(() => normalizeName('a b.com')).toThrow(/inválido/);
    expect(() => normalizeName(`${'a'.repeat(64)}.com`)).toThrow(/inválido/);
  });
  it('nomes reversos IPv4 e IPv6', () => {
    expect(reverseName('192.0.2.10')).toBe('10.2.0.192.in-addr.arpa');
    expect(reverseName('2001:db8::1')).toBe('1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa');
  });
});

describe('consultas contra o laboratório', () => {
  it('todos os tipos, com TTL, prioridade e SOA', async () => {
    const r = await lookup('loja-exemplo.test', { types: TYPES.filter((t) => t !== 'PTR'), servers: srv });
    const by = Object.fromEntries(r.results.map((x) => [x.type, x]));
    expect(by.A.records).toEqual([{ value: '203.0.113.20', ttl: 300 }]);
    expect(by.AAAA.records[0].value).toBe('2001:db8::20');
    expect(by.MX.records.map((m) => `${m.priority} ${m.value}`)).toEqual(['10 mx1.provedor-email.test', '20 mx2.provedor-email.test']);
    expect(by.NS.records.map((x) => x.value)).toEqual(['ns1.loja-exemplo.test', 'ns2.loja-exemplo.test']);
    expect(by.TXT.records.map((x) => x.value)).toContain('verificacao-site=exemplo-123');
    expect(by.CAA.records.map((x) => x.value)).toEqual(['0 issue "letsencrypt.org"', '0 issuewild ";"', '0 iodef "mailto:seguranca@loja-exemplo.test"']);
    expect(by.SOA.records[0]).toMatchObject({ nsname: 'ns1.loja-exemplo.test', serial: 2026121001 });
    expect(by.CNAME.status).toBe('vazio');
    expect(r.nxdomain).toBe(false);
  });
  it('CNAME seguido, SRV, DNS reverso, TXT longo em pedaços', async () => {
    const www = await lookup('www.loja-exemplo.test', { types: ['CNAME', 'A'], servers: srv });
    expect(www.results.map((x) => x.records.map((y) => y.value))).toEqual([['loja-exemplo.test'], ['203.0.113.20']]);
    const srvRec = await lookup('_sip._tcp.loja-exemplo.test', { types: ['SRV'], servers: srv });
    expect(srvRec.results[0].records[0]).toMatchObject({ port: 5060, name: 'sip.loja-exemplo.test' });
    const ptr = await lookup('192.0.2.10', { servers: srv });
    expect(ptr).toMatchObject({ reverse: '10.2.0.192.in-addr.arpa', results: [{ type: 'PTR', records: [{ value: 'loja-exemplo.test' }] }] });
    const dkim = await queryType(createResolver(srv), 'google._domainkey.loja-exemplo.test', 'TXT');
    expect(dkim.records[0].chunks).toBeGreaterThan(1);
    expect(dkim.records[0].value).toMatch(/^v=DKIM1; k=rsa; p=[A-Za-z0-9+/=]{390,}$/);
  });
  it('NXDOMAIN, nome sem o tipo e servidor fora do ar', async () => {
    expect((await lookup('nao-existe.test', { types: ['A'], servers: srv })).nxdomain).toBe(true);
    expect((await lookup('loja-exemplo.test', { types: ['SRV'], servers: srv })).results[0].status).toBe('vazio');
    const dead = await queryType(createResolver(['127.0.0.1:1'], { timeout: 300, tries: 1 }), 'loja-exemplo.test', 'A');
    expect(dead.status).toBe('erro');
    expect(dead.message).toMatch(/servidor|tempo esgotado/);
    await expect(lookup('x.test', { types: ['XYZ'], servers: srv })).rejects.toThrow(/não suportado/);
  });
  it('laboratório responde NODATA com SOA na autoridade', () => {
    const r = answer(buildZones(), { name: 'loja-exemplo.test', type: 'SRV' });
    expect(r).toMatchObject({ rcode: 0, answers: [], authorities: [{ type: 'SOA' }] });
    expect(answer(buildZones(), { name: 'x.loja-exemplo.test', type: 'A' }).rcode).toBe(3);
  });
  it('comparação mostra quem ainda tem a resposta antiga', async () => {
    const r = await compareServers('loja-exemplo.test', 'A', lab.servers);
    expect(r).toMatchObject({ consistent: false, distinct: 2 });
    expect(r.answers.map((a) => a.records[0].value)).toEqual(['203.0.113.20', '203.0.113.10']);
    const same = await compareServers('loja-exemplo.test', 'MX', lab.servers);
    expect(same.consistent).toBe(true);
  });
});

describe('SPF e DMARC', () => {
  it('interpreta mecanismos e qualificadores', () => {
    expect(parseSpf('v=spf1 +a -mx:mail.x include:_spf.y ip4:1.2.3.0/24 ~all exp=e.x zzz')).toEqual({
      mechanisms: [
        { qualifier: '+', type: 'a', value: null },
        { qualifier: '-', type: 'mx', value: 'mail.x' },
        { qualifier: '+', type: 'include', value: '_spf.y' },
        { qualifier: '+', type: 'ip4', value: '1.2.3.0/24' },
      ],
      all: '~',
      redirect: null,
      unknown: ['zzz'],
    });
    expect(parseTags('v=DMARC1; p=reject;rua=mailto:a@b ; ;x')).toEqual({ v: 'DMARC1', p: 'reject', rua: 'mailto:a@b' });
  });
  it('conta as consultas pela árvore de includes', async () => {
    const r = createResolver(srv);
    const ok = await analyzeSpf(r, 'loja-exemplo.test');
    expect(ok).toMatchObject({ status: 'ok', lookups: 1, all: '~' });
    expect(ok.tree[0]).toMatchObject({ term: 'include:_spf.provedor-email.test', record: 'v=spf1 ip4:198.51.100.0/24 ip6:2001:db8:5::/48 -all' });
    const bad = await analyzeSpf(r, 'mal-configurado.test');
    expect(bad).toMatchObject({ status: 'problema', lookups: 15, voidLookups: 1, all: '?' });
    expect(bad.notes.join(' ')).toMatch(/passa do limite de 10/);
    expect((await analyzeSpf(r, 'dois-spf.test')).notes[0]).toMatch(/2 registros SPF/);
    expect((await analyzeSpf(r, 'nao-existe.test')).status).toBe('ausente');
  });
  it('DMARC: política, pct, rua e herança do domínio organizacional', async () => {
    const r = createResolver(srv);
    expect(await analyzeDmarc(r, 'loja-exemplo.test')).toMatchObject({ status: 'ok', policy: 'reject' });
    const weak = await analyzeDmarc(r, 'mal-configurado.test');
    expect(weak).toMatchObject({ status: 'atencao', policy: 'none', pct: 50 });
    expect(weak.notes.some((n) => n.startsWith('Sem rua='))).toBe(true);
    const sub = await analyzeDmarc(r, 'www.loja-exemplo.test', { organizational: 'loja-exemplo.test' });
    expect(sub).toMatchObject({ status: 'ok', inherited: 'loja-exemplo.test' });
  });
  it('domínio organizacional com sufixo de dois níveis', () => {
    expect(organizationalDomain('mail.loja.com.br')).toBe('loja.com.br');
    expect(organizationalDomain('a.b.exemplo.com')).toBe('exemplo.com');
    expect(organizationalDomain('x.co.uk')).toBe('x.co.uk');
  });
});

describe('relatório de e-mail completo', () => {
  it('bem configurado', async () => {
    const r = await emailReport(createResolver(srv), 'loja-exemplo.test');
    expect(r.score).toEqual({ ok: 7, total: 7, problems: 0, warnings: 0 });
    expect(r.dkim.found[0]).toMatchObject({ selector: 'google', type: 'rsa', approxBits: 2048 });
    expect(r.caa).toMatchObject({ status: 'ok', issue: ['letsencrypt.org'] });
  });
  it('mal configurado', async () => {
    const r = await emailReport(createResolver(srv), 'mal-configurado.test');
    expect(Object.fromEntries(['mx', 'spf', 'dmarc', 'dkim', 'mtaSts', 'tlsRpt', 'caa'].map((k) => [k, r[k].status]))).toEqual({ mx: 'ok', spf: 'problema', dmarc: 'atencao', dkim: 'atencao', mtaSts: 'ausente', tlsRpt: 'ausente', caa: 'ausente' });
    expect(r.dkim.found[0].approxBits).toBe(1024);
  });
  it('domínio que não usa e-mail: MX nulo, e DKIM/MTA-STS não se aplicam', async () => {
    const r = await emailReport(createResolver(srv), 'sem-email.test');
    expect(r.noMail).toBe(true);
    expect(r.mx.notes[0]).toMatch(/MX nulo/);
    expect([r.dkim.status, r.mtaSts.status, r.tlsRpt.status]).toEqual(['na', 'na', 'na']);
    expect(r.score.problems).toBe(0);
  });
  it('CAA herdado do domínio pai (e seguindo CNAME, como manda a RFC 8659)', async () => {
    const viaCname = await emailReport(createResolver(srv), 'www.loja-exemplo.test');
    expect(viaCname.caa).toMatchObject({ status: 'ok', name: 'www.loja-exemplo.test', issue: ['letsencrypt.org'] });
    const r = await emailReport(createResolver(srv), 'ns1.loja-exemplo.test');
    expect(r.caa).toMatchObject({ status: 'ok', name: 'loja-exemplo.test' });
    expect(r.caa.notes[0]).toMatch(/herdado de loja-exemplo\.test/);
  });
});
