import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startLab } from '../scripts/laboratorio.mjs';
import { createDnsServer, parseServerAddress } from '../server/app.js';

let lab, server, url;
const post = async (path, body, headers = {}) => {
  const res = await fetch(`${url}/api${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
};
beforeAll(async () => {
  lab = await startLab();
  const servers = Object.fromEntries(lab.servers.map((s) => [s.id, { label: s.label, addresses: s.addresses }]));
  server = createDnsServer({ servers, allowCustom: true, examples: ['loja-exemplo.test'] });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  url = `http://127.0.0.1:${server.address().port}`;
});
afterAll(async () => {
  await new Promise((r) => server.close(r));
  await lab.close();
});

describe('API', () => {
  it('config lista servidores e tipos', async () => {
    const c = await (await fetch(`${url}/api/config`)).json();
    expect(c.servers.map((s) => s.id)).toEqual(['lab', 'lab-antigo']);
    expect(c).toMatchObject({ allowCustom: true, examples: ['loja-exemplo.test'], keyRequired: false });
  });
  it('consultar: servidor da lista, servidor digitado e validações', async () => {
    const r = await post('/consultar', { nome: 'loja-exemplo.test', tipos: ['A'], servidor: 'lab-antigo' });
    expect(r.body).toMatchObject({ name: 'loja-exemplo.test', server: { id: 'lab-antigo' }, results: [{ records: [{ value: '203.0.113.10' }] }] });
    const custom = await post('/consultar', { nome: 'loja-exemplo.test', tipos: ['A'], servidor: 'personalizado', endereco: lab.servers[0].addresses[0] });
    expect(custom.body.results[0].records[0].value).toBe('203.0.113.20');
    expect((await post('/consultar', { nome: 'x.test', servidor: 'personalizado', endereco: 'meu.dns.com' })).body.error.message).toMatch(/deve ser um IP/);
    expect((await post('/consultar', { nome: 'x.test', servidor: 'nada' })).status).toBe(422);
    expect((await post('/consultar', { nome: 'a b' })).body.error.code).toBe('invalid_name');
    expect((await post('/consultar', { nome: 'x.test', tipos: [] })).status).toBe(422);
    expect((await post('/consultar', { nome: 'x.test', tipos: ['ZZZ'], servidor: 'lab' })).body.error.code).toBe('invalid_type');
  });
  it('e-mail e comparação', async () => {
    const e = await post('/email', { dominio: 'mal-configurado.test', servidor: 'lab' });
    expect(e.body.spf).toMatchObject({ status: 'problema', lookups: 15 });
    expect((await post('/email', { dominio: '192.0.2.1' })).body.error.message).toMatch(/não um IP/);
    const c = await post('/comparar', { nome: 'loja-exemplo.test', tipo: 'A' });
    expect(c.body).toMatchObject({ consistent: false, distinct: 2 });
    expect((await post('/comparar', { nome: 'x.test', tipo: 'PTR' })).status).toBe(422);
  });
  it('servidor personalizado pode ser desligado; ADMIN_KEY exige chave', async () => {
    const s = createDnsServer({ allowCustom: false, adminKey: 'uma-chave-bem-longa' });
    await new Promise((r) => s.listen(0, '127.0.0.1', r));
    const u = `http://127.0.0.1:${s.address().port}/api`;
    expect((await fetch(`${u}/config`)).status).toBe(401);
    const res = await fetch(`${u}/consultar`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': 'uma-chave-bem-longa' }, body: JSON.stringify({ nome: 'x.test', servidor: 'personalizado', endereco: '1.1.1.1' }) });
    expect(res.status).toBe(403);
    await new Promise((r) => s.close(r));
  });
  it('endereços de servidor aceitos', () => {
    expect(parseServerAddress('1.1.1.1')).toBe('1.1.1.1');
    expect(parseServerAddress(' 10.0.0.2:5353 ')).toBe('10.0.0.2:5353');
    expect(parseServerAddress('[2001:db8::53]:53')).toBe('[2001:db8::53]:53');
    expect(parseServerAddress('2001:db8::53')).toBe('2001:db8::53');
    expect(() => parseServerAddress('1.1.1.1:99999')).toThrow(/Porta/);
  });
});
