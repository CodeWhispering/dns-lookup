// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startLab } from '../scripts/laboratorio.mjs';
import { createDnsServer } from '../server/app.js';

const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const text = (el) => (typeof el === 'string' ? $(el) : el)?.textContent.replace(/\s+/g, ' ').trim();
const until = async (fn, ms = 4000) => {
  const end = Date.now() + ms;
  while (!fn()) {
    if (Date.now() > end) throw new Error('tempo esgotado');
    await new Promise((r) => setTimeout(r, 20));
  }
};
let lab, server;
const realFetch = globalThis.fetch;
beforeAll(async () => {
  lab = await startLab();
  server = createDnsServer({ servers: Object.fromEntries(lab.servers.map((s) => [s.id, { label: s.label, addresses: s.addresses }])), allowCustom: true, examples: ['loja-exemplo.test', 'mal-configurado.test'] });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  globalThis.fetch = (u, o) => realFetch(origin + u, o);
  document.documentElement.innerHTML = readFileSync(resolve(__dirname, '../index.html'), 'utf8').replace(/<script[\s\S]*?<\/script>/g, '');
  await import('../src/main.js');
  await until(() => document.body.dataset.state === 'pronto');
});
afterAll(async () => {
  globalThis.fetch = realFetch;
  await new Promise((r) => server.close(r));
  await lab.close();
});
const consult = async (name) => {
  $('#name').value = name;
  $('#ask').requestSubmit();
  await until(() => document.body.dataset.state !== 'consultando' && $('#go').disabled === false);
};

describe('painel', () => {
  it('servidores, tipos e exemplos vindos da config', () => {
    expect($$('#server option').map((o) => o.value)).toEqual(['lab', 'lab-antigo', 'personalizado']);
    expect($$('#types input:checked').map((i) => i.value)).toEqual(['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA', 'SOA']);
    expect($$('#examples .chip').map(text)).toEqual(['loja-exemplo.test', 'mal-configurado.test']);
  });

  it('registros em tabela, com os tipos sem resposta resumidos', async () => {
    await consult('loja-exemplo.test');
    await until(() => text('#rec-out h2') === 'loja-exemplo.test');
    const rows = $$('#rec-out tbody tr').map((tr) => [...tr.children].map(text));
    expect(rows[0]).toEqual(['A', '203.0.113.20', '', '5 min']);
    expect(rows.find((r) => r[0] === 'MX')).toEqual(['MX', 'mx1.provedor-email.test', 'prioridade 10', '']) // o Node só devolve TTL para A e AAAA;
    expect(text('.empties')).toBe('CNAME sem registro');
  });

  it('servidor personalizado aparece só quando escolhido', async () => {
    $('#server').value = 'personalizado';
    $('#server').dispatchEvent(new Event('change'));
    expect($('#custom-wrap').hidden).toBe(false);
    $('#custom').value = 'nao-e-ip';
    await consult('loja-exemplo.test');
    await until(() => !$('#toast').hidden);
    expect(text('#toast')).toMatch(/deve ser um IP/);
    $('#server').value = 'lab';
    $('#server').dispatchEvent(new Event('change'));
  });

  it('aba de e-mail consulta sozinha e mostra os cartões com status', async () => {
    $('#name').value = 'mal-configurado.test';
    $('#tab-mail').click();
    await until(() => text('#mail-out h2') === 'mal-configurado.test');
    expect(text('.score')).toMatch(/^1\/7 ?1 problema\(s\) e 5 ponto\(s\) de atenção$/);
    const cards = Object.fromEntries($$('.card').map((c) => [text(c.querySelector('h3')), text(c.querySelector('.st'))]));
    expect(cards['SPF — quem pode enviar']).toBe('✕Problema');
    expect(cards['DMARC — o que fazer com e-mail falso']).toBe('!Atenção');
    expect(text('.meter span')).toBe('15/10 consultas');
    expect($('.meter__bar i').classList.contains('over')).toBe(true);
    expect($$('.tree code').length).toBeGreaterThan(5);
  });

  it('propagação marca o servidor desatualizado', async () => {
    $('#name').value = 'loja-exemplo.test';
    $('#tab-prop').click();
    await until(() => text('#prop-out h2') === 'loja-exemplo.test · A');
    expect(text('#prop-out .bad-text')).toMatch(/2 respostas diferentes/);
    const rows = $$('#prop-out tbody tr');
    expect(rows.map((r) => r.className)).toEqual(['', 'is-diff']);
    expect(text(rows[1].querySelector('.val'))).toBe('203.0.113.10');
  });
});
