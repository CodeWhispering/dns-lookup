import { execFile } from 'node:child_process';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startLab } from '../scripts/laboratorio.mjs';

const bin = path.resolve(__dirname, '../bin/dns-consulta.js');
const run = (...args) => new Promise((r) => execFile(process.execPath, [bin, ...args], { env: { ...process.env, NO_COLOR: '1' } }, (err, stdout, stderr) => r({ code: err ? err.code : 0, stdout, stderr })));
let lab, a, b;
beforeAll(async () => {
  lab = await startLab();
  [a, b] = lab.servers.map((s) => s.addresses[0]);
});
afterAll(() => lab.close());

describe('linha de comando', () => {
  it('registros, reverso e NXDOMAIN', async () => {
    const r = await run('loja-exemplo.test', '-t', 'A,MX', '-s', a);
    expect(r.stdout).toBe('A      203.0.113.20  TTL 300s\nMX     10 mx1.provedor-email.test\nMX     20 mx2.provedor-email.test\n');
    expect((await run('192.0.2.10', '-s', a)).stdout).toContain('PTR    loja-exemplo.test');
    const nx = await run('sumiu.test', '-s', a);
    expect(nx.code).toBe(1);
    expect(nx.stdout).toContain('NXDOMAIN');
  });
  it('email com código 1 quando há problema; JSON', async () => {
    const bad = await run('email', 'mal-configurado.test', '-s', a);
    expect(bad.code).toBe(1);
    expect(bad.stdout).toMatch(/✕ SPF/);
    const good = await run('email', 'loja-exemplo.test', '-s', a, '--json');
    expect(good.code).toBe(0);
    expect(JSON.parse(good.stdout).score.ok).toBe(7);
  });
  it('comparar', async () => {
    const r = await run('comparar', 'loja-exemplo.test', '--servidores', `${a},${b}`);
    expect(r.stdout).toMatch(/= 127\.0\.0\.1:\d+\s+203\.0\.113\.20/);
    expect(r.stdout).toMatch(/≠ 127\.0\.0\.1:\d+\s+203\.0\.113\.10/);
    expect(r.stdout).toContain('2 respostas diferentes');
  });
  it('erros de uso', async () => {
    expect((await run()).code).toBe(2);
    expect((await run('a b')).stderr).toContain('Domínio inválido');
    expect((await run('x.test', '-s', 'meu-dns')).stderr).toContain('Servidor desconhecido');
    expect((await run('--nada')).code).toBe(2);
  });
});
