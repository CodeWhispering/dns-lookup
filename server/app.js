/**
 * API da consulta DNS. Com ADMIN_KEY definida, exige o cabeçalho X-Api-Key.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { HttpError, createHttpServer, createRouter, readJson, sendJson } from './http.js';
import { LookupError, SERVERS, TYPES, DEFAULT_TYPES, lookup, compareServers, createResolver, normalizeName } from '../core/lookup.js';
import { emailReport } from '../core/email.js';

const digest = (s) => createHash('sha256').update(String(s)).digest();

/** "1.1.1.1", "1.1.1.1:5353", "[2001:db8::1]:53" → endereço aceito pelo resolvedor. */
export function parseServerAddress(raw) {
  const s = String(raw ?? '').trim();
  let host = s;
  let port = null;
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
  if (v6) [, host, port] = v6;
  else if (/^[\d.]+:\d+$/.test(s)) [host, port] = s.split(':');
  if (!isIP(host)) throw new HttpError(422, 'validation_failed', 'Servidor DNS deve ser um IP (ex.: 1.1.1.1 ou 1.1.1.1:5353).');
  if (port !== null && !(Number(port) >= 1 && Number(port) <= 65535)) throw new HttpError(422, 'validation_failed', 'Porta inválida.');
  return port ? (isIP(host) === 6 ? `[${host}]:${port}` : `${host}:${port}`) : host;
}

export function createDnsServer({ servers = SERVERS, allowCustom = true, adminKey = '', staticDir = null, corsOrigins = [], examples = [], rateLimit = { limit: 90, windowMs: 60_000 } }) {
  const expected = adminKey ? digest(adminKey) : null;
  const handle = (handler) => async (ctx) => {
    if (expected) {
      const given = ctx.req.headers['x-api-key'];
      if (!given || !timingSafeEqual(digest(given), expected)) throw new HttpError(401, given ? 'invalid_key' : 'missing_key', 'Chave de acesso inválida ou ausente (cabeçalho X-Api-Key).');
    }
    try {
      return await handler(ctx);
    } catch (error) {
      if (error instanceof LookupError) throw new HttpError(422, error.code, error.message);
      throw error;
    }
  };
  const pickServer = (body) => {
    const id = body.servidor ?? Object.keys(servers)[0];
    if (id === 'personalizado') {
      if (!allowCustom) throw new HttpError(403, 'custom_disabled', 'Servidor personalizado desativado neste painel.');
      return { id, label: body.endereco, addresses: [parseServerAddress(body.endereco)] };
    }
    const s = servers[id];
    if (!s) throw new HttpError(422, 'validation_failed', `Servidor desconhecido: ${id}`);
    return { id, ...s };
  };
  const router = createRouter()
    .get('/api/config', handle(({ res }) => sendJson(res, 200, { servers: Object.entries(servers).map(([id, s]) => ({ id, label: s.label })), allowCustom, types: TYPES, defaultTypes: DEFAULT_TYPES, examples, keyRequired: Boolean(expected) })))
    .post(
      '/api/consultar',
      handle(async ({ req, res }) => {
        const body = await readJson(req);
        if (typeof body.nome !== 'string') throw new HttpError(422, 'validation_failed', 'Informe "nome": o domínio ou IP.');
        const types = body.tipos === undefined ? DEFAULT_TYPES : body.tipos;
        if (!Array.isArray(types) || !types.length) throw new HttpError(422, 'validation_failed', '"tipos" deve ser uma lista não vazia.');
        const server = pickServer(body);
        sendJson(res, 200, { ...(await lookup(body.nome, { types, servers: server.addresses })), server: { id: server.id, label: server.label } });
      }),
    )
    .post(
      '/api/email',
      handle(async ({ req, res }) => {
        const body = await readJson(req);
        const domain = normalizeName(body.dominio);
        if (isIP(domain)) throw new HttpError(422, 'validation_failed', 'Informe um domínio, não um IP.');
        const server = pickServer(body);
        sendJson(res, 200, { ...(await emailReport(createResolver(server.addresses), domain)), server: { id: server.id, label: server.label } });
      }),
    )
    .post(
      '/api/comparar',
      handle(async ({ req, res }) => {
        const body = await readJson(req);
        const type = body.tipo ?? 'A';
        if (!TYPES.includes(type) || type === 'PTR') throw new HttpError(422, 'validation_failed', `Tipo inválido: ${type}`);
        const ids = Array.isArray(body.servidores) && body.servidores.length ? body.servidores : Object.keys(servers);
        const list = ids.map((id) => {
          if (!servers[id]) throw new HttpError(422, 'validation_failed', `Servidor desconhecido: ${id}`);
          return { id, ...servers[id] };
        });
        sendJson(res, 200, await compareServers(body.nome, type, list));
      }),
    );
  return createHttpServer({ router, staticDir, corsOrigins, rateLimit });
}
