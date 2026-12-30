// Laboratório: servidores DNS de verdade (UDP e TCP) rodando neste computador, com zonas
// inventadas no domínio reservado ".test" (RFC 2606). Usado nos testes e na demonstração, para
// mostrar cada análise sem depender da internet:
//   loja-exemplo.test      tudo certo (SPF, DMARC reject, DKIM 2048, MTA-STS, TLS-RPT, CAA)
//   mal-configurado.test   SPF com 12 consultas e "?all", DMARC p=none pct=50, DKIM 1024, sem CAA
//   sem-email.test         não manda nem recebe e-mail (MX nulo, SPF -all, DMARC reject)
//   dois-spf.test          dois registros SPF
// Dois servidores: o "novo" e um "desatualizado" (com o IP antigo da loja), para a comparação.
import { createSocket } from 'node:dgram';
import { createServer } from 'node:net';
import { generateKeyPairSync } from 'node:crypto';
import dnsPacket from 'dns-packet';

const SOA = (zone) => ({ mname: `ns1.${zone}`, rname: `hostmaster.${zone}`, serial: 2026121001, refresh: 3600, retry: 900, expire: 1209600, minimum: 300 });
const dkimKey = (bits) => generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const split255 = (s) => s.match(/.{1,255}/g);

export function buildZones({ lojaIp = '203.0.113.20' } = {}) {
  const z = {};
  const add = (name, type, data, ttl = 300) => ((z[name] ??= {})[type] ??= []).push({ name, type, ttl, data });
  // loja-exemplo.test — bem configurado
  const L = 'loja-exemplo.test';
  add(L, 'SOA', SOA(L), 3600);
  add(L, 'NS', `ns1.${L}`, 86400);
  add(L, 'NS', `ns2.${L}`, 86400);
  add(L, 'A', lojaIp);
  add(L, 'AAAA', '2001:db8::20');
  add(L, 'MX', { preference: 10, exchange: `mx1.provedor-email.test` });
  add(L, 'MX', { preference: 20, exchange: `mx2.provedor-email.test` });
  add(L, 'TXT', ['v=spf1 include:_spf.provedor-email.test ip4:203.0.113.0/24 ~all']);
  add(L, 'TXT', ['verificacao-site=exemplo-123']);
  add(L, 'CAA', { flags: 0, tag: 'issue', value: 'letsencrypt.org' });
  add(L, 'CAA', { flags: 0, tag: 'issuewild', value: ';' });
  add(L, 'CAA', { flags: 0, tag: 'iodef', value: `mailto:seguranca@${L}` });
  add(`www.${L}`, 'CNAME', L);
  add(`ns1.${L}`, 'A', '192.0.2.53');
  add(`ns2.${L}`, 'A', '198.51.100.53');
  add(`_dmarc.${L}`, 'TXT', [`v=DMARC1; p=reject; rua=mailto:dmarc@${L}; adkim=r; aspf=r`]);
  add(`_mta-sts.${L}`, 'TXT', ['v=STSv1; id=20261201T000000']);
  add(`_smtp._tls.${L}`, 'TXT', [`v=TLSRPTv1; rua=mailto:tlsrpt@${L}`]);
  add(`google._domainkey.${L}`, 'TXT', split255(`v=DKIM1; k=rsa; p=${dkimKey(2048)}`));
  add(`_sip._tcp.${L}`, 'SRV', { priority: 10, weight: 5, port: 5060, target: `sip.${L}` });
  add('_spf.provedor-email.test', 'TXT', ['v=spf1 ip4:198.51.100.0/24 ip6:2001:db8:5::/48 -all']);
  add('mx1.provedor-email.test', 'A', '198.51.100.25');
  add('mx2.provedor-email.test', 'A', '198.51.100.26');
  add('10.2.0.192.in-addr.arpa', 'PTR', L);

  // mal-configurado.test
  const M = 'mal-configurado.test';
  add(M, 'SOA', SOA(M), 3600);
  add(M, 'NS', `ns1.${M}`);
  add(M, 'A', '198.51.100.80');
  add(M, 'MX', { preference: 10, exchange: `mail.${M}` });
  add(M, 'TXT', ['v=spf1 a mx include:spf1.mal-configurado.test include:spf2.mal-configurado.test include:spf3.mal-configurado.test include:nao-existe.test ?all']);
  for (const n of [1, 2, 3]) add(`spf${n}.${M}`, 'TXT', [`v=spf1 a mx include:spf${n}b.${M} ~all`]);
  for (const n of [1, 2, 3]) add(`spf${n}b.${M}`, 'TXT', ['v=spf1 ip4:192.0.2.0/24 ~all']);
  add(`_dmarc.${M}`, 'TXT', ['v=DMARC1; p=none; pct=50']);
  add(`default._domainkey.${M}`, 'TXT', [`v=DKIM1; k=rsa; p=${dkimKey(1024)}`]);
  add(`mail.${M}`, 'A', '198.51.100.81');

  // sem-email.test
  const S = 'sem-email.test';
  add(S, 'SOA', SOA(S), 3600);
  add(S, 'A', '192.0.2.99');
  add(S, 'MX', { preference: 0, exchange: '.' });
  add(S, 'TXT', ['v=spf1 -all']);
  add(`_dmarc.${S}`, 'TXT', ['v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@loja-exemplo.test']);

  // dois-spf.test
  const D = 'dois-spf.test';
  add(D, 'SOA', SOA(D), 3600);
  add(D, 'TXT', ['v=spf1 include:_spf.provedor-email.test ~all']);
  add(D, 'TXT', ['v=spf1 ip4:192.0.2.1 -all']);
  return z;
}

const zoneOf = (name) => ['loja-exemplo.test', 'mal-configurado.test', 'sem-email.test', 'dois-spf.test', 'provedor-email.test', '2.0.192.in-addr.arpa'].find((zz) => name === zz || name.endsWith(`.${zz}`));

/** Monta a resposta para uma pergunta (com CNAME seguido, NXDOMAIN e NODATA com SOA). */
export function answer(zones, q) {
  const name = q.name.toLowerCase().replace(/\.$/, '');
  const answers = [];
  let current = name;
  for (let hop = 0; hop < 8; hop++) {
    const node = zones[current];
    if (!node) break;
    if (node[q.type]) {
      answers.push(...node[q.type].map((r) => ({ ...r, name: current })));
      return { rcode: 0, answers };
    }
    if (node.CNAME && q.type !== 'CNAME') {
      answers.push(...node.CNAME.map((r) => ({ ...r, name: current })));
      current = node.CNAME[0].data;
      continue;
    }
    break;
  }
  const zone = zoneOf(current);
  const exists = Boolean(zones[current]) || Object.keys(zones).some((n) => n.endsWith(`.${current}`));
  const soa = zone && zones[zone]?.SOA ? [{ ...zones[zone].SOA[0], name: zone }] : [];
  return { rcode: exists || answers.length ? 0 : 3, answers, authorities: answers.length ? [] : soa };
}

function respond(zones, msg) {
  const query = dnsPacket.decode(msg);
  const q = query.questions?.[0];
  if (!q) return null;
  const res = answer(zones, q);
  return dnsPacket.encode({ type: 'response', id: query.id, flags: dnsPacket.AUTHORITATIVE_ANSWER | dnsPacket.RECURSION_DESIRED | dnsPacket.RECURSION_AVAILABLE | res.rcode, questions: query.questions, answers: res.answers, authorities: res.authorities ?? [] });
}

function serve(zones, port, host) {
  return new Promise((resolve, reject) => {
    const udp = createSocket('udp4');
    udp.on('message', (msg, rinfo) => {
      try {
        const out = respond(zones, msg);
        if (out) udp.send(out, rinfo.port, rinfo.address);
      } catch {
        /* pacote inválido: ignora */
      }
    });
    // TCP: mesmo protocolo, com 2 bytes de tamanho na frente
    const tcp = createServer((sock) => {
      let buf = Buffer.alloc(0);
      sock.on('error', () => {});
      sock.on('data', (c) => {
        buf = Buffer.concat([buf, c]);
        while (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
          const len = buf.readUInt16BE(0);
          const out = respond(zones, buf.subarray(2, 2 + len));
          buf = buf.subarray(2 + len);
          if (out) sock.write(Buffer.concat([Buffer.from([out.length >> 8, out.length & 255]), out]));
        }
      });
    });
    udp.once('error', reject);
    udp.bind(port, host, () => {
      const actual = udp.address().port;
      tcp.once('error', reject);
      tcp.listen(actual, host, () => resolve({ port: actual, close: () => Promise.all([new Promise((r) => udp.close(r)), new Promise((r) => tcp.close(r))]) }));
    });
  });
}

/** Sobe os dois servidores. Porta 0 = qualquer livre. */
export async function startLab({ host = '127.0.0.1', ports = [0, 0] } = {}) {
  const current = await serve(buildZones(), ports[0], host);
  const stale = await serve(buildZones({ lojaIp: '203.0.113.10' }), ports[1], host);
  return {
    servers: [
      { id: 'lab', label: 'Laboratório (atualizado)', addresses: [`${host}:${current.port}`] },
      { id: 'lab-antigo', label: 'Laboratório (cache antigo)', addresses: [`${host}:${stale.port}`] },
    ],
    close: () => Promise.all([current.close(), stale.close()]),
  };
}

if (process.argv[1]?.endsWith('laboratorio.mjs')) {
  const lab = await startLab({ ports: [5353, 5354] });
  for (const s of lab.servers) console.log(`${s.label}: ${s.addresses[0]}`);
  console.log('Ex.: node bin/dns-consulta.js loja-exemplo.test --servidor 127.0.0.1:5353');
}
