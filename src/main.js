import '@fontsource/archivo/400.css';
import '@fontsource/archivo/600.css';
import '@fontsource/archivo/800.css';
import '@fontsource/fira-code/400.css';
import './style.css';
import { $, $$, h, fill, toast } from './dom.js';

const STATUS = {
  ok: { label: 'OK', icon: '✓' },
  atencao: { label: 'Atenção', icon: '!' },
  problema: { label: 'Problema', icon: '✕' },
  ausente: { label: 'Ausente', icon: '–' },
  na: { label: 'Não se aplica', icon: '·' },
};
const TYPE_HELP = { A: 'endereço IPv4', AAAA: 'endereço IPv6', CNAME: 'apelido para outro nome', MX: 'servidores de e-mail', NS: 'servidores DNS do domínio', TXT: 'textos (SPF, verificações)', CAA: 'quem pode emitir certificado', SOA: 'dados da zona', SRV: 'serviços (_sip._tcp…)', PTR: 'DNS reverso' };

let config;
let tab = 'rec';
let last = { rec: null, mail: null, prop: null };

async function api(path, body) {
  const res = await fetch(`/api${path}`, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : undefined);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error?.message ?? `Erro ${res.status}`);
  return data;
}
const serverBody = () => ({ servidor: $('#server').value, ...($('#server').value === 'personalizado' ? { endereco: $('#custom').value } : {}) });
const badge = (status) => h('span', { class: `st st--${status}` }, h('span', { class: 'st__i', 'aria-hidden': 'true' }, STATUS[status].icon), STATUS[status].label);
const copyBtn = (text) =>
  h(
    'button',
    {
      type: 'button',
      class: 'btn btn--sm btn--ghost',
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(text);
          toast('Copiado.');
        } catch {
          toast('Não deu para copiar.');
        }
      },
    },
    'Copiar',
  );
const ttl = (s) => (s === undefined ? '' : s >= 3600 && s % 3600 === 0 ? `${s / 3600} h` : s >= 60 && s % 60 === 0 ? `${s / 60} min` : `${s} s`);

// ───────────────────────────────────────── registros
function renderTypes() {
  fill(
    $('#types'),
    h('legend', { class: 'sr-only' }, 'Tipos de registro'),
    config.types.map((t) => h('label', { class: 'chip', title: TYPE_HELP[t] }, h('input', { type: 'checkbox', value: t, checked: config.defaultTypes.includes(t) }), t)),
  );
}
function renderRecords(r) {
  const rows = [];
  for (const res of r.results) {
    if (res.status === 'ok')
      for (const rec of res.records) {
        let value = rec.value;
        let extra = '';
        if (res.type === 'MX') extra = `prioridade ${rec.priority}`;
        if (res.type === 'SOA') extra = `serial ${rec.serial} · refresh ${ttl(rec.refresh)} · ttl mínimo ${ttl(rec.minttl)}`;
        if (res.type === 'TXT' && rec.chunks > 1) extra = `${rec.chunks} pedaços`;
        if (res.type === 'SRV') extra = `porta ${rec.port}`;
        rows.push(h('tr', {}, h('th', { scope: 'row' }, h('span', { class: `tp tp--${res.type}` }, res.type)), h('td', { class: 'val' }, h('code', {}, value || '.')), h('td', { class: 'meta' }, extra), h('td', { class: 'num' }, ttl(rec.ttl))));
      }
  }
  const empty = r.results.filter((x) => x.status !== 'ok');
  const zone = r.results.flatMap((x) => x.records.map((rec) => `${r.name}.\t${rec.ttl ?? ''}\tIN\t${x.type}\t${x.type === 'MX' ? `${rec.priority} ` : ''}${x.type === 'TXT' ? JSON.stringify(rec.value) : rec.value}`)).join('\n');
  fill(
    $('#rec-out'),
    h(
      'div',
      { class: 'res-head' },
      h('div', {}, h('h2', {}, r.name), h('p', { class: 'muted small' }, r.reverse ? `DNS reverso (${r.reverse}) · ` : '', `via ${r.server.label} · ${new Date(r.at).toLocaleTimeString('pt-BR')}`)),
      zone ? copyBtn(zone) : null,
    ),
    r.nxdomain ? h('p', { class: 'notice notice--bad' }, h('b', {}, 'NXDOMAIN: '), 'o domínio não existe (ou ainda não foi registrado/delegado).') : null,
    rows.length ? h('div', { class: 'scroll' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, h('th', {}, 'Tipo'), h('th', {}, 'Valor'), h('th', {}, ''), h('th', { class: 'num' }, 'TTL'))), h('tbody', {}, rows))) : null,
    empty.length && !r.nxdomain ? h('p', { class: 'muted small empties' }, empty.map((e) => h('span', {}, h('b', {}, e.type), e.status === 'vazio' ? ' sem registro' : ` ${e.message}`))) : null,
  );
}

// ───────────────────────────────────────── e-mail
function spfTree(nodes, depth = 0) {
  return h(
    'ul',
    { class: `tree${depth ? '' : ' tree--root'}` },
    nodes.map((n) => h('li', {}, h('code', {}, n.term), n.error ? h('span', { class: 'tree__err' }, ` — ${n.error}`) : null, n.record ? h('div', { class: 'tree__rec' }, h('code', {}, n.record)) : null, n.children?.length ? spfTree(n.children, depth + 1) : null)),
  );
}
function card(title, check, ...body) {
  return h('article', { class: `card card--${check.status}` }, h('header', {}, h('h3', {}, title), badge(check.status)), ...body, check.notes?.length ? h('ul', { class: 'notes' }, check.notes.map((n) => h('li', {}, n))) : null);
}
function renderMail(r) {
  const s = r.score;
  fill(
    $('#mail-out'),
    h('div', { class: 'res-head' }, h('div', {}, h('h2', {}, r.domain), h('p', { class: 'muted small' }, `via ${r.server.label}${r.organizational !== r.domain ? ` · domínio organizacional ${r.organizational}` : ''}`))),
    h(
      'div',
      { class: `score${s.problems ? ' score--bad' : s.warnings ? ' score--warn' : ' score--ok'}` },
      h('strong', {}, `${s.ok}/${s.total}`),
      h('span', {}, s.problems ? `${s.problems} problema(s) e ${s.warnings} ponto(s) de atenção` : s.warnings ? `${s.warnings} ponto(s) para melhorar` : 'Tudo configurado'),
    ),
    h(
      'div',
      { class: 'cards' },
      card('MX — recebimento', r.mx, r.mx.records?.length ? h('ul', { class: 'kv' }, r.mx.records.map((m) => h('li', {}, h('span', { class: 'kv__k' }, String(m.priority)), h('code', {}, m.value)))) : null),
      card('SPF — quem pode enviar', r.spf, r.spf.record ? h('code', { class: 'rec' }, r.spf.record) : null, r.spf.lookups !== undefined ? h('div', { class: 'meter' }, h('div', { class: 'meter__bar' }, h('i', { style: `width:${Math.min(100, r.spf.lookups * 10)}%`, class: r.spf.lookups > 10 ? 'over' : r.spf.lookups >= 8 ? 'near' : '' })), h('span', {}, `${r.spf.lookups}/10 consultas`)) : null, r.spf.tree?.some((n) => n.children.length || n.record || n.error) ? h('details', {}, h('summary', {}, 'Árvore de includes'), spfTree(r.spf.tree)) : null),
      card('DMARC — o que fazer com e-mail falso', r.dmarc, r.dmarc.record ? h('code', { class: 'rec' }, r.dmarc.record) : null, r.dmarc.tags ? h('ul', { class: 'kv' }, Object.entries(r.dmarc.tags).map(([k, v]) => h('li', {}, h('span', { class: 'kv__k' }, k), h('code', {}, v)))) : null),
      card('DKIM — assinatura', r.dkim, r.dkim.found?.length ? h('ul', { class: 'kv' }, r.dkim.found.map((f) => h('li', {}, h('span', { class: 'kv__k' }, f.selector), h('span', {}, f.revoked ? 'revogada' : `${f.type.toUpperCase()}${f.approxBits ? ` ~${f.approxBits} bits` : ''}`)))) : null),
      card('MTA-STS — TLS obrigatório', r.mtaSts, r.mtaSts.record ? h('code', { class: 'rec' }, r.mtaSts.record) : null),
      card('TLS-RPT — relatórios de TLS', r.tlsRpt, r.tlsRpt.record ? h('code', { class: 'rec' }, r.tlsRpt.record) : null),
      card('CAA — quem emite certificado', r.caa, r.caa.records?.length ? h('ul', { class: 'kv' }, r.caa.records.map((v) => h('li', {}, h('code', {}, v)))) : null),
    ),
  );
}

// ───────────────────────────────────────── propagação
function renderProp(r) {
  fill(
    $('#prop-out'),
    h('div', { class: 'res-head' }, h('div', {}, h('h2', {}, `${r.name} · ${r.type}`), h('p', { class: `small ${r.consistent ? 'ok-text' : 'bad-text'}` }, r.consistent ? '✓ Todos os servidores dão a mesma resposta.' : `✕ ${r.distinct > 1 ? `${r.distinct} respostas diferentes` : 'Algum servidor não respondeu'} — a mudança ainda não chegou a todos.`))),
    h(
      'div',
      { class: 'scroll' },
      h(
        'table',
        { class: 'tbl' },
        h('thead', {}, h('tr', {}, h('th', {}, 'Servidor'), h('th', {}, 'Resposta'), h('th', { class: 'num' }, 'TTL'), h('th', { class: 'num' }, 'Tempo'), h('th', {}, ''))),
        h(
          'tbody',
          {},
          r.answers.map((a) =>
            h(
              'tr',
              { class: a.agrees === false ? 'is-diff' : '' },
              h('th', { scope: 'row' }, a.label),
              h('td', { class: 'val' }, a.status === 'ok' ? a.records.map((x) => h('code', { class: 'block' }, x.priority !== undefined ? `${x.priority} ${x.value}` : x.value)) : h('span', { class: 'muted' }, a.status === 'vazio' ? 'sem registro' : a.message)),
              h('td', { class: 'num' }, ttl(a.records[0]?.ttl)),
              h('td', { class: 'num' }, `${a.ms} ms`),
              h('td', {}, a.agrees === null ? badge('ausente') : a.agrees ? badge('ok') : badge('problema')),
            ),
          ),
        ),
      ),
    ),
  );
}

// ───────────────────────────────────────── ações
async function run() {
  const name = $('#name').value.trim();
  if (!name) return;
  document.body.dataset.state = 'consultando';
  $('#go').disabled = true;
  try {
    if (tab === 'rec') {
      const tipos = $$('#types input:checked').map((i) => i.value);
      if (!tipos.length) throw new Error('Marque ao menos um tipo de registro.');
      renderRecords((last.rec = await api('/consultar', { nome: name, tipos, ...serverBody() })));
    } else if (tab === 'mail') renderMail((last.mail = await api('/email', { dominio: name, ...serverBody() })));
    else renderProp((last.prop = await api('/comparar', { nome: name, tipo: $('#prop-type').value })));
    document.body.dataset.state = 'pronto';
  } catch (err) {
    document.body.dataset.state = 'erro';
    toast(err.message);
  } finally {
    $('#go').disabled = false;
  }
}
$('#ask').addEventListener('submit', (e) => {
  e.preventDefault();
  run();
});
$('#server').addEventListener('change', () => {
  $('#custom-wrap').hidden = $('#server').value !== 'personalizado';
});
$('#prop-type').addEventListener('change', run);
const tabs = $$('[role="tab"]');
tabs.forEach((t, i) => {
  const select = (el) => {
    for (const x of tabs) {
      x.setAttribute('aria-selected', String(x === el));
      x.tabIndex = x === el ? 0 : -1;
      $(`#${x.getAttribute('aria-controls')}`).hidden = x !== el;
    }
    tab = el.id.slice(4);
    // troca de aba com um domínio digitado já consulta
    const name = $('#name').value.trim();
    const shown = last[tab]?.name ?? last[tab]?.domain;
    if (name && shown !== name.toLowerCase()) run();
  };
  t.addEventListener('click', () => select(t));
  t.addEventListener('keydown', (e) => {
    const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
    if (!d) return;
    const next = tabs[(i + d + tabs.length) % tabs.length];
    next.focus();
    select(next);
  });
});

async function start() {
  try {
    config = await api('/config');
  } catch (err) {
    document.body.dataset.state = 'erro';
    fill($('#rec-out'), h('p', { class: 'notice notice--bad' }, `Servidor indisponível: ${err.message}. Rode `, h('code', {}, 'npm run dev'), ' ou ', h('code', {}, 'npm start'), '.'));
    return;
  }
  fill($('#server'), config.servers.map((s) => h('option', { value: s.id }, s.label)), config.allowCustom ? h('option', { value: 'personalizado' }, 'Outro (digitar IP)…') : null);
  fill($('#prop-type'), config.types.filter((t) => t !== 'PTR').map((t) => h('option', { value: t }, t)));
  renderTypes();
  if (config.examples.length) {
    $('#examples').hidden = false;
    fill(
      $('#examples'),
      h('span', { class: 'muted small' }, 'Exemplos do laboratório:'),
      config.examples.map((ex) =>
        h(
          'button',
          {
            type: 'button',
            class: 'chip chip--btn',
            onclick: () => {
              $('#name').value = ex;
              run();
            },
          },
          ex,
        ),
      ),
    );
  }
  document.body.dataset.state = 'pronto';
}
start();
