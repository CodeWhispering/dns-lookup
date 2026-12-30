![Consulta DNS](.github/banner.png)

# Consulta DNS

[![Testes](https://github.com/CodeWhispering/dns-lookup/actions/workflows/testes.yml/badge.svg)](https://github.com/CodeWhispering/dns-lookup/actions/workflows/testes.yml)

Consulta os registros de um domínio:
- **A, AAAA, CNAME, MX, NS, TXT, CAA, SOA, SRV** e **PTR** (DNS reverso de um IP);
- a configuração de **e-mail**: SPF com a contagem de consultas, DMARC, DKIM, MTA-STS, TLS-RPT e MX nulo;
- quem pode emitir **certificados** (CAA).

Também compara a mesma consulta em vários servidores, para ver se uma mudança já **propagou**.

Funciona como painel e como linha de comando. Um **laboratório DNS local** permite testar e demonstrar tudo sem internet.

![Registros de um domínio do laboratório](screenshots/desktop.png)

## O que ele confere

| Item | Análise |
|---|---|
| **SPF** | Percorre a árvore de `include`/`redirect` e conta as consultas DNS. Acima de **10** o SPF dá *permerror* (RFC 7208) e o e-mail deixa de ser autenticado. Também aponta: mais de um registro SPF, `+all`, `?all` ou sem `all`, includes que não resolvem (*void lookups*), `ptr` e termos desconhecidos |
| **DMARC** | Política (`none` / `quarantine` / `reject`), `pct` < 100, ausência de `rua`, `sp=none` e alinhamento estrito. Em subdomínio sem DMARC, usa o do domínio organizacional (herança) |
| **DKIM** | Procura a chave nos seletores mais comuns (`google`, `selector1/2` do Microsoft 365, `k1`, `default`, …), estima o tamanho da chave RSA (avisa abaixo de 2048) e detecta chave revogada |
| **MTA-STS / TLS-RPT** | Registro `_mta-sts` com `id` e `_smtp._tls` com `rua` |
| **MX** | Servidores por prioridade e **MX nulo** (RFC 7505). Num domínio que não manda nem recebe e-mail (MX nulo + `v=spf1 -all`), DKIM/MTA-STS/TLS-RPT aparecem como "não se aplica" |
| **CAA** | Quem pode emitir (`issue`/`issuewild`) e o `iodef`. Sobe pelos domínios-pai e segue CNAME, como manda a RFC 8659 |
| **Propagação** | Mesma pergunta em cada servidor, com TTL e tempo de resposta. Quem tem resposta diferente fica destacado |

| E-mail mal configurado | Propagação | Celular |
|---|---|---|
| ![E-mail](screenshots/email.png) | ![Propagação](screenshots/propagacao.png) | ![Celular](screenshots/mobile.png) |

As consultas usam o resolvedor do próprio Node (`node:dns`, c-ares) apontado para o servidor escolhido: o do sistema, Cloudflare, Google, Quad9 ou um IP digitado. Nomes com acento viram punycode, e URLs coladas inteiras são limpas.

## Painel

> **No Windows:** dois cliques em `iniciar.bat` instalam as dependências (só na primeira vez) e abrem o projeto com os dados de demonstração.

```bash
npm install
npm run build && npm start      # http://127.0.0.1:3031
# desenvolvimento: npm run dev  (API + Vite em http://localhost:5173)
```

| `.env` | Padrão | |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `3031` | fora do localhost exige `ADMIN_KEY` |
| `ADMIN_KEY` | — | 16+ caracteres, enviada no cabeçalho `X-Api-Key` |
| `SERVIDOR_PERSONALIZADO` | liberado com HOST local | `1`/`0`: permite digitar o IP de um servidor DNS |

### Demonstração sem internet

```bash
npm run build && npm run demo   # http://127.0.0.1:3031
```

Sobe dois servidores DNS de verdade (UDP e TCP, com `dns-packet`) em portas locais, com zonas inventadas no domínio reservado `.test`:

| Domínio | Situação |
|---|---|
| `loja-exemplo.test` | tudo certo: SPF com include, DMARC `reject`, DKIM 2048 bits, MTA-STS, TLS-RPT, CAA |
| `mal-configurado.test` | SPF com **15 consultas** e `?all`, include inexistente, DMARC `p=none pct=50` sem `rua`, DKIM 1024, sem CAA |
| `sem-email.test` | MX nulo, `v=spf1 -all`, DMARC `reject` |
| `dois-spf.test` | dois registros SPF |
| `192.0.2.10` | DNS reverso |

O segundo servidor tem o IP antigo da loja, para mostrar a tela de propagação. As chaves DKIM são geradas na hora, e os IPs são das faixas de documentação (RFC 5737 / 3849).

O laboratório também roda sozinho:

```bash
npm run laboratorio   # 127.0.0.1:5353 e 127.0.0.1:5354
```

## Linha de comando

```bash
node bin/dns-consulta.js exemplo.com.br                       # A, AAAA, CNAME, MX, NS, TXT, CAA, SOA
node bin/dns-consulta.js exemplo.com.br -t MX,TXT -s google
node bin/dns-consulta.js 8.8.8.8                              # reverso
node bin/dns-consulta.js email exemplo.com.br                 # SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA
node bin/dns-consulta.js comparar exemplo.com.br -t A --servidores sistema,cloudflare,google,quad9
node bin/dns-consulta.js email loja-exemplo.test -s 127.0.0.1:5353   # contra o laboratório
```

Todas as opções aceitam `--json`.

| Código de saída | Significado |
|---|---|
| 0 | ok |
| 1 | domínio inexistente, ou problema na configuração de e-mail (útil no CI) |
| 2 | erro de uso |

## Testes

```bash
npm test
```

São 29 testes, rodados contra o laboratório:

- todos os tipos de registro, CNAME seguido, SRV e reverso IPv4/IPv6;
- TXT longo dividido em pedaços, NXDOMAIN e servidor fora do ar;
- contagem de consultas do SPF pela árvore e herança do DMARC;
- CAA herdado e via CNAME, e o relatório completo dos três domínios;
- a API (servidor digitado, validações, chave de acesso), a linha de comando e o painel em jsdom.

## Estrutura

```
core/lookup.js          consultas, normalização de nomes, reverso, comparação
core/email.js           SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA, relatório
server/app.js           API     server/index.js   configuração
scripts/laboratorio.mjs servidor DNS local (dns-packet, MIT)    scripts/demo.mjs
bin/dns-consulta.js     linha de comando
```

## Limitações

- Não valida DNSSEC. Um SERVFAIL costuma indicar assinatura quebrada.
- O DKIM só é encontrado nos seletores comuns. O seletor real aparece no cabeçalho `DKIM-Signature: s=` de um e-mail enviado.
- O MTA-STS confere o registro DNS, mas não baixa a política por HTTPS.
- O domínio organizacional usa uma regra simples para sufixos como `.com.br` e `.co.uk`, sem a Public Suffix List completa.
- O resolvedor do Node só devolve TTL para A e AAAA.

## Licença

MIT
