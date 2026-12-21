---
name: guardian-performance
description: "Performance — Lighthouse Core Web Vitals against the budgets, k6 load tests, and hunting bottlenecks (N+1 queries, slow endpoints, bundle size, high CPU) — for \"it's slow\", \"this endpoint takes seconds\" or \"how much load can this take?\". Not for a leak found as a code bug (guardian-bugfix)."
---

# Guardian Performance

Validação de performance contínua: define performance budgets, corre load tests, identifica regressões e bottlenecks. Responde no idioma do utilizador.

## Princípios

1. **Performance budgets > otimização especulativa.** Define limites antes de medir.
2. **Mede em condições realistas**, não na tua máquina rápida.
3. **Regressão é pior que lentidão constante** — alertar quando algo degrada.
4. **Não otimizes o que não está a doer** — perfila primeiro.

## Medir com a tool

- **Frontend**: `perf_check { project_path: "<project>", target_url: "<url>" }` corre o Lighthouse (as cinco categorias por omissão; `lighthouse_categories: ["performance"]` para só a performance) e devolve as Core Web Vitals e o caminho do relatório JSON bruto. Se o Lighthouse não estiver instalado, `install_toolchain { tools: ["lighthouse"], dry_run: true }`.
- **Carga**: `perf_check { project_path: "<project>", k6_script_path: "<script.js>" }` corre um script k6 que já exista e devolve o número de pedidos, a latência média e o p95 (o p99 quando o `summaryTrendStats` do script o pede), os thresholds do script e os que falharam. Se o k6 não estiver instalado, `install_toolchain { tools: ["k6"], dry_run: true }`.
- `target_url` e `k6_script_path` excluem-se: uma coisa de cada vez.

## Definir performance budgets

Os budgets de performance vivem na secção `perf` de `.guardian/budgets.yml` — o mesmo ficheiro que a skill `guardian-quality` usa para os budgets de qualidade. Uma corrida Lighthouse do `perf_check` lê-o e reporta cada budget excedido como finding; `budgets.status` na resposta diz `none`, `ok` ou `invalid` — um ficheiro inválido nunca passa por "dentro do budget".

```yaml
# .guardian/budgets.yml — secção perf (todos opcionais; menor é melhor)
perf:
  lcp_ms: 2500          # Largest Contentful Paint
  inp_ms: 200           # Interaction to Next Paint — o FID foi retirado das Core Web Vitals em março de 2024
  cls: 0.1              # Cumulative Layout Shift
  tbt_ms: 300           # Total Blocking Time
  bundle_size_kb: 1600  # peso total da página, KB
```

São estes os cinco campos, e só estes. Latências por endpoint (p95 / p99) não são um budget do ficheiro: são os **thresholds do próprio script k6** (secção seguinte), e o k6 falha a corrida quando não os cumpre. Os limites começam tolerantes; aperta-os à medida que melhoras. Uma corrida k6 não o lê: um teste de carga não mede a página.

## Load testing

### Ferramenta: k6 (Grafana)

Open-source, scripts em JavaScript, output exportável para Grafana.

```js
// load-test.js
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '2m', target: 50 },    // ramp up
    { duration: '5m', target: 50 },    // sustained
    { duration: '2m', target: 100 },   // step up
    { duration: '5m', target: 100 },
    { duration: '2m', target: 0 },     // ramp down
  ],
  thresholds: {
    http_req_duration: ['p(95)<200', 'p(99)<500'],
    http_req_failed: ['rate<0.01'],
  },
};

export default function () {
  const res = http.get('https://staging.example.com/api/products');
  check(res, { 'status 200': r => r.status === 200 });
  sleep(1);
}
```

Corre com `perf_check { project_path: "<project>", k6_script_path: "load-test.js" }` — devolve as métricas já interpretadas e o relatório bruto. `k6 run load-test.js` à mão é o fallback sem servidor MCP.

### Alternativa: Artillery (mais YAML, menos JS)

```yaml
config:
  target: https://staging.example.com
  phases:
    - duration: 300
      arrivalRate: 50
scenarios:
  - flow:
      - get:
          url: /api/products
```

`artillery run scenario.yml`.

### Quando correr

- **Antes de cada merge** (localmente, ou na CI do projeto se a tiver), contra um ambiente de teste — apanha regressões cedo
- **Antes de releases** importantes — confirma SLAs
- **Periodicamente** (nightly) em staging — deteta degradação lenta

## Profiling

### Backend Node.js

- **clinic.js** — diagnostic tool para Node. `clinic doctor -- node app.js`
- **Chrome DevTools** — `node --inspect app.js` e abre `chrome://inspect`
- **0x** — flame graphs

### Backend Python

- **py-spy** — sampling profiler, no overhead, podes anexar a processo a correr
- **scalene** — CPU + memória + GPU
- **cProfile** built-in

### Frontend web

- **Lighthouse CI** — corre Lighthouse em CI, falha se Core Web Vitals piorarem
- **web-vitals** library — recolhe métricas reais de utilizadores
- **WebPageTest** (público) — runs reais multi-localização

Com `GUARDIAN_CI_PIPELINES=off` não proponhas nem este exemplo nem nenhum job de CI: mede localmente (Lighthouse CLI ou o `perf_check`, num script ou num hook de git). Sem esse valor, para Lighthouse na CI do próprio projeto (o `ci-init` não corre o Lighthouse, que precisa da aplicação e de um Chrome — é um exemplo para o utilizador adaptar, com um budget no formato do Lighthouse CI, que é independente de `.guardian/budgets.yml`):

```yaml
# .github/workflows/lighthouse.yml (escrito pelo utilizador)
- uses: treosh/lighthouse-ci-action@v11
  with:
    urls: |
      https://staging.example.com/
      https://staging.example.com/products
    budgetPath: ./lighthouse-budget.json
```

## Bottlenecks comuns e como caçar

### N+1 queries

Padrão: loop com query DB dentro.

```python
# 🐛 Bug — 1 + N queries
users = User.objects.all()
for user in users:
    print(user.profile.name)  # query por user

# ✅ Fix — 1 query
users = User.objects.select_related('profile').all()
```

Deteção:

- Django: `django-silk` ou `django-debug-toolbar`
- Node + Prisma/TypeORM: log queries em dev
- Geral: contar queries por request

### Queries lentas em DB

- Ativa slow query log (`log_min_duration_statement = 200ms` em Postgres)
- Use `EXPLAIN ANALYZE` em queries suspeitas
- Adiciona índices em colunas usadas em WHERE/ORDER BY/JOIN
- Cuidado com `SELECT *` em tabelas largas

### Render desnecessário em React

- `React DevTools Profiler` — flame chart
- `why-did-you-render` lib — alerta quando algo re-renderiza sem precisar
- Procura `useEffect` sem deps array ou com deps mal definidas

### Bundle size

```bash
# Vite
npm run build -- --report
# Webpack
npm install --save-dev webpack-bundle-analyzer
```

Procura libs gigantes (moment.js → day.js, lodash → lodash-es + tree-shake, etc.).

### Memory leaks (Node)

```bash
node --inspect app.js
# Em DevTools: Memory tab → Take heap snapshot, faz ações, take outro snapshot, compara
```

Suspeitos comuns:

- Event listeners sem `removeListener`
- Closures que capturam objetos grandes
- Caches sem limite (substituir por LRU)

## Performance regressions

- **O `perf_check` guarda cada corrida medida** (um scan `perf` sem findings, nunca "o último scan" de `diff_scans`) e `history` compara-a com a mediana das últimas 3-5 corridas do mesmo alvo (a página, a versão maior do Lighthouse e as categorias; no k6, o script, o conteúdo, os módulos locais que importa e as variáveis `K6_*` que recebe — mudar um deles começa outra série; um ficheiro que o script abre com `open()` não conta): `regressed` além da tolerância, `confirmed` se a anterior também regrediu. Uma corrida que regrediu nunca entra numa referência seguinte — correr de novo não apaga a regressão; `since` mostra a mediana das 3 mais antigas. Com menos de 3 anteriores: `unjudged` (`too_few_runs`). A retenção guarda as 50 corridas `perf` mais recentes do projeto, de todos os alvos juntos (`GUARDIAN_RETENTION_SCANS`, aplicada ao arrancar o servidor): com muitos alvos em rotação, uma série pode ficar abaixo de 3 corridas e não ser julgada.
- **Na CI**, o comando de medida imprime `METRIC <nome>=<valor> [<unidade>] better=lower|higher tolerance=<n>[%]` e `node "<plugin root>/cli/dev-guardian.mjs" metrics --head head.txt --base base.txt` julga a mudança pelos termos da linha da base — sem `better=` e `tolerance=` não há juízo, e sai 0 salvo `--strict`. `ci-init github --metrics-command "<cmd>"` gera o job que mede os dois lados ([docs/ci.md](../../docs/ci.md)); com `GUARDIAN_CI_PIPELINES=off` não o proponhas: o mesmo juízo corre localmente, o comando de medida nos dois lados (duas worktrees) e o `metrics --head/--base` sobre as duas saídas.

Ferramenta open-source: `hyperfine` para benchmark de comandos CLI.

## Output

Cada `perf_check` escreve o relatório JSON bruto em `.guardian/reports/perf-<id>/` e devolve o caminho absoluto; os números da corrida ficam em `guardian://scans/{scan_id}` (o `history.scan_id`). Se o histórico falhar, a medição não falha: `history.recorded: false` diz porquê.

## Protocolo de experiência ("torna isto 10x mais rápido")

Uma otimização é uma experiência, nunca uma promessa. Nenhum "N× mais rápido" sem a tabela antes / depois.

1. **Base primeiro.** Mede o que o utilizador sente (tempo de parede, CPU, memória, o tempo da suite ou do build, o tamanho do bundle, o número de queries), no mínimo 3 vezes, e anota a dispersão.
2. **Candidatos com prova.** Cada um vem do profiler, do crescimento n → 2n (um rácio bem acima de 2 é quadrático) ou de tempo de parede muito maior que o de CPU (espera: processos, rede, disco, `sleep`). Ordena-os pelo ganho esperado.
3. **Um candidato, uma worktree** a partir da mesma base. Mede base e candidato alternados (A, B, A, B…, pelo menos 3 pares) na mesma máquina e com a mesma carga.
4. **Só fica o que ganha além da dispersão**, com os testes verdes e o mesmo total de testes. Recusa o que compra velocidade ao correr menos testes, enfraquecê-los ou mudar o comportamento: isso é uma decisão do utilizador, nunca uma otimização.
5. **Relatório**: uma tabela (métrica, base, depois, rácio, corridas) e o que foi recusado e porquê. Com `.specs/` (dev-spec-driven), cada candidato é um spike e cada ganho que fica é uma improvement spec com a sua linha `METRIC` como base.

## Quando NÃO otimizar

- Quando ninguém se queixa e não há SLA em risco
- Quando o ganho seria <10% e o código fica menos legível
- Quando é em código pouco chamado
- Quando há features mais valiosas em fila

A heurística é simples: **mede primeiro, otimiza só o que aparece no top do profiler**.
