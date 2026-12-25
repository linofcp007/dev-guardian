# dev-guardian

[English](README.md) · **Português (pt-PT)** · [Español](README.es.md)

Um conjunto open-source de segurança, deteção de bugs, qualidade de código, dependências, compliance, observabilidade e performance para o Claude Code e o Cowork — e, através do seu servidor MCP, para qualquer host de IA que fale MCP. Corre scanners open-source (Semgrep, Trivy, gitleaks, Syft, …), guarda cada resultado numa base de dados SQLite local, para que baselines, deltas e supressões sobrevivam entre sessões, e diz quando um scanner não correu em vez de reportar "0 findings". Também verifica skills e servidores MCP de terceiros, e os pacotes que um agente está prestes a instalar, antes de chegarem à tua máquina.

Trilingue: as skills e os comandos respondem em inglês, português ou espanhol, conforme a língua em que escreveres.

## O que inclui

- **13 skills** e **10 comandos** slash para o Claude Code / Cowork (abaixo).
- Um **servidor MCP** com **50 ferramentas** e **18 recursos**, em TypeScript sobre `node:sqlite`, entregue já compilado — referência completa em [docs/tools.md](docs/tools.md) (em inglês). Os 13 nomes de ferramentas que a 3.3.0 juntou em `dotnet_check`, `wp_audit`, `wp_vuln_check`, `wp_report`, `diff_scans` e `prioritize_findings`, e os três passos do scan com LLM que a 3.4.0 juntou em `llm_scan`, continuam a responder a chamadas; já não são listados.
- **205 regras Semgrep em 17 packs** escritas para este projeto: classes de bugs para sete linguagens, um pack RGPD, um pack de inventário de rotas para nove linguagens, um pack Node/Express (SQL montado por interpolação, caminho do pedido numa API de ficheiros, URL do pedido a ser pedido), um pack de confiança no cliente (um segredo atrás de um prefixo de ambiente exposto ao browser, como `NEXT_PUBLIC_` ou `VITE_`, a chave service-role do Supabase em código do browser, um webhook de pagamentos que nunca verifica a assinatura ou a verifica sobre o corpo já interpretado), um pack de abuso do servidor (o que um agente ofensivo autónomo tenta primeiro: uma conta criada com `admin`/`admin`, um registo lido pelo id do pedido sem verificar o dono, um papel que o cliente escreve, um upload guardado com o nome do cliente, XML com entidades externas, um template montado com texto do pedido), um pack móvel (app Android depurável ou com backup, tráfego sem TLS, componentes exportados sem permissão, CAs instalados pelo utilizador aceites, App Transport Security do iOS desligado e, em Java e Kotlin, depuração do WebView, TLS que aceita tudo e ficheiros legíveis por todos), um pack WordPress (um valor do `esc_sql` posto fora de aspas no SQL, a forma do CVE-2021-24340), um pack GitHub Actions (um script descarregado e corrido sem ser verificado num passo, também nos blocos que o Semgrep já não lê como shell) e um pack para aplicações com LLM (saída do modelo em eval/shell/SQL, código remoto ao carregar um modelo, superfície de injeção de prompt, chamadas sem limite de tokens) que o `scan_sast` corre — ver [docs/rule-packs.md](docs/rule-packs.md).
- **Verificações de confiança no cliente e de integridade dos testes** ao lado dos scanners: o `scan_sast` lê cada ficheiro `.env*` — também os que o git ignora, sem nunca mostrar um valor — à procura de um segredo atrás de um prefixo do browser, e as migrações do Supabase à procura de tabelas sem row-level security ou de políticas de escrita abertas a qualquer pessoa; o `review_pr` (e um `scan_sast` limitado a um diff, e o `scan --diff-base` em CI) reporta os testes que uma alteração enfraqueceu — um `.only` focado, um skip acrescentado, um ficheiro de testes apagado, menos asserções, um script de testes que passa sempre — e, em passagens próprias, uma supressão nova sem razão (um `nosemgrep` ou `# nosec` sem mais, um `eslint-disable` do ficheiro inteiro), um comentário TODO / FIXME / XXX / HACK (ou uma tag `@todo`) novo que não indica nenhuma issue nem tarefa, e o caminho da pasta pessoal desta máquina, o endereço do git ou um termo da tua lista privada nas linhas acrescentadas; e, com um `.squawk.toml` na raiz, o `review_pr` corre o squawk sobre as migrações `.sql` alteradas (um lock ou uma reescrita que bloqueia uma tabela, reportados como low).
- **Hooks de proteção** que bloqueiam comandos de shell catastróficos, verificam pacotes no momento da instalação e avisam quando um segredo é escrito num ficheiro — ver [docs/hooks.md](docs/hooks.md).
- Uma **CLI** (`cli/dev-guardian.mjs`) para gates de CI, configuração de hosts, um resumo no terminal e um dashboard HTML.

## Requisitos

- **Node.js ≥ 22.13.** A base de dados é o `node:sqlite` embutido no Node, usado sem qualquer flag. Num Node mais antigo o servidor termina com `dev-guardian requires Node.js >= 22.13 (node:sqlite)`.
- **git.**
- **Claude Code 2.1.139 ou posterior, para os hooks de proteção.** O `hooks/hooks.json` corre-os em forma exec (`"command": "node"`, o dispatcher em `"args"`). Um Claude Code mais antigo não passa os `"args"`, e nenhum hook arranca — e um hook que nunca arranca não to pode dizer. As ferramentas MCP e a CLI não dependem disto.
- **Os scanners que quiseres usar**, instalados à parte. `check_toolchain` diz o que está presente (e assinala o Trivy comprometido 0.69.4–0.69.6); `install_toolchain` ou `/guardian-init` instalam o resto. Um scanner em falta é reportado como lacuna de cobertura, nunca como resultado limpo.
- **Instalado não é o mesmo que a detetar.** `node cli/dev-guardian.mjs selftest` semeia num projeto temporário um defeito conhecido por controlo do núcleo — cada pack Semgrep do próprio dev-guardian, o gitleaks, a auditoria de dependências e a análise de IaC do Trivy, os hooks de proteção — e diz quais deles são encontrados nesta máquina: `detected`, `silent` (leu o canário e não reportou nada: 0 achados dele não provam nada aqui), `missing` ou `unverified`. O `health_status` e o `check_toolchain` mostram o último resultado. Ver [docs/selftest.md](docs/selftest.md).
- **Opcional: Docker.** Sem um `semgrep` nativo, `scan_sast` e `map_attack_surface` recorrem à imagem `semgrep/semgrep`.
- **Windows:** todos os scans correm nativamente, sem shell. Só é preciso um bash para o relatório de estado inicial do `init_project` e para o recurso ao WSL do `install_toolchain` quando não há winget, scoop nem choco. O dev-guardian procura primeiro o Git Bash, depois o WSL, depois qualquer `bash` no `PATH`.

Não é preciso `npm install`: o servidor MCP e a CLI correm sobre o `mcp/dist/engine.js`, e os hooks sobre o `mcp/dist/hooks.js`, que estão no repositório como bundles autónomos.

## Início rápido (Claude Code)

```text
/plugin marketplace add https://github.com/linofcp007/dev-guardian
/plugin install dev-guardian@dev-guardian
```

Depois, no teu projeto:

```text
/guardian-init        deteta o stack, instala os scanners, escreve as configurações e os hooks de pre-commit
/guardian-scan        scan de segurança completo (ou --staged, --branch, --since …)
/guardian-status      estado do projeto num só ecrã
```

A partir de um clone local: `claude --plugin-dir /caminho/para/dev-guardian` para uma sessão, ou `/plugin marketplace add /caminho/para/dev-guardian` para o instalar. Todas as skills respondem também a linguagem natural — "audita o projeto", "isto pode ir para produção?", "vê se há vulnerabilidades", "¿hay agujeros de seguridad?".

## Comandos slash

| Comando | Modos | O que faz |
| --- | --- | --- |
| `/guardian-scan` | nenhum, `--staged`, `--uncommitted`, `--unpushed`, `--branch [base]`, `--since <ref>`, `--incoming`, caminhos | Scan de segurança do projeto inteiro, ou só do que mudou |
| `/guardian-fix` | pista, fingerprint, `--branch`, `--pr [--apply]`, `--verify` | Encontra e corrige bugs, correções de scanner verificadas numa branch local ou como PRs, prova uma correção com novo scan |
| `/guardian-report` | `exec`, `handoff`, `trend`, `debt`, `changelog`, `soc2` | Relatórios a partir do histórico de scans |
| `/guardian-incident` | `panic`, `leak`, `rollback`, `postmortem` | Resposta a incidentes |
| `/guardian-release` | `predeploy`, `prerelease` | Gates de go / no-go |
| `/guardian-status` | foco opcional (p. ex. "só segurança") | Último scan, deltas, baseline, supressões a expirar |
| `/guardian-infra` | `docker`, `iac` | Dockerfile, imagem, compose, Terraform, Kubernetes, CloudFormation, Helm |
| `/guardian-wp` | caminho da instalação ou URL do site | Auditoria WordPress |
| `/guardian-dotnet` | caminho do projeto ou da solução | Auditoria C# / .NET |
| `/g` | o que queres verificar | Atalho para a skill `guardian` (o router) |

A versão 2.0.0 tinha 48; o `CHANGELOG.md` indica, para cada nome antigo, o que o substitui.

## Skills

| Skill | Para |
| --- | --- |
| `/guardian` | Router: escolhe o comando ou a skill certa |
| `/guardian-security` | SAST, segredos, CVEs de dependências, IaC, DAST e alcançabilidade, com triagem |
| `/guardian-bugfix` | Bugs de implementação, encontrados e corrigidos com método |
| `/guardian-init` | Primeira utilização num projeto: toolchain, configurações, pre-commit |
| `/guardian-review` | Revisão ao nível de um sénior antes de um PR, merge ou deploy |
| `/guardian-deps` | Auditoria de CVEs, plano de upgrade e upgrades verificados (numa branch local ou em PRs), verificação de instalações, VEX |
| `/guardian-quality` | Duplicação, complexidade, dívida técnica, código que ninguém usa, testes que não verificam nada, `.guardian/budgets.yml` |
| `/guardian-compliance` | RGPD, licenças, SBOM, evidência para auditoria, modelos de banner de cookies e de política de privacidade |
| `/guardian-observability` | Logging estruturado e métricas |
| `/guardian-performance` | Lighthouse, k6, budgets de performance |
| `/guardian-grill` | Sabatina às decisões de um diff antes do merge |
| `/guardian-improve` | Transforma dívida técnica medida em specs de melhoria |
| `/guardian-scanskill` | Verifica uma skill, servidor MCP ou agente de terceiros antes de o instalar |

## O servidor MCP

| Área | Ferramentas |
| --- | --- |
| Scans de segurança | `security_scan_full`, `scan_sast`, `scan_secrets`, `scan_deps`, `scan_containers`, `scan_iac`, `review_pr` |
| Bugs e qualidade | `bug_hunt`, `quality_check`, `suggest_fix`, `create_fix_pr` |
| Dependências e cadeia de fornecimento | `deps_audit`, `deps_update_plan`, `vet_packages`, `generate_sbom`, `sbom_diff`, `export_vex`, `license_compatibility`, `scan_skill`, `audit_agent_config`, `audit_mcp_tools` |
| Superfície de ataque | `map_attack_surface`, `scan_dast`, `validate_finding` |
| Scan assistido por LLM | `llm_scan` (`step`: start, task, submit) — o modelo do teu host verifica os findings e procura o que os scanners não veem; o servidor não chama nenhum modelo ([docs/llm-scan.md](docs/llm-scan.md), em inglês) |
| Histórico e triagem | `diff_scans`, `set_baseline`, `suppress_finding`, `risk_score`, `prioritize_findings`, `health_status`, `import_sarif` |
| Relatórios | `audit_executive`, `report_export`, `compliance_check`, `compliance_evidence`, `create_github_issues` |
| Configuração e operação | `detect_stack`, `check_toolchain`, `install_toolchain`, `init_project`, `precommit_install`, `register_custom_rules`, `observability_setup`, `perf_check` |
| WordPress | `scan_wordpress`, `wp_audit`, `wp_vuln_check`, `wp_report` |
| C# / .NET | `dotnet_check` |

Os recursos (`guardian://scans/latest`, `guardian://findings/open`, `guardian://cves/active`, `guardian://surface/latest`, …) servem os resultados guardados em JSON. Tudo fica em `.guardian/guardian.db`; o servidor mantém `.guardian/` fora do git, exceto `.guardian/baseline.json`, que a CI precisa de ter no repositório. O histórico, as supressões e as baselines ficam associados ao caminho do projeto: mover ou mudar o nome do repositório recomeça-os do zero (as linhas antigas ficam no caminho antigo). Um `guardian.db` que o seu dev-guardian não criou (vindo de um clone ou de um ficheiro compactado — zip ou tar —, ou que esteja no repositório) nunca é aberto. **Ao atualizar a partir da 3.0.0:** o `guardian.db` que já tem também não é considerado fiável automaticamente — até o registar, as análises vão para uma base de dados de recurso do utilizador e o `health_status` indica-o. Se for seu, execute pessoalmente, uma vez, `node <plugin>/cli/dev-guardian.mjs db adopt --project . --yes` (sem `--yes` mostra primeiro o que contém; `--rehome` move também as análises registadas através de uma ligação para o projeto). Ver [SECURITY.md](SECURITY.md).

## O que cada stack recebe

| Stack | Detetado | Regras de bugs (`bug_hunt`) | Rotas (`map_attack_surface`) | CVEs de dependências | Alcançabilidade (`validate_finding`) |
| --- | --- | --- | --- | --- | --- |
| JavaScript / TypeScript | sim | 13 regras | Express, NestJS | Trivy, `npm audit` | alcançável / inalcançável |
| Python | sim | 10 regras | Flask, FastAPI, Django | Trivy, `pip-audit` | alcançável / inalcançável |
| Go | sim | 9 regras | net/http, gin, chi | Trivy | alcançável / inalcançável |
| Rust | sim | 1 regra (sleep bloqueante numa `async fn`) | actix-web | Trivy | alcançável / inalcançável |
| Java | sim | 7 regras | Spring | Trivy (Maven; Gradle só com `gradle.lockfile`) | só alcançável / desconhecido |
| C# / .NET | sim | 11 regras | ASP.NET Core | Trivy, `dotnet list package --vulnerable` | só alcançável / desconhecido |
| PHP | sim, também sem `composer.json` | 6 regras | Laravel | Trivy (`composer.lock`) | só alcançável / desconhecido |
| WordPress | sim, com WooCommerce e Kadence | as regras PHP, mais `p/wordpress` no `scan_wordpress` | rotas REST | WPScan (URL ao vivo), feed da Wordfence (a partir do código) | como PHP |
| Ruby | sim | nenhuma (o RuboCop corre no `quality_check`) | rotas ao estilo Rails | Trivy (`Gemfile.lock`) | só alcançável / desconhecido |
| Kotlin | sim | nenhuma (o detekt corre no `quality_check`) | — | Trivy (Gradle só com `gradle.lockfile`) | — |

Para lá da tabela, o `scan_sast` corre o ruleset do registry do Semgrep (`--config=auto`), que escolhe regras para as linguagens que encontrar — Kotlin incluído — mais o Bandit para Python e o gosec para Go (através do toolchain do Go, que pode descarregar os módulos do projeto) e o cppcheck para C e C++ (2.13 ou mais recente; usa o `compile_commands.json` quando o projeto o tem), além da análise de taint do Psalm para PHP (também no `scan_wordpress`, com as queries do `$wpdb` do WordPress como sinks de SQL e as suas funções de escape como seguras) e do SpotBugs com o FindSecBugs sobre Java e Kotlin compilados (as classes que um build deixou — o `scan_sast` nunca compila o projeto; sem elas di-lo, e não é lacuna), e o gitleaks procura segredos em qualquer projeto. O `deps_audit` junta o govulncheck para Go — as funções vulneráveis que o código chama mesmo — e o `quality_check` o shellcheck para scripts de shell, o detekt para Kotlin e o RuboCop para Ruby (com a configuração do próprio dev-guardian: o `require` de um `.rubocop.yml` corre código). Um projeto Rails pode trazer o SARIF do próprio Brakeman para o mesmo histórico com o `import_sarif` ([docs/sarif-import.md](docs/sarif-import.md)). Contentores e IaC (Dockerfile, imagens, compose, Terraform, Kubernetes, CloudFormation, Helm, workflows do GitHub Actions) ficam com o `scan_containers` e o `scan_iac`; numa imagem, o `scan_containers` usa ainda o cosign para ver se está assinada e tem proveniência SLSA assinada, e verifica quem a assinou quando lhe indica o signatário. "Só alcançável / desconhecido" quer dizer que a ferramenta nunca afirma que código é inalcançável numa linguagem que resolve código em runtime (autoload, anotações, contentores de DI). O `dotnet_check` faz quatro verificações de .NET (segredos, target framework, migrações do EF Core, setup), e as quatro ferramentas de WordPress dez modos entre elas. O Trivy lê um lock file do Gradle em qualquer projeto, Kotlin incluído, e um build Gradle que não conseguiu ler é assinalado como lacuna de cobertura; para Kotlin não há regras do `bug_hunt` nem extração de rotas.

**O Gradle e o Python precisam de um lock file para o Trivy.** O Trivy só lê as dependências do Gradle a partir do `gradle.lockfile`, e as do Python a partir do `poetry.lock`, do `uv.lock`, do `Pipfile.lock` ou de um `requirements.txt` com versões fixadas. Um `build.gradle` / `build.gradle.kts`, `pyproject.toml`, `setup.py` / `setup.cfg`, `Pipfile` ou `requirements*.txt` que não conseguiu ler é reportado como lacuna de cobertura (`trivy:gradle`, `trivy:python`, ou `trivy` ignorado quando não leu mais nada), nunca como um scan limpo. Vale para um manifesto em qualquer ponto da árvore — incluindo um `web/package.json` ao lado de um lock file na raiz; só um membro de um workspace fica coberto pelo lock da raiz — e para um `go.mod` que o Trivy não conseguiu interpretar (`trivy:go`). Para a fechar, gera o lock file. No Gradle, ativa primeiro `dependencyLocking { lockAllConfigurations() }` no build — sem isso, `gradle dependencies --write-locks` não escreve nada — e só depois corre esse comando. No Python, corre `poetry lock`, `uv lock` ou `pipenv lock`, ou fixa a versão de cada dependência no `requirements.txt`.

## Hooks de proteção

Carregados automaticamente com o plugin, sem dependências e em fail-open:

- **SessionStart** — um resumo curto da postura de segurança.
- **PostToolUse** em escritas — avisa, com uma pré-visualização mascarada, quando é escrito um segredo.
- **PreToolUse** em Bash e PowerShell — bloqueia comandos catastróficos (`rm -rf /`, `curl … | sh`, `iwr … | iex`, escrita direta em discos, fork bombs), avisa nos arriscados e verifica os pacotes antes de `npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, `poetry`, `composer` ou `dotnet add package` os instalarem: um pacote malicioso é bloqueado, um inexistente só é bloqueado num comando de instalação simples e único.
- **PreToolUse** em escritas — recusa que um assistente edite a própria configuração dos hooks; opcionalmente bloqueia a escrita de um token de fornecedor.

O `.guardian/hooks.config.json` de um projeto não desliga um hook de proteção: só as definições informativas (`secrets.warn`, `sessionStart`, `ignorePaths`) e as mais estritas têm efeito. Desligar um deles exige a configuração do utilizador ou uma variável de ambiente.

Detalhes, configuração e formas de desligar: [docs/hooks.md](docs/hooks.md). Os mesmos detetores correm no terminal com `node cli/dev-guardian.mjs check --file <caminho>` ou `--bash "<comando>"`.

## Outros hosts de IA

Cursor, Windsurf, GitHub Copilot, Codex CLI, Gemini CLI e Cline recebem o servidor MCP e um ficheiro de regras, o Claude Desktop só o servidor MCP (sem skills, comandos nem hooks). Clona uma vez e depois corre a CLI **pelo caminho absoluto** a partir do teu projeto:

```text
git clone --depth 1 --branch v3.28.3 https://github.com/linofcp007/dev-guardian.git ~/tools/dev-guardian
node ~/tools/dev-guardian/cli/dev-guardian.mjs mcp-config cursor --write
node ~/tools/dev-guardian/cli/dev-guardian.mjs mcp-config all --write --update-mcp
```

O clone acima fixa a 3.28.3; para seguir uma versão posterior, clona antes a tag `vX.Y.Z` dela. `--update-mcp`, `--global` e `ci-init` precisam da 3.0.0 ou posterior — a 2.0.0 também escreve as configurações globais do Windsurf e do Claude Desktop com `mcp-config all --write`. A CLI preenche os caminhos absolutos, junta em vez de substituir e só gere um bloco delimitado dentro de ficheiros como o `AGENTS.md`; `--update-mcp` atualiza uma entrada desatualizada. Caminhos por host e snippets manuais: [docs/hosts.md](docs/hosts.md).

O Claude Desktop — o plugin dele e uma entrada no `claude_desktop_config.json` — arranca o dev-guardian na pasta dele (`C:\Windows\System32`, `/` no macOS) e não indica nenhum projeto: diz ao agente em que pasta está o teu projeto, e ele passa-a como `project_path` em todas as chamadas. Sem ela, as ferramentas recusam e dizem porquê, e nada é escrito nessa pasta.

## CI

```text
node ~/tools/dev-guardian/cli/dev-guardian.mjs ci-init github --write                # também gitlab, bitbucket
node ~/tools/dev-guardian/cli/dev-guardian.mjs baseline update --project .           # faz commit de .guardian/baseline.json
node ~/tools/dev-guardian/cli/dev-guardian.mjs scan --project . --fail-on high --sarif results.sarif
```

O `ci-init` gera um pipeline com cada action fixada por SHA de commit e cada scanner por versão e checksum. O `scan` termina com 0 quando passa, 1 quando um finding novo face à baseline atinge `--fail-on`, **2 quando um scanner não correu** (nunca leias isso como aprovado) e 3 num erro de utilização. Num pull request, o pipeline gerado avalia contra a baseline e as regras Semgrep do commit base (`--baseline-ref`, `--rules-ref`), nunca contra as do próprio pull request. O `scan --diff-base <ref>` — um gate local antes de um push, o fecho do dev-spec-driven — avalia o que a alteração aceita face à merge base com `<ref>`: uma entrada da baseline ou uma diretiva do Semgrep ou do gitleaks que a alteração acrescenta já não esconde os findings da própria alteração, e um ficheiro de configuração de um scanner que ela edita é indicado ([docs/ci.md](docs/ci.md#a-diff-cannot-gate-itself)). Ver [docs/ci.md](docs/ci.md). Corre-os a partir do teu projeto, com o caminho do teu clone (a cópia do próprio plugin também serve). Para uma vista local: `status` e `dashboard` (uma página HTML autónoma, sem rede). Antes de tornares público um repositório, o `personal-data` lista cada linha dos ficheiros versionados do HEAD que contém o caminho da pasta pessoal desta máquina, o endereço do git ou um termo da tua lista privada — o ficheiro, a linha e a regra, nunca o valor ([docs/ci.md](docs/ci.md#personal-data-in-the-change)). O `metrics --head <ficheiro> --base <ficheiro>` compara as linhas METRIC que uma alteração e a sua base imprimem (`metric-lines/1`, a linha que o dev-spec-driven também lê), só como aviso salvo com `--strict`, e o `ci-init github --metrics-command "<cmd>"` acrescenta um job que o corre em cada pull request. Para trazer o log SARIF de outro analisador para o mesmo histórico, usa a ferramenta `import_sarif` ou `import-sarif <ficheiro>` — ver [docs/sarif-import.md](docs/sarif-import.md) (em inglês).

**Com o dev-spec-driven (1.29+).** O `/spec-finish` dele pode correr este gate como check do projeto (`spec_init { guardian: true }` numa sessão, ou `node "<plugin dev-spec-driven>/cli/dev-spec.js" init --guardian` num terminal): só um finding novo face à baseline, de severidade `high` ou acima, bloqueia o fecho, e o exit 2 é um scan incompleto, nunca aprovado. Com o dev-spec-driven 1.45, um comentário TODO / FIXME / XXX / HACK (ou uma tag `@todo`) que a alteração acrescenta sem indicar uma tarefa ou issue também bloqueia o fecho; uma linha do `.guardianignore` que a alteração acrescenta não o esconde. Regista a baseline na branch base antes de ligares o check: uma entrada registada na branch da feature não aceita nada no fecho dela. Um finding que já reviste aceita-se com uma supressão que o próprio scanner lê (`nosemgrep: <regra> -- <motivo>`, `.trivyignore`, `.gitleaksignore`), nunca com `baseline update` — esse aceita todos os findings atuais, incluindo os da própria feature — e nunca forçando o fecho; o dev-spec-driven 1.45 lista essa supressão ou essa edição de um ficheiro de ignore para a confirmares. Ver [docs/ci.md](docs/ci.md) (em inglês).

## Privacidade e rede

O dev-guardian não envia telemetria própria. Algumas ferramentas acedem à rede — o modo registry do Semgrep (que envia métricas de utilização à Semgrep Inc.; `local_only: true` evita-o), a base de dados do Trivy, os feeds NuGet de um projeto .NET (o `scan_sast` restaura-o e compila-o, com ou sem `local_only`), o OSV, os registos de pacotes, CISA KEV / FIRST EPSS, a Wordfence e a verificação de segredos ao vivo, que é opcional. A lista completa, por ferramenta, está no [SECURITY.md](SECURITY.md). `GUARDIAN_OFFLINE=1` desliga as consultas que o dev-guardian faz por iniciativa própria (informação sobre ameaças, verificação de pacotes, verificação de segredos ao vivo, o feed da Wordfence), com `GUARDIAN_PULL_REQUESTS=off` o dev-guardian não abre nenhum pull request nem instala nenhum bot de pull requests (as correções verificadas continuam a ir para branches locais), e com `GUARDIAN_CI_PIPELINES=off` o `ci-init` não escreve nenhum pipeline; todas as variáveis de ambiente estão em [docs/env.md](docs/env.md).

## Resolução de problemas

**O servidor MCP não arranca.** `/mcp` no Claude Code mostra o estado do servidor. O Claude Code guarda o stderr de cada servidor na sua pasta de cache: `%LOCALAPPDATA%\claude-cli-nodejs\Cache\<projeto>\mcp-logs-<servidor>\` no Windows (a do plugin é `mcp-logs-plugin-dev-guardian-dev-guardian`) e — pela mesma convenção, não verificado aqui — `~/.cache/claude-cli-nodejs/…` no Linux e `~/Library/Caches/claude-cli-nodejs/…` no macOS. As causas habituais:

- Node anterior à 22.13 (ver Requisitos).
- Um `.mcp.json` de projeto que usa `${CLAUDE_PROJECT_DIR}`: o Claude Code não expande essa variável aí, e o `node` recebe o texto literal. Usa um caminho relativo; os servidores de projeto arrancam na raiz do projeto.

**`no_bash_shell`.** Só a instalação por omissão do `install_toolchain` em Linux e macOS precisa de bash, e ainda o relatório de estado do `init_project`. No Windows, instala o Git for Windows. No PowerShell, `bash` pode apontar para o stub do WSL em vez do Git Bash; o dev-guardian procura primeiro o Git Bash por si, mas um comando que escrevas à mão pode não o fazer.

**Cobertura `none` ou `partial`, ou o `scan` termina com 2.** Um scanner faltou, falhou ou não analisou nada. `tools_run` e `missing_tools` na resposta dizem qual; `check_toolchain` mostra o que está instalado. Resolve isso e volta a correr — um scan com lacunas nunca é servido da cache.

**`install_toolchain` com `elevation_allowed: true` falha com "sudo: a terminal is required to read the password".** Os passos de instalação correm destacados, sem terminal, por isso em Linux e macOS a elevação só funciona com sudo sem palavra-passe para esses comandos. Caso contrário, corre tu os comandos listados em `requires_elevation`. O SDK do .NET nunca é instalado automaticamente.

**O Semgrep envia métricas.** O `scan_sast` por omissão usa `--config=auto`, que o Semgrep só permite com métricas ligadas. Passa `local_only: true` (ou `--local-only` na CLI) para manter o Semgrep local: só regras em disco — as do projeto e os pacotes do plugin (o pacote para aplicações LLM continua a correr) — com `--metrics=off` e sem descarregar nada do registo. Não quer dizer "nada sai da máquina": o Trivy continua a descarregar a sua base de dados de vulnerabilidades e um projeto .NET continua a ser restaurado a partir dos seus feeds NuGet ([SECURITY.md](SECURITY.md#network-egress)). A verificação de versão do próprio Semgrep está desligada em todas as execuções.

## Estrutura do repositório

```text
.claude-plugin/   plugin.json + marketplace.json
commands/         os 10 comandos slash
skills/           as 13 skills
hooks/            hooks.json + guardian-hook.mjs
cli/              dev-guardian.mjs (mcp-config, check, scan, baseline, ci-init, metrics, status, dashboard, db adopt, personal-data, import-sarif, selftest)
mcp/              o servidor MCP: src/, test/, dist/ (no repositório)
configs/          packs Semgrep, modelos de CI, configurações gitleaks/Renovate/pre-commit, modelos de compliance
host-rules/       modelos de regras para outros hosts
docs/             ferramentas, packs de regras, hooks, CI, hosts, ambiente (em inglês)
scripts/          install/install-linux.sh, install/install-macos.sh, scan/initial-scan.sh
```

Contribuir: [CONTRIBUTING.md](CONTRIBUTING.md) e [CLAUDE.md](CLAUDE.md). Reportar vulnerabilidades: [SECURITY.md](SECURITY.md).

## Licença

MIT. Carlos Pereira · [prodigitalkey.com](https://prodigitalkey.com)
