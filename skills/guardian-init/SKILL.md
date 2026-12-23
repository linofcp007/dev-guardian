---
name: guardian-init
description: "Bootstrap dev-guardian in a project — detect the stack, install the scanners, install the gitleaks / Semgrep / Renovate / pre-commit configs (minimal, standard or paranoid), wire the hooks, report the first status."
disable-model-invocation: true
---

# Guardian Init

Inicializa um projeto com a infraestrutura de segurança e qualidade do dev-guardian. Tudo passa pelas tools MCP — ao contrário de um `cp` ou de um script à mão, deixam registo do que foi instalado e de onde veio. Responde no idioma do utilizador.

## Fluxo

### 1. Detetar o stack

`detect_stack { project_path: "<project>" }` — corre em processo, sem shell. Devolve `languages`, `package_managers`, `frameworks`, `existing_tools`, `os`, `has_docker`, `has_compose`, `has_iac` (`has_terraform`, `has_kubernetes`, `has_ansible`), `has_github_actions`, `has_gitlab_ci` e `projects` (detalhe por sub-projeto, quando há manifestos aninhados).

### 2. Ver o que está instalado

`check_toolchain {}` — para cada scanner do catálogo: instalado ou não, versão, versão mínima esperada, versões comprometidas conhecidas (com o advisory), que tools MCP dependem dele e o comando de instalação para este sistema.

### 3. Mostrar o plano ao utilizador

Antes de instalar ou escrever qualquer coisa, um plano curto:

```text
Detetei: Node.js + TypeScript (npm), Python (poetry), Dockerfile
Vou instalar (em falta): trivy, gitleaks
Vou configurar no projeto (perfil standard):
  ✓ .gitleaks.toml            (secrets)
  ✓ .semgrep.yml              (regras próprias, multi-linguagem)
  ✓ renovate.json             (atualização de dependências)
  ✓ .pre-commit-config.yaml   (gitleaks, semgrep, ruff, hadolint, … como hooks)
Não toco em: README, código aplicacional, configs que já existam.
OK avançar?
```

Pergunta confirmação. Se o utilizador disser "só X e Y", faz só isso.

### 4. Instalar os scanners

`install_toolchain { dry_run: true }` mostra os comandos; depois, com aprovação, `install_toolchain {}`. Sem `tools`, instala o conjunto por omissão (semgrep, trivy, gitleaks, syft, pre-commit; no Linux e no macOS o script junta ruff / bandit / jscpd). Os do stack pedem-se pelo nome: `tools: ["gosec", "govulncheck"]` em Go (precisam do Go, que nunca é instalado), `["cppcheck"]` em C/C++, `["psalm"]` em PHP (precisa do PHP 8.2+, que também nunca é instalado), `["shellcheck"]` com scripts de shell, `["detekt"]` em Kotlin e `["spotbugs"]` em Java/Kotlin compilado (precisam do Java 11+), `["rubocop"]` em Ruby (precisa do Ruby; nenhum dos dois é instalado); `tools: ["hadolint", "lighthouse"]` limita a esses.

- Linux e macOS: delega em `scripts/install/install-linux.sh` / `install-macos.sh` (detetam `apt`, `dnf`, `pacman`, `brew`).
- Windows: winget, scoop ou choco (ou WSL) — funciona nativamente, não é preciso mudar de sistema.
- O Syft, o Trivy e o gitleaks vêm de uma release fixada, com o sha256 verificado antes de desempacotar — nunca "a mais recente" — exceto no macOS, onde o Syft e o gitleaks vêm primeiro do Homebrew (o Trivy vem sempre primeiro da release fixada). Em Windows, o ZIP é descarregado pelo PowerShell para `%USERPROFILE%\.local\bin`; o dev-guardian procura lá (e em `~/.local/bin`) mesmo fora do `PATH`, e o resultado diz onde ficou cada binário (`binary_path`) e quando um terminal não o vai encontrar (`path_note`). winget, scoop e choco ficam como alternativa, na mesma versão.
- Passos que precisam de sudo / admin (apt, choco, `npm install -g`) só correm com `elevation_allowed: true`; sem isso aparecem em `requires_elevation`, para o utilizador correr.

### 5. Configurar o projeto

`init_project { project_path: "<project>", apply: false }` mostra a lista de ficheiros; com aprovação, `init_project { project_path: "<project>" }` (`apply` é `true` por omissão) copia-os.

| Perfil | Ficheiros |
| --- | --- |
| `minimal` | `.gitleaks.toml`, `renovate.json` |
| `standard` (omissão) | + `.semgrep.yml` (`configs/semgrep/base.yml`), `.pre-commit-config.yaml` |
| `paranoid` | os mesmos, mas o gitleaks sem allowlists de conteúdo (fixtures, placeholders, stopwords) e o Renovate sem automerge em lado nenhum, com 7 dias de idade mínima em vez de 3 |

Com `GUARDIAN_PULL_REQUESTS=off` nenhum perfil instala o `renovate.json` (vem em `files_skipped`, `pull_requests_off`): tira-o do plano, do relatório final e do seu `git add`.

`profile: "paranoid"` para projetos críticos. `base.yml` e `pre-commit-config.yaml` já vêm combinados para todas as linguagens suportadas — não há um ficheiro por linguagem.

O `init_project` não escreve workflow CI (local-first): a proteção por omissão é local — os hooks de pre-commit do passo 6, `review_pr` antes do merge e `create_github_issues` para transformar findings em issues. Se o utilizador pedir um gate de CI, nunca se escreve de raiz: `node "${CLAUDE_PLUGIN_ROOT}/cli/dev-guardian.mjs" ci-init github --write` (ou `gitlab`, `bitbucket`) gera o pipeline com as actions fixadas por commit, o gate contra a base do PR e `persist-credentials: false` — ver `docs/ci.md`.

#### Proveniência: o que fica registado

Cada ficheiro copiado é registado em `.dev-guardian/configs.json` (destino, origem, versão do plugin e hash do conteúdo no momento da cópia), e leva um cabeçalho de comentário quando o formato o permite (`renovate.json` é JSON e não aceita comentários — aí só o manifesto conta).

Este manifesto **vai para o commit**, ao contrário de `.guardian/`, que está no `.gitignore`: é o que permite que o clone de um colega e a CI saibam de que baseline vem cada config.

`init_project` nunca substitui um ficheiro que já exista — mas, se o conteúdo for byte a byte igual ao distribuído, adota-o no manifesto (sem escrever no ficheiro do utilizador). É assim que um projeto anterior a este mecanismo passa a ser verificável.

#### Configs desatualizadas: `refresh`

Qualquer scan compara os hashes do manifesto e emite **uma linha de aviso** — nunca um finding, nunca um erro, nunca bloqueante — em dois casos: distribuímos uma baseline mais recente e a cópia do utilizador não mudou, ou mudaram os dois lados. Se o utilizador editou a cópia dele e a nossa não mudou, não se diz nada.

Para resolver, sempre por esta ordem:

```text
init_project(project_path=".", refresh=true, apply=false)   # mostra o que mudaria
init_project(project_path=".", refresh=true, apply=true)    # aplica
```

| Situação                                     | O que `apply=true` faz                        |
| -------------------------------------------- | --------------------------------------------- |
| Não existe no projeto                        | Cria                                          |
| Existe e nunca foi tocado desde a instalação | Atualiza no sítio                             |
| Existe e foi editado, ou divergiu            | Escreve `<nome>.new` ao lado; não toca no teu |
| Proveniência desconhecida (sem manifesto)    | Igual ao anterior — nunca se adivinha         |

**Nenhuma flag substitui um ficheiro modificado.** Se aparecer um `.new`, o passo seguinte é do utilizador: fazer o merge à mão e apagar o `.new` — o aviso desaparece quando o `.new` deixar de existir.

### 6. Ligar os hooks

`precommit_install { project_path: "<project>" }` — corre `pre-commit install` e instala também os hooks `commit-msg` e `pre-push`, reportando cada um (um hook que não instalou é dito, não escondido). Precisa do `pre-commit` no PATH (passo 4).

### 7. Estado inicial

A resposta do `init_project` já traz um primeiro resumo do estado de segurança (`initial_state`), com os secrets medidos no histórico **e** nos ficheiros ainda por commitar. Para o quadro completo, `security_scan_full { project_path: "<project>" }` — em modo de relatório, sem bloquear nada.

### 8. Relatório final

```text
✅ dev-guardian instalado.

Estado atual do projeto:
  🔴 Crítico: 0
  🟡 Alto: 2 (dependências com CVE — skill guardian-deps)
  🟢 Médio: 14 (lint, code smells)

Próximos passos sugeridos:
  1. Corrige as dependências vulneráveis (guardian-deps, ou /guardian-fix --branch)
  2. Só se o renovate.json foi escrito: liga o Renovate no GitHub (github.com/apps/renovate)
  3. Faz commit dos ficheiros gerados (o manifesto vai junto — é o que
     permite avisar-te quando uma config distribuída for corrigida):
     git add .pre-commit-config.yaml .gitleaks.toml renovate.json .semgrep.yml \
             .dev-guardian/configs.json
     git commit -m "chore: setup dev-guardian"
```

## Por stack: o que as tools cobrem e o que fica por tua conta

| Stack | Coberto pelas tools MCP | Recomendação manual (as tools não instalam nem correm) |
| --- | --- | --- |
| JS / TS | Semgrep, `bugfix-js.yml`, Trivy nos lock files, jscpd, ESLint se já estiver em `node_modules` | ESLint + `@typescript-eslint` configurados no projeto |
| Next.js / Vite / Expo + Supabase / Stripe | Semgrep (`client-trust.yml`: segredos atrás de um prefixo público, a chave service-role no browser, webhooks de pagamento sem assinatura), os `.env*` (também os ignorados pelo git) e as migrações do Supabase (`scan_sast`), testes enfraquecidos num diff (`review_pr`) | Rodar no fornecedor qualquer segredo que já tenha ido para o browser |
| Servidor web em Node, Python ou PHP | Semgrep (`server-abuse.yml`: o que um agente ofensivo tenta primeiro — contas semeadas com password óbvia, um registo lido pelo id do pedido, papel escrito pelo cliente, upload com o nome do cliente, XXE, SSTI), as portas e os logins de origem no compose (`scan_containers`) | O teste com dois utilizadores do `scan_dast`, com a app a correr |
| Python | Semgrep, `bugfix-py.yml`, Bandit, ruff, radon, Trivy, pip-audit (`deps_audit`) | — |
| PHP / WordPress | Semgrep, `bugfix-php.yml`, Psalm em modo taint (`scan_sast`, `scan_wordpress`; com o `$wpdb` modelado), Trivy em `composer.lock`, PHPCS-WPCS (`scan_wordpress`) | PHPStan, para os tipos |
| Go | Semgrep, `bugfix-go.yml`, gosec (`scan_sast`, através do toolchain do Go), staticcheck (`quality_check`), Trivy em `go.sum`, govulncheck (`deps_audit`) | — |
| C / C++ | cppcheck 2.13+ (`scan_sast`, `review_pr`; usa o `compile_commands.json` quando existe), Semgrep (registry) | — |
| Shell | shellcheck (`quality_check`) | — |
| Rust | Semgrep (uma regra, `bugfix-rs.yml`), Trivy em `Cargo.lock` | `cargo clippy`, `cargo audit`, `cargo deny` |
| Ruby | Semgrep (registry), RuboCop (`quality_check`, nunca com o `.rubocop.yml` do projeto), Trivy em `Gemfile.lock` | Brakeman (corrido à parte; o SARIF entra com `import_sarif`) |
| Java / Kotlin | Semgrep, `bugfix-java.yml`, SpotBugs + FindSecBugs (`scan_sast`, sobre as classes de um build), detekt (`quality_check`, Kotlin), Trivy em `pom.xml` / `build.gradle` | — |
| Android / iOS | Semgrep (`mobile.yml`: manifesto Android, network security config, Info.plist) | MobSF, para o APK / IPA compilado |
| C# / .NET | Semgrep, `bugfix-cs.yml`, analyzers do SDK, `dotnet list package --vulnerable`, `/guardian-dotnet` | — |
| Docker / IaC | Trivy (`scan_containers`, `scan_iac`), hadolint, cosign (assinatura da imagem), checks de compose | Checkov, se quiserem uma segunda opinião |

Nunca anuncies como instalado ou corrido algo da última coluna.

## Resolução de problemas comuns

- **Sem sudo** (container, VPS mínimo): `install_toolchain` reporta esses passos em `requires_elevation`; os scripts oferecem binários portáteis em `~/.local/bin`.
- **`pre-commit` não encontrado**: `install_toolchain { tools: ["pre-commit"] }`, ou `pipx install pre-commit`.
- **Dependabot já configurado**: pergunta se migra para o Renovate ou mantém os dois — detalhe na skill `guardian-deps`.
