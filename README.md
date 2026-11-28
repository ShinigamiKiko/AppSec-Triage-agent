# AppSec Triage Agent

Триаж SAST, SCA, мисконфигураций и отдельных проверок бизнес-логики. Ответ на
каждую находку: `confirmed`, `false_positive` или `unknown`, с доказательствами и
понятной следующей проверкой для человека.

Главный принцип: **отсутствие данных не означает безопасность**. Неполный прогон
не выдаётся за чистый: ошибки сканеров, LLM, обязательного LSP, tool calling и
SCA дают exit code `2`, если деградация не принята явно через `--allow-partial`.

## Что повышает точность

- Контекст собирается из текущего checkout: исходники, SARIF trace, definitions,
  callers, routes, framework configuration, Dockerfile и установленные пакеты.
- Цитаты сверяются с показанным модели материалом. Подтверждение кода требует
  source evidence, а input-driven `confirmed` — grounded source и sink либо
  positioned scanner trace.
- `no match` содержит явную полноту поиска. `INCOMPLETE` не может закрыть находку.
- `confirmed` и `unknown` для SQLi, XSS, SSRF, RCE, deserialization и BOLA
  требуют человека. FP для этих CWE не закрывается только по названию класса.
- Автоматический FP разрешён при `evidence_confidence >= 0.90`, минимум двух
  независимых проверенных цитатах, отсутствии противоположных сигналов и
  подтверждённом LSP/framework resolver пути. Иначе результат `unknown`.
- Быстрый слой перед LLM закрывает только доказанные framework cases: internal
  route, `AdminUrlGenerator` с `static::class`/`Crud::PAGE_INDEX`, `ea_url()` с
  установленным EasyAdmin source и подтверждённым `ABSOLUTE_PATH`/query encoding.
- Dependency fast path закрывает build-only/not-reached/unused/test-only только
  после blind-spot audit. При неудачном audit закрытие остаётся `unknown`/review.
- Старые вердикты других запусков не переиспользуются. Прерванный прогон можно
  продолжить только при совпадающем `resume_key`: input, commit, модель и hashes
  конфигурации должны совпасть.

В JSONL сохраняются три независимых поля: `model_confidence` — самооценка LLM,
`evidence_confidence` — score цитат, sink и resolver, `decision_confidence` —
итоговый score после всех gates. Поле `confidence` остаётся legacy-alias последнего.

Framework context строится заново из манифестов и исходников: language, framework,
ORM, EasyAdmin, routing, security, repositories, base controllers и templates. Для
business logic дополнительно сохраняется карта route → access rule → voter →
repository/entity → tenant/owner candidates с явными `unresolved`.

## Один LLM endpoint

Используется один профиль `configs/providers/llm.yaml` и один OpenAI-compatible
Chat Completions клиент. Вендор и название модели не зашиты в код.

```dotenv
LLM_MODEL=your-model-id
LLM_BASE_URL=https://your-llm-endpoint.example/v1
LLM_API_KEY=your-key
```

Endpoint должен поддерживать JSON responses, а для полного repository walk —
function/tool calling. `options:` в профиле позволяет передать reasoning и другие
параметры конкретного API без отдельного класса клиента.

По умолчанию prompts считаются уходящими за периметр, поэтому секреты редактируются.
Для доверенного локального endpoint после проверки инфраструктуры можно задать
`external: false`. Название модели само по себе локальность не доказывает.

## Сканеры и покрытие

`APPSEC_ECOSYSTEMS` обязателен и описывает только текущий репозиторий:

```dotenv
APPSEC_ECOSYSTEMS=composer,npm,go
```

По умолчанию `run` выбирает:

| экосистема | обязательные сканеры |
|---|---|
| любая | Opengrep с bundled rules |
| Composer / PHP | Opengrep + Psalm |
| Go, npm, PyPI, Maven, Ruby, Cargo, NuGet | Opengrep + CodeQL |

Явный `-s` сужает набор по решению оператора. Для полного CI-профиля не нужно
передавать `-s`: отсутствие обязательного сканера является ошибкой, а не fallback.

Для SCA нужны `cdxgen`, lockfiles и исходники установленных зависимостей. SBOM —
источник package graph; OSV/GHSA/NVD — affected ranges; fix commit и installed
source — уязвимый символ; LSP/CodeQL/Psalm и codewalk — путь вызова и условия.

Зависимости проекта устанавливаются до анализа:

```bash
composer install --no-dev --no-scripts --no-plugins --ignore-platform-reqs --no-interaction
npm ci --ignore-scripts
# или: yarn install --frozen-lockfile --ignore-scripts
go mod download
```

В CI lockfile синхронизируется на каждом запуске даже при восстановленном cache.
`--install-deps` предназначен только для явно разрешённой локальной установки из
публичных источников в копию проекта.

## Deployment contract и продуктовые исключения

`configs/deployment.yaml` передаётся каждой job и версионируется через SHA-256 в
run manifest. При отсутствии факта среда считается `unknown`.

Продуктовая политика явно исключает advisory, чей единственный путь относится к:

- LDAP;
- kernel/host-platform internals;
- SSH;
- входящему server-side TLS.

Это platform-policy exclusions, а не предположение модели. Правило не расширяется
на outbound HTTPS или другие компоненты по похожему слову в advisory.

Laravel и React не входят в список безусловных исключений. Их наличие проверяется
по манифестам текущего дерева; Laravel нельзя объявлять отсутствующим из общего
prompt context.

## Запуск

Локальная установка:

```bash
pip install -e .
appsec-triage doctor
```

Сканирование и триаж:

```bash
appsec-triage run /path/to/project \
  -o out/ \
  --business-logic-audit \
  --fail-on review
```

Триаж готового SARIF/JSONL:

```bash
appsec-triage triage findings.sarif \
  --source-root /path/to/project \
  -o out/ \
  --fail-on review
```

Полезные команды:

```bash
appsec-triage scanners
appsec-triage providers
appsec-triage prompts
appsec-triage queue out/verdicts-llm.jsonl -f out/scans -o out/queue.json
```

`--fail-on confirmed` оставляет только подтверждённые уязвимости в security gate.
`--fail-on review` дополнительно учитывает `unknown` и предложенные FP. Если
business-logic audit запущен, его находки тоже участвуют в gate.

Качество прогона проверяется отдельно до security gate. `--allow-partial` явно
разрешает деградированный отчёт; для точного CI его не используют.

Коды возврата:

- `0` — прогон полный и security gate пройден;
- `1` — сработал `--fail-on`;
- `2` — конфигурация, обязательный инструмент или полнота прогона не прошли проверку.

## Контейнер

```bash
docker build -t appsec-triage .
```

CodeQL languages задаются при сборке:

```bash
docker build --build-arg CODEQL_LANGUAGES="go javascript python" -t appsec-triage .
```

Пример с Composer-зависимостями внутри проекта:

```bash
docker run --rm \
  -v "$CI_PROJECT_DIR:/src:ro" \
  -v "$CI_PROJECT_DIR/appsec-out:/out" \
  --env-file .env appsec-triage \
  run /src -o /out --business-logic-audit --fail-on review
```

Go module cache нужно смонтировать отдельно:

```bash
docker run --rm \
  -v "$CI_PROJECT_DIR:/src:ro" \
  -v "$CI_PROJECT_DIR/appsec-out:/out" \
  -v "$(go env GOMODCACHE):/gomod:ro" -e GOMODCACHE=/gomod \
  --env-file .env appsec-triage \
  run /src -o /out --fail-on review
```

Готовый GitLab CI-пример: `ci/gitlab-ci.example.yml`.

## Business logic

`--business-logic-audit` строит route inventory и отдельно проверяет IDOR/BOLA,
missing authorization и password/hash candidates. HTTP-запросы к приложению не
выполняются. Ограничение discovery задаёт `--business-logic-limit N`; любой лимит
или пропуск попадает в warnings и quality gate.

Основные CWE injection, XSS, SSRF, deserialization и BOLA всегда проходят LLM.
Их `confirmed` и `unknown` требуют human review; resolver-backed FP может быть
закрыт автоматически по общему evidence gate. Одинаковые framework sinks
кластеризуются: отчёт показывает одну причину и все связанные места.

## Результаты

- `report-llm.html` и `report-llm-ru.html` — очередь и полные карточки доказательств.
- `verdicts-llm.jsonl` — машиночитаемые решения.
- `summary-llm.json` — verdicts, ошибки, coverage, `auto_eligible`,
  `auto_decided_eligible` и `auto_decision_pct` только среди подходящих находок.
- `run-manifest-llm.json` — run ID, commit, model, input/config/prompt hashes,
  deployment hash и provenance для воспроизведения.
- `business-logic-*-llm.json*` — отдельный business-logic проход.
- `appsec-triage.log` — этапы, ограничения и причины деградации.

`.partial` — журнал прерванного прогона, а не итоговый отчёт. При повторном запуске
error records перепроверяются; records с другим `resume_key` игнорируются. Recovery
работает только при заданном commit SHA (`CI_COMMIT_SHA` или `SOURCE_COMMIT`).

## Настройка

| файл | назначение |
|---|---|
| `configs/pipeline.yaml` | evidence limits, verification, review policy |
| `configs/providers/llm.yaml` | единственный model endpoint |
| `configs/lsp.yaml` | языковые серверы |
| `configs/deployment.yaml` | факты среды и продуктовые исключения |
| `prompts/default/` | CWE-специфичные правила вердиктов |
| `prompts/context/` | нейтральные ecosystem semantics и test conventions |

Не используйте процент автозакрытий как цель качества. Основные метрики на labelled
corpus: false-closure rate, precision подтверждений, полнота покрытия, доля ошибок
и `unknown` по языкам/CWE.

## Проверка агента

```bash
python -m pytest -q
```
