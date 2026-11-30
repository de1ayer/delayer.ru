# Инструкции для агентов — Patchkite RU

## Проект и границы
- Это статическая браузерная CVE-игра на русском. Runtime читает локальные `assets/cve/*.json`; backend и внешних запросов к CVE.org/NVD из игры нет. Рекорд хранится в `localStorage` текущего origin.
- Парный англоязычный проект: `de1ayer/delayer.org`. Для общих изменений сохраняй функциональный и тестовый паритет RU/EN, локализуй пользовательский текст.
- Не меняй DNS, домены, TLS, Pages, Actions secrets, CVE-источник или классификацию вне явно согласованной задачи. Не добавляй секреты или временное состояние в репозиторий.

## Структура
- `index.html` — входная страница; `src/app.mjs` — DOM, ввод, рендеринг и игровой цикл; `src/rules.mjs` — правила игры и вычисления.
- `styles.css`, `arcade.css` — стили; `about/` — локализованная страница «О проекте».
- `assets/cve/index.json` — индекс/метаданные/checksum; `assets/cve/<year>.json` — игровые CVE-записи.
- `tools/build_assets.py`, `tools/normalize.py`, `tools/package_archive.py` — сборка, нормализация и упаковка данных. `tests/` содержит Python unittest и Node `node:test`; `checks/` — Playwright smoke/audit.

## CVE-данные
- Зафиксированный baseline — CVE List V5 snapshot `cve_2026-11-27_1200Z`. Год определяется CVE-ID; `datePublished` — дата публикации источника. Включаются `PUBLISHED`, `REJECTED` исключаются.
- Для новых сборок CVSS берётся из метрик CNA в CVE List V5 с приоритетом 4.0 → 3.1 → 3.0 → 2.0. Закреплённые assets были собраны до исправления приоритета между metric entries и после него не пересобирались, поэтому их значения могут отличаться от результата текущего parser. При отсутствии метрики score равен `null`; не выводи score из описания и не подменяй источник NVD.
- Срез 2026 неполон (cutoff 2026-11-27). Не смешивай snapshot/release и не пересобирай закреплённые assets при изменении UI без отдельной задачи. Согласованное обновление данных должно использовать новый immutable release и проверять diff, дубликаты, ID/year, метаданные и checksum.
- Неизвестный статус CVE сам по себе не означает «не отражён»; следуй явной схеме и правилам приложения.

## Разработка и проверки
- Для просмотра запускай HTTP-сервер из корня (например, `python3 -m http.server 8000 --bind 127.0.0.1`); не используй `file://`.
- Проверки: `python3 -m unittest discover -s tests -v`; `node --test tests/rules.test.mjs tests/about.test.mjs`; `node --check src/app.mjs`; `node --check src/rules.mjs`.
- Browser smoke: `npm ci`, установка Playwright Chromium и `npm run test:browser`; сервер по умолчанию слушает `127.0.0.1:8768` (`PATCHKITE_PORT` позволяет задать другой порт). Порт 8000 выше — только пример для локального просмотра. Точные команды сверяй с `package.json` и `.github/workflows/pages.yml`; CI использует Node 22. PR job `checks` — проверочный, Pages deploy при pull request пропускается.
- Добавляй регрессионные тесты для новых правил. Не объявляй тест пройденным без реального результата.

## PR и публикация
- Работай в отдельной ветке и открывай PR в `main`; прямой push в `main` запрещён. Не запускай `workflow_dispatch`.
- Дожидайся успешного CI на точном PR head, обрабатывай Copilot review findings до merge. Не обходи упавшие проверки и не добавляй неподтверждённые status contexts.
- Текущий основной GitHub check context — `checks`; branch protection требует актуальную ветку. Изменяй branch protection только в рамках явно поставленной задачи и всегда перечитывай фактические настройки после записи.
- При изменении структуры, тестов, данных или deployment синхронно обновляй подтверждённый контекст в парном RU/EN проекте. Не документируй догадки как факты.
