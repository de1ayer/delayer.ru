# Patchkite — этап 1

Статическая браузерная игра-защита CVE; RU/EN. В браузере читаются только файлы `assets/cve/*.json`. Нет аккаунтов, общего рейтинга, backend или запросов к CVE.org/NVD во время игры; личный рекорд хранится локально в `localStorage` этого origin.

## Запуск

Нужны Python 3 и Node.js 18+ (только для тестов). Из корня проекта:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Откройте `http://127.0.0.1:8000/`. Не открывайте HTML напрямую как `file://`: браузеры ограничивают `fetch()` локальных JSON.

## Управление

- Мышь/касание: переместить защитника; клик/тап — выстрел к цели. На сенсорном экране движение пальца одновременно ведёт защитника и стреляет.
- `←` / `→`: двигать защитника; `Пробел`: выстрелить к текущей цели.
- Каждая волна длится 60 секунд. Попадание даёт очки; пропуск отнимает 10 пунктов целостности. При 0 — поражение; окончание минуты завершает волну. Кнопка запуска во время игры начинает волну заново.

## Данные и воспроизводимая сборка

Включён официальный CVE List V5 baseline snapshot `cve_2026-11-27_1200Z` (release `2026-11-27_all_CVEs_at_midnight.zip.zip`; source archive SHA-256 `fe3bea21f82289a68ab74395863b1350f4a46b4169671d8ec8aa610058cb6842`; исходный архив был 644 MiB). Источник: [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) и [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse). В собранных годовых файлах оставлены только записи со статусом `PUBLISHED`; `REJECTED` отбрасываются. Год игры — год из CVE-ID. Дата `published` сохраняется отдельно как `datePublished`; для старых backfilled записей она может относиться к более позднему календарному году — это не ошибка и не меняет год CVE-ID.

Если для записи CVE List V5 опубликована CVSS metric в CNA container, берётся первая по приоритету версия CVSS 4.0 → 3.1 → 3.0 → 2.0; сохраняются score, metric version, severity и CNA `shortName`. Если метрики нет — `cvss: null`; score не выводится из описания. Поэтому источник оценок здесь — именованный CVE Numbering Authority (CNA) внутри официальной записи, не NVD. Это не обещает полноту NVD scores; отсутствие оценки показано отдельно. Метрики не прошли независимое пересчитывание.

Годовой JSON содержит компактные поля, metadata источника/среза и признак `incompleteYear`. `assets/cve/index.json` даёт количество опубликованных записей, scored/unscored, CVSS bands, количество CVSS ≥9.5, формулу волны и SHA-256 каждого JSON.

Формула темпа из Patchkite v3 сохранена: `N(y) = max(1, round-half-up(24 × C(y) / C(2022)))`, где `C(y)` — опубликованные `PUBLISHED` записи в этом же зафиксированном V5 snapshot с годом из ID. `C(2022)=26 469` — фактический baseline из asset, а не прежнее число 25 059 из CVE.org annual published-totals таблицы: у таблицы CVE.org другой знаменатель/годовой cut (год публикации), поэтому её значения нельзя честно смешивать с CVE-ID годовыми assets. Волна равномерно раскладывает N появлений по 60 секундам; среднее `N/60`. Это игровая выборка, не реальная поминутная частота публикаций.

Полный release архив 5 GiB распакованного сырья не входит в проект/ZIP. Чтобы пересобрать данные:

```sh
mkdir -p data/raw
curl -L --fail -o data/raw/cvelist-v5.zip \
  'https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-11-27_1200Z/2026-11-27_all_CVEs_at_midnight.zip.zip'
unzip data/raw/cvelist-v5.zip -d data/raw
unzip data/raw/cves.zip -d data/raw/unpacked
python3 -m tools.build_assets \
  --input data/raw/unpacked/cves \
  --output assets/cve \
  --snapshot-date 2026-11-27 \
  --source-tag cve_2026-11-27_1200Z
```

Обновление — выбрать новый immutable CVE List V5 release tag и его baseline archive; затем повторить pipeline с новым tag и cutoff date. Не собирать из плавающей `main` и не смешивать разные snapshots. Скрипт останавливается на некорректном ID/дате/score, проверяет дубликаты и год ID, записывает стабильную сортировку и checksum. `index.json` отмечает год snapshot как неполный; 2026 на срезе 27 ноября 2026 неполон и в приложении помечен `*`.

## Архив проекта

Собрать переносимый ZIP с приложением, годовыми assets, parser и тестами (без исходного 644 MiB CVE snapshot, node_modules и временных файлов):

```sh
python3 -m tools.package_archive --root . --output dist/patchkite-stage1.zip
unzip -l dist/patchkite-stage1.zip
```

Распакуйте архив в отдельный каталог и запустите из него команду локального сервера выше. Исходный snapshot можно получить командами из раздела «Данные и воспроизводимая сборка».

## Проверки

```sh
python3 -m unittest discover -s tests -v
node --test tests/rules.test.mjs
node --check src/app.mjs
node --check src/rules.mjs

# optional real-browser desktop/mobile smoke test
npm install
npx playwright install chromium
python3 -m http.server 8765 --bind 127.0.0.1
# in another terminal, with the server running:
npm run test:browser
```

`tests/test_assets.py` перебирает все годовые assets и проверяет JSON, ID, уникальность/сортировку, год, ISO дату, score range, coverage, hash index и отсутствие внешних runtime URL в клиенте. Браузерный smoke прогон в Chromium также проверил RU→EN, старт, таймер, смену года, desktop правую колонку, мобильную раскладку без перекрытия и только локальные HTTP-запросы; ошибок браузера не было.

## Срез: фактическое число публикаций и волны

Числа считаются из собранных assets, а не задаются вручную. Категории среди CVSS-scored: Critical ≥9.0, High ≥7.0, Medium ≥4.0, Low <4.0. `supercritical95Plus` — точное количество оценок ≥9.5; это число реестра, а не количество пикселей в конкретной минутной выборке.

| Год | CVE records | С оценкой | Без оценки | Critical | High | Medium | Low | CVSS ≥9.5 | Событий / мин | Срез |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---|
| 2022 | 26 469 | 11 830 | 14 639 | 956 | 4 808 | 5 269 | 797 | 652 | 24 | полный по V5 baseline snapshot |
| 2023 | 30 677 | 18 894 | 11 783 | 1 527 | 6 745 | 9 406 | 1 216 | 1 117 | 28 | полный по snapshot |
| 2024 | 38 516 | 27 315 | 11 201 | 2 195 | 9 601 | 14 341 | 1 178 | 1 444 | 35 | полный по snapshot |
| 2025 | 43 746 | 35 226 | 8 520 | 2 632 | 12 308 | 18 772 | 1 514 | 1 434 | 40 | полный по snapshot |
| 2026 | 97 093 | 77 131 | 19 962 | 8 216 | 32 920 | 32 787 | 3 208 | 4 046 | 88 | **неполный**, cutoff 27 Nov |

Игра выбирает CVE по группам CVSS-band + отдельная группа `unscored` методом largest remainder, затем перемешивает стабильным seed=год. Это удерживает пропорции scored CVEs с точностью округления при малом N; null остаётся null. Данные каждого года доступны в `assets/cve/<year>.json`.
