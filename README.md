# NetScope

Модуль анализа сетевого трафика для оценки производительности и обнаружения угроз в микросервисной архитектуре (дипломный проект, AITU).

Модуль работает **без изменения кода сервисов и без sidecar-прокси**: он пассивно читает трафик (с интерфейса узла или из PCAP), собирает его в TCP-потоки, восстанавливает вызовы между сервисами (HTTP/1.1, HTTP/2 и gRPC) и параллельно решает две задачи:

* **Производительность.** Для каждого ребра графа сервисов (`orders → payments`) считает p50/p95/p99 задержки, RPS и долю ошибок (HTTP 5xx и серверные коды gRPC: INTERNAL, UNAVAILABLE, DEADLINE_EXCEEDED…). Деградацию ищет относительно базовой линии и подсказывает вероятный источник.
* **Безопасность.** Гибридное обнаружение. Правила ловят сканирование портов, SYN-флуд, подбор пароля и нарушение графа взаимодействий (lateral movement). ML-модель, обученная только на нормальном трафике, находит аномальные потоки.

## Быстрый старт (для нового участника)

Нужен **Python 3.11** (3.10+ тоже подойдёт). Всё ниже — из корня репозитория.

```bash
git clone https://github.com/permsdenied/diploma-project.git
cd diploma-project
python -m venv .venv
.venv\Scripts\activate            # Windows
# source .venv/bin/activate        # Linux / macOS
pip install -r requirements.txt

pytest -q                           # 44 быстрых теста, ~1 мин — проверка, что всё установилось
python -m netscope demo --pcap 20000   # главный эксперимент, ~20 с: алерты в консоли,
                                       # отчёт results/report.md, графики results/figures/,
                                       # и запись трафика results/sample.pcap
```

Живые тесты на реальном трафике (`pytest -m live -s`) захватывают пакеты с loopback-интерфейса.
Для них нужен **Npcap** на Windows (https://npcap.com, при установке отметить
«Support loopback traffic») или запуск от root на Linux. Без захвата эти тесты просто пропускаются.

**С чего начать разбираться:**

1. [docs/handoff.md](docs/handoff.md) — полное описание проекта: задача, методология, результаты,
   ограничения, ответы на вопросы комиссии. Начинать с него.
2. [docs/doklad.md](docs/doklad.md) — текст доклада к предзащите 1.
3. Код — по пути пакета: [capture.py](netscope/capture.py) → [flows.py](netscope/flows.py) и
   [l7.py](netscope/l7.py) → [pipeline.py](netscope/pipeline.py) → [perf.py](netscope/perf.py),
   [detect/](netscope/detect/) → [exporter.py](netscope/exporter.py). Эксперименты — [evaluate.py](netscope/evaluate.py).
4. [results/](results/) — уже посчитанные результаты (метрики, сравнение моделей, загрязнение нормы, графики).

## Архитектура

```
 Источники              Конвейер                                       Выход
┌──────────────┐  ┌───────────────────────────────────────────────┐  ┌──────────────────┐
│ live (Scapy/ │  │ PacketRecord ─► детекторы L3/L4 (скан, SYN)   │  │ REST API /api/*  │
│ libpcap)     ├─►│      │                                        ├─►│ Prometheus       │
│ PCAP-файл    │  │      ▼                                        │  │ /metrics → Grafana│
│ симулятор    │  │ FlowAggregator ─► признаки потока ─► ML       │  │ отчёт, алерты     │
└──────────────┘  │      │ (19 признаков)       (Autoencoder)     │  └──────────────────┘
                  │      ▼                                        │
                  │ HTTP-парсер ─► PerformanceAnalyzer (p95, 5xx) │
                  │            └─► BruteForce, ServiceGraph/Policy│
                  └───────────────────────────────────────────────┘
```

| Файл | Назначение |
|---|---|
| [netscope/capture.py](netscope/capture.py) | живой захват (Scapy), чтение и запись PCAP |
| [netscope/flows.py](netscope/flows.py) | сборка двунаправленных потоков, разбор HTTP/1.1, 19 признаков (CICFlowMeter + L7) |
| [netscope/l7.py](netscope/l7.py) | сборка TCP по sequence, разбор HTTP/2 (кадры, HPACK, потоки) и gRPC (метод, `grpc-status` из трейлеров) |
| [netscope/perf.py](netscope/perf.py) | метрики задержки по рёбрам, базовая линия, деградация, подсказка о первопричине |
| [netscope/detect/rules.py](netscope/detect/rules.py) | PortScan, SynFlood, BruteForce, Policy (lateral movement) |
| [netscope/detect/anomaly.py](netscope/detect/anomaly.py) | Autoencoder / OCSVM / LOF / IsolationForest |
| [netscope/service_map.py](netscope/service_map.py) | IP → сервис, граф взаимодействий |
| [netscope/pipeline.py](netscope/pipeline.py) | оркестрация: обучение на базовой линии, затем обнаружение |
| [netscope/exporter.py](netscope/exporter.py) | Prometheus-метрики и REST API (FastAPI) |
| [netscope/simulator.py](netscope/simulator.py) | генератор размеченного трафика интернет-магазина с атаками |
| [netscope/evaluate.py](netscope/evaluate.py) | метрики качества, графики, сравнение моделей |
| [testbed/](testbed/) | стенд в docker-compose: 6 микросервисов, агент, Prometheus, Grafana; `testbed/grpc_service` — gRPC-версия магазина |

## Запуск

```bash
python -m venv .venv && .venv\Scripts\activate      # Linux: source .venv/bin/activate
pip install -r requirements.txt

python -m netscope demo --pcap 20000   # эксперимент: отчёт results/report.md и графики results/figures
python -m netscope compare             # сравнение 4 ML-алгоритмов на 3 сидах
python -m netscope contamination       # атаки во время обучения: с защитой и без (results/contamination.json)
python -m netscope pcap results/sample.pcap --services configs/services.sim.json --learning 5
python -m netscope live --iface eth0 --services configs/services.testbed.json   # нужен root/Npcap
pytest -q            # 44 быстрых теста (модульные, HTTP/2-разбор, загрязнение нормы, интеграционные), ~40 с
pytest -m live -s    # сквозные тесты на реальном трафике с живым захватом loopback (нужен Npcap/libpcap):
                     #   HTTP/1.1 — сервисы FastAPI на 127.0.1.x; gRPC — сервисы grpclib на 127.0.2.x
                     #   и внешний клиент grpcio; ~3 мин
```

Стенд (нужен запущенный Docker): `cd testbed && docker compose up -d --build`. Команды нагрузки и атак описаны в шапке [testbed/docker-compose.yml](testbed/docker-compose.yml).

## Текущие результаты (симулированный трафик)

300 с трафика: 120 с базовой линии, затем 5 инцидентов (сканирование портов, подбор пароля, SYN-флуд, деградация payments ×10, lateral movement). Полные цифры — в `results/report.md` и `results/metrics.json`.

Ограничения: данные синтетические. Проверка на CIC-IDS2017 / UNSW-NB15 и на живом стенде запланирована на следующий этап.

## Защита от загрязнения нормы

Модуль учится на первых 120 с трафика. Если в это время уже идёт атака или сбой, без защиты они
становятся «нормой». Включённая по умолчанию защита (`Pipeline(robust_baseline=True)`):

* правила работают с первой секунды; их срабатывания во время обучения исключают источник атаки
  и атакованный сервис (на время атаки) из обучения ML и из графа, оператор получает алерт
  `baseline_contaminated`;
* норма задержки — медиана и MAD вместо среднего и σ;
* связь в графе становится нормой, только если её видели ≥ 10% периода обучения;
  короткий эпизод остаётся «неподтверждённым» и при повторе даёт алерт;
* ML-модель обучается повторно без 2% самых аномальных примеров.

Эксперимент (`python -m netscope contamination`, 3 сида; после обучения повторяются все 5 инцидентов):

| Атаки во время обучения | Доля атак в обучении | F1 ML без защиты → с защитой | Порог задержки, мс | Повтор lateral movement найден графом |
|---|---|---|---|---|
| L0 — нет | 0% | 0,981 → 0,982 | 134 → 133 | 3/3 → 3/3 |
| L1 — подбор пароля + lateral | 1,3% | 0,978 → 0,978 | 134 → 133 | 0/3 → 3/3 |
| L2 — + сканирование | 7,9% | 0,943 → 0,979 | 134 → 133 | 0/3 → 3/3 |
| L3 — + SYN-флуд и сбой payments | 53,6% | 0,004 → 0,985 | 751 → 135 | 0/3 → 3/3 |

Ограничение: атаку, которую не видят правила и которая длится дольше 10% периода обучения
(медленная «тихая» компрометация), защита не отличит от нормы — для этого нужен заведомо
чистый период обучения или подтверждение графа оператором.

## Область применимости

Внутри кластера сервисы обычно общаются открытым HTTP/1.1 или gRPC (HTTP/2 без TLS): TLS завершается на входном шлюзе.
Такой трафик NetScope разбирает полностью, включая мультиплексированные gRPC-вызовы в долгоживущих соединениях.
Если в кластере включён mTLS сервисной сетки (Istio, Linkerd), содержимое вызовов недоступно: остаются уровни L3/L4
(граф, сканирование, SYN-флуд, признаки потоков). Режим метаданных TLS (SNI, JA3/JA4) запланирован.
Если захват начался посреди HTTP/2-соединения, HPACK-таблица неизвестна: тайминги вызовов видны, а метод и статус нет
(«late join»).
