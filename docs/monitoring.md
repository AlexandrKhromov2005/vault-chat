# Наблюдаемость одного VPS

Prometheus собирает метрики Auth, Chat, Media, Gateway и Calls, Grafana показывает
дашборд, Alertmanager маршрутизирует алерты. Node exporter читает метрики
хоста, blackbox exporter проверяет HTTPS/readiness, S3 и TCP БД/Redis.
При включённом opt-in push overlay Prometheus также собирает агрегаты NATS
(connections, in/out msgs, memory, JetStream totals) через приватный
`nats-metrics:7777` и закреплённый `nats-exporter` sidecar; без push overlay
этот job через DNS SD не имеет targets и панели/алерты NATS молчат.
Это диагностика одного VPS: полную потерю VPS или самого Prometheus должен
обнаруживать внешний монитор на другой машине/у провайдера.

## Установка

Сначала развернуть приложение по [инструкции VPS](deployment.md) и обновить
все образы до версии с метриками. Затем от root:

```sh
cd /opt/vault-chat
scripts/vps.sh monitoring install
scripts/vps.sh monitoring status
```

Команда создаёт `.env.monitoring` с private ports, отдельный случайный пароль
Grafana, runtime configs, systemd units и textfile timer. Повторная установка
сохраняет пароль. Prometheus/Alertmanager configs проверяются до запуска.
Мониторинг автоматически следует за systemd lifecycle приложения.

В образе Grafana 13.2 Prometheus поставляется как подписанный standalone-плагин.
Автоматическую установку и обновление плагинов отключаем: иначе попытка
обновления на read-only rootfs может снять регистрацию плагина (панели
покажут No data даже при здоровом Prometheus). Для приёмки нужно проверить
не только /api/health, но и запрос через источник данных Grafana.

UI и метрики не публикуются в интернет. Prometheus, Alertmanager, Grafana,
node exporter и blackbox слушают host loopback. Каждый сервис имеет отдельную
`internal`-сеть метрик `/29` с одним фиксированным адресом; Prometheus читает
эти адреса с хоста без публикации портов. Blackbox проверяет фиксированные
адреса зависимостей с хоста и не подключается к их Docker-сетям. Docker socket
в контейнеры не передаётся. Node exporter получает readonly host rootfs/proc/sys
и host PID/network, чтобы показывать ресурсы VPS, а не своего контейнера.

### Сеть `events` и миграция существующего VPS

В сети `events` шесть контейнеров (Redis, Auth, Chat, Calls и две реплики
Gateway). Docker дополнительно резервирует адрес шлюза, поэтому `/29` даёт
только пять адресов контейнерам. Overlay использует `172.31.240.96/28` с Redis
`172.31.240.98`; остальные сети метрик и данных остаются `/29`. Логический
ключ Compose `events` общий для всех сервисов, а monitoring overlay задаёт
физическое имя `<COMPOSE_PROJECT_NAME>_events-v2` (для стандартного проекта
`vault-chat_events-v2`). Compose вычисляет его из выбранного проекта, включая
явный `-p`, поэтому независимые проекты не делят одну сеть. Без monitoring
overlay базовая сеть `events` не переименовывается, а прежняя
`vault-chat_events` может остаться; удалять её не нужно.

`config.py` проверяет вместимость сети и пересечения до запуска Compose. Если
в существующем `.env.monitoring` записана ровно прежняя пара умолчаний
`EVENTS_SUBNET=172.31.240.56/29` и `REDIS_IPV4_ADDRESS=172.31.240.58`, render
явно и атомарно заменяет её на `/28` и `.98`, сохраняя остальные настройки.
Пользовательские значения не перезаписываются: менее `/28` или пересечение с
существующей Docker-сетью отклоняются до изменения файла и `compose up`.

Безопасное обновление уже установленного VPS с мониторингом (без удаления
сети, контейнеров и volume):

```sh
cd /opt/vault-chat
scripts/vps.sh backup
# Перейти checkout на исправленный релиз и доставить образы TAG.
scripts/vps.sh update TAG
scripts/vps.sh monitoring install
scripts/vps.sh status
```

`update` проверяет сети до backup, затем после backup обновляет
`.env.monitoring` и runtime-конфиги до `compose up`, поэтому Compose и
Prometheus получают одну и ту же сеть и адрес Redis. `monitoring install`
пересоздаёт мониторинг с новым target. `backup` сохраняет `.env.monitoring` и
`deployments/monitoring/app.yml` вместе; `restore` их не переписывает и требует
checkout того же релиза. Если `EVENTS_SUBNET`/`REDIS_IPV4_ADDRESS`
в `.env.monitoring` заданы вручную, автоматическая миграция их не меняет:
нужно заранее выбрать свободную не пересекающуюся `/28` в `172.31.240.0/20`
и указать оба значения, иначе команда остановится с ошибкой. Старую сеть
`vault-chat_events` и старые контейнеры удалять вручную не требуется. При уже
выполненном неудачном upgrade тем же тегом повторный `update TAG` с
исправленным checkout также завершает миграцию и не удаляет данные.

## Открыть дашборд

На своём компьютере:

```sh
ssh -L 13000:127.0.0.1:3000 -L 19090:127.0.0.1:9090 -L 19093:127.0.0.1:9093 root@YOUR_PUBLIC_IPV4
```

Открыть `http://localhost:13000/`, пользователь `admin`. Первоначальный пароль прочитать
в своём SSH-терминале командой ниже (если изменён в UI, использовать новый); не отправлять его в общий чат:

```sh
cat /opt/vault-chat/secrets/grafana_admin_password
```

Дашборд **Vault Chat overview** устанавливается автоматически: QPS и ошибки
API/RPC, p95 latency, WebSocket slots, заполнение очереди, потери публикаций,
RSS приложений, CPU, Load Average 15, RAM/root disk, возраст backup и срок обслуживаемого TLS.
Обычно нужны два scrape (около 30 секунд), чтобы появились rate-графики.
Первые пять минут история неполная. Prometheus доступен на localhost:19090,
Alertmanager — localhost:19093 через тот же туннель.

`node_load15` — сырой gauge Node exporter без `rate()` и без перевода в проценты:
среднее за 15 минут число задач в состоянии runnable плюс uninterruptible sleep,
поэтому ожидание I/O тоже учитывается. Это не загрузка CPU в процентах. Для
ориентира сравните значение с числом логических CPU хоста: превышение — повод
проверить нагрузку, но не гарантия насыщения CPU; значение ниже числа CPU также
не исключает узкое место.

## Метрики приложения

`AUTH_METRICS_ADDR`, `CHAT_METRICS_ADDR`, `MEDIA_METRICS_ADDR`,
`GATEWAY_METRICS_ADDR` и `CALLS_METRICS_ADDR` включают отдельные HTTP listeners
(Calls использует порт 50056). Для Go-сервисов без переменной
listener не запускается. Compose overlay привязывает каждый listener к
фиксированному адресу собственной `internal`-сети; адреса и подсети хранятся
в `.env.monitoring`, а пересечения с существующими Docker networks отклоняются
до запуска. Публичные `/metrics` и `/debug/pprof` в Gateway не добавляются.

HTTP labels: фиксированный kind, ограниченный method и status. URI/query,
пользователь, комната, токены и содержимое сообщений не используются как labels.
RPC labels содержат зарегистрированный unary method и status code. Health RPC
исключены из RPC-графиков/ошибок; latency WebSocket lifetime не смешивается
с HTTP latency. Gauge WebSocket считает занятые слоты, включая ожидающие auth.

`vault_event_queue_pending/capacity` измеряет очередь committed changes.
Counters `vault_events_dropped_total`, `vault_events_publish_failures_total`,
`vault_events_encoding_failures_total` различают overflow/shutdown, отказ
Redis pipeline и невалидное событие. Redis failure может означать частичную
доставку: успешный Publish не гарантирует получение каждым клиентом.
Гарантии Pub/Sub и восстановление через catch-up не меняются.

Calls экспортирует active/capacity, drain, собственную Redis queue, RPC duration
и результаты/latency Auth/Chat dependencies. Алерты проверяют заполнение
admission и очереди, p99 >500 мс и сбои зависимостей. Подробности и drain —
в [runbook Calls](calls/operations.md).

## Алерты и уведомления

Правила находятся в `deployments/monitoring/alerts.yml`:

- Недоступные метрики и scrape probe-jobs: 2 минуты; отдельный алерт на
  отсутствие `probe_success` каждого ожидаемого target 5 минут.
- API 5xx >10% при ≥5 запросах/5m; неожиданные RPC-ошибки >10%.
- Потери real-time событий и очередь >80%.
- RAM <10%, root disk <15%, CPU >90% длительное время.
- Нет успешного backup 26 часов, failed scheduled backup, устаревший textfile.
- Обслуживаемый сертификат истекает <24 часов или certbot job завершился ошибкой.
- Alertmanager не смог доставить уведомление.
- Только в k3s (`k3s_workloads.py`, не в общих Compose-правилах): сбой или
  отсутствие `haproxy_scrape_success`, устаревший >180 с или отсутствующий
  `haproxy_scrape_timestamp_seconds`, а также все слоты Gateway недоступны
  (`sum(haproxy_server_status{proxy="gateways",state="UP"}) == 0` при успешном
  scrape), все с `for: 2m` и разными labels.  При этом используются точные
  native-метрики `haproxy_backend_current_sessions`,
  `haproxy_backend_connection_errors_total` и `haproxy_server_status`.
  В Grafana на дашборде «Сервисы и API» есть три панели этих native-метрик
  (`job="node"`): текущие сессии, число слотов UP и скорость ошибок
  соединений.  В Compose native-метрики HAProxy не собираются, поэтому панели
  могут показывать «No data»; это не означает нулевую нагрузку.
- Только в k3s и только при opt-in push overlay: `NATSMetricsUnavailable`
  (`up{job="nats"} == 0`) и `NATSHealthUnhealthy`
  (`up{job="nats"} == 1 unless on(instance) (gnatsd_healthz_js_enabled_only_status_value{job="nats",value="ok"} == 1)`),
  оба `for: 2m`.  Отсутствие положительной health-серии при `up == 1` тоже
  поднимает алерт.  NATS собирается по DNS SD, поэтому без push overlay targets
  нет, серии `up{job="nats"}` нет и оба алерта не срабатывают ложно из-за
  отсутствия push.  На дашборде «Сервисы и API» для NATS есть четыре
  aggregate-панели (`job="nats"`): соединения, скорость входящих/исходящих
  сообщений, память и общие счётчики JetStream messages/consumers.  Без push
  overlay они могут показывать «No data»; это не нулевая нагрузка.  Сбор
  ограничен точным allowlist серверных семейств метрик, а метки — только
  `__name__`, `job`, `instance`, `service`, `value` (без имён пользователей,
  потоков или consumers).
- Только в k3s: `MinIOMetricsUnavailable` (`for: 2m`) срабатывает, если
  target `job="minio"` недоступен, отсутствует `up{job="minio"}` или
  `minio_cluster_health_status{job="minio"}` не равен 1. Prometheus собирает
  нативный `/minio/v2/metrics/cluster` на существующем `minio:9000` с
  отдельным bearer JWT из Secret `vault-minio-metrics-token` (ключ `token`,
  projected-каталог `/run/secrets/minio-metrics`, только в Prometheus
  read-only). Root и application S3 credentials в monitoring не передаются.
  Allowlist содержит только серверные агрегаты
  `minio_cluster_capacity_usable_free_bytes`,
  `minio_cluster_capacity_usable_total_bytes`,
  `minio_cluster_drive_online_total`, `minio_cluster_drive_offline_total`,
  `minio_cluster_health_status`, `minio_cluster_nodes_online_total`,
  `minio_cluster_nodes_offline_total`; per-bucket/object/path метрики и
  нестабильные метки отбрасываются. На дашборде «Сервисы и API» есть три
  aggregate-панели MinIO: ёмкость, диски/узлы и здоровье кластера. В Compose
  эти панели могут показывать «No data»; это не нулевое значение. Токен
  обновляется `vault-operations.timer` не чаще раза в UTC-сутки через
  атомарный private marker в `/run`; при ошибке marker не сдвигается и
  повтор происходит на следующей минуте. Grafana/Telegram не затрагиваются.

По умолчанию уведомления доставляются в локальный receiver и systemd journal:

```sh
journalctl -u vault-alert-journal.service -f
```

Receiver слушает только loopback и сохраняет только status, alertname,
severity, service/job/instance и summary. Уведомления о восстановлении включены.
Это не внешняя доставка: пока не настроен получатель, Telegram/email не приходят.

Для Telegram создать через root-терминал файлы
`secrets/monitoring/telegram_token` и `secrets/monitoring/telegram_chat_id`
(числовой chat ID); токен не включать в команды shell history или Git.
После этого повторить `scripts/vps.sh monitoring install` и отправить тестовый
алерт. Нужны оба файла; частичная настройка отклоняется. Alertmanager читает
токен через `bot_token_file`. Доставка в Telegram появляется только после
явной настройки получателя. SMTP/email в этот блок не входит.

Тест локального notification pipeline без остановки рабочего сервиса:

```sh
python3 - <<'PY'
import datetime, json, urllib.request
now = datetime.datetime.now(datetime.timezone.utc)
alert = {'labels': {'alertname': 'MonitoringPipelineCheck', 'severity': 'info'},
         'annotations': {'summary': 'Controlled monitoring delivery check'},
         'startsAt': now.isoformat(), 'endsAt': (now + datetime.timedelta(minutes=1)).isoformat()}
request = urllib.request.Request('http://127.0.0.1:9093/api/v2/alerts',
    data=json.dumps([alert]).encode(), headers={'Content-Type': 'application/json'})
with urllib.request.urlopen(request) as response:
    print(response.status)
PY
```

Через group_wait (10s) журнал должен содержать `firing`, затем `resolved`.
Если Telegram уже настроен, тест придёт также в выбранный чат.
Для реального service-down теста остановить контейнер отдельного тестового
стека и дождаться алерта; не отключать рабочий Auth ради проверки.

## Эксплуатация и границы

`vault-operations.timer` раз в минуту атомарно обновляет textfile signals.
Проверяется COMPLETE формата 1 или 2; незавершённые backup игнорируются.
БД/S3 TCP probe доказывает доступность сокета, а не успешность любого SQL
или бизнес-операции. `/ready` и API/RPC errors дополняют эту проверку.

Метрики хранятся 3 дня, retention size 512 MB; это не жёсткий лимит размера
всего каталога TSDB. Для контейнеров заданы memory limits и ротация логов.
На VPS 4 ГБ оставлять запас для Argon2/БД и следить за реальной RAM.

Backup приложения сохраняет `.env.monitoring`, secrets и metrics overlay.
История Prometheus, Grafana DB и silences Alertmanager не входят в application
backup; дашборд и datasource восстанавливаются из Git, затем повторяется
monitoring install. Внешнее копирование данных приложения остаётся отдельной задачей.
После изменения портов/получателя или обновления monitoring overlay повторять
install; secret files не коммитить.

Проверки: `xmake monitoring` (private exposure + promtool fixtures),
`xmake deployment` (ops/privacy/secrets), `xmake ci` (весь проект).
Изолированная приёмка `PYTHONDONTWRITEBYTECODE=1 python3 tests/ops/monitoring_acceptance.py`
дополнительно проверяет host access, отсутствие egress и межсетевого доступа,
все targets/probes и failure alerts на одноразовых Docker resources.

## Тематические дашборды

В Grafana, кроме общего обзора, доступны три дашборда в папке Vault Chat:

- `/d/vault-chat-services` — запросы, ошибки, задержки, RSS, GC, goroutines,
  native HAProxy, NATS aggregate-панели (NATS только при opt-in push),
  PostgreSQL и MinIO aggregate-панели (MinIO только в K3s).
- `/d/vault-chat-realtime` — WebSocket, очередь, успешные публикации и ошибки Redis.
- `/d/vault-chat-operations` — CPU/RAM/диск, сеть, backup, TLS и активные алерты.

В Prometheus открыть `/consoles/index.html` (через туннель —
`http://localhost:19090/consoles/index.html`). Там те же тематические страницы
с графиками за 15 минут, час или 6 часов и ссылкой на каждый PromQL-запрос.
Обновление раз в 30 секунд; rate использует окно 5 минут. Пустые данные
показаны отдельно от нулевого значения. Приложения показывают только уже
экспортируемые метрики; число пользователей и сообщений в БД не измеряется.
Consoles и JS/CSS поставляются из этого репозитория без сторонних библиотек.
В Prometheus 3 они подключаются явно через `web.console.templates` и
`web.user-assets`; доступ остаётся только через loopback/SSH.

Внутренние сертификаты: `vault_rpc_mtls_enabled`,
`vault_rpc_certificate_not_after_timestamp_seconds`, алерт за 14 дней.
Ротация описана в [mTLS](mtls.md).

### Native PostgreSQL metrics in K3s

The four private `*-postgres-metrics` Services on port 9187 feed per-domain
PostgreSQL connection and transaction-rate panels in Services. A dedicated
monitoring-only role and separate generated Secret per database prevent reuse
of application credentials. Prometheus stores only explicitly allowed
aggregate and health series; the existing TCP probes are retained. See
[monitoring-k3s-workloads.md](monitoring-k3s-workloads.md#postgresql-native-metrics-k3s).

### Native MinIO metrics in K3s

Prometheus scrapes MinIO's native `/minio/v2/metrics/cluster` endpoint on the
existing private `minio:9000` Service using a dedicated bearer JWT, so no new
Ingress/egress or port is introduced. Root and application S3 credentials are
never mounted into monitoring. The runtime builds the separate
`vault-minio-metrics-token` Secret in `vault-chat-monitoring` from the
dedicated credentials in `.env.vps` and Prometheus mounts only its projected
directory `/run/secrets/minio-metrics` read-only (without `subPath`). The
operations timer refreshes the token at most once per UTC day using an atomic
private `/run` marker; failures leave the marker unchanged for the next minute.
Only server-aggregate metric families are retained, and the K3s-only
`MinIOMetricsUnavailable` alert and Services dashboard panels summarize
capacity, drives/nodes and health. See
[monitoring-k3s-workloads.md](monitoring-k3s-workloads.md#minio-native-metrics-k3s).
