# Эксплуатация Calls

Документ описывает Erlang/OTP control plane из [ADR 0005](../adr/0005-call-control.md).
Локальные и production-like Docker проверки не означают, что обновление уже
развёрнуто на VPS. Для rollout нужны два оператора: один выполняет команды,
второй проверяет состояние, алерты и возможность rollback.

## Запуск и конфигурация

Образ собирается отдельно из pinned `Dockerfile.calls`; общий релизный тег
собирает Calls вместе с остальными сервисами:

```sh
scripts/vps.sh build IMAGE_TAG
scripts/vps.sh update IMAGE_TAG
```

Calls получает собственные PostgreSQL, Redis events, mTLS leaf и TURN secret.
`CALLS_PRODUCTION=true` запрещает prototype-адаптеры. `RPC_TLS_MODE=mtls` и
`RPC_TLS_DIR` обязательны на VPS. `CALLS_TURN_URIS` содержит только адреса
собственного coturn; секрет монтируется через `CALLS_TURN_SECRET_FILE` и не
появляется в логах. Coturn получает `external-ip=PUBLIC/PRIVATE`. По умолчанию
`TURN_PRIVATE_IP` совпадает с `PUBLIC_IP`; если NAT отображает публичный адрес в
другой внутренний, задайте внутренний явно. Нельзя оставлять private side
неопределённым: coturn может превратить peer address в `0.0.0.0` и отклонить
CREATE_PERMISSION. `tests/ops/test_turn.py` проверяет эту генерацию.
Backup/restore включает `calls.dump`; старые архивы без
него восстанавливаются как pre-Calls состояние с пустой Calls БД.

### Опциональный TURN/TLS (K3s, по умолчанию выключен)

`deployments/turnserver-entrypoint.sh` поддерживает узкий opt-in
`TURN_TLS_ENABLED=true`. По умолчанию он выключен: coturn слушает прежний clear
TURN `3478/udp+tcp` и явно получает `no-tls` и `no-dtls`. При `true` entrypoint
требует непустые читаемые файлы по фиксированным путям
`/run/secrets/turn_tls/tls.crt` и `/run/secrets/turn_tls/tls.key`, добавляет
`tls-listening-port=5349`, `cert=...`, `pkey=...` и `no-dtls`, сохраняя
`3478`, HMAC-аутентификацию и `denied-peer-ip`. Некорректное значение
переключателя завершает запуск до `exec`; текст секрета не выводится.
Генерация конфигурации идёт с `umask 077`, потому что в ней есть
`static-auth-secret`. Pinned coturn 4.19.2 по умолчанию использует TLS >= 1.2;
устаревший `no-tlsv1_1` не задаётся.

В K3s профиль включается только явным `TURN_TLS_ENABLED=true` в `.env.vps`
владельца; отсутствие ключа или `false` оставляет его выключенным, а renderer
принимает строго `true`/`false`. При включении он подставляет
`@TURN_TLS_ENABLED@`, а `CALLS_TURN_URIS` получает
`turns:<PUBLIC_IP>:5349?transport=tcp`, сохраняя обычные `3478/udp+tcp`; при
выключенном профиле остаются только обычные адреса `3478`. Перед созданием
опционального Secret `turn-tls` helper проверяет текущий публичный сертификат
Certbot (`PUBLIC_IP` lineage в `secrets/tls`): срок не истёк, IP SAN точно
совпадает с `PUBLIC_IP`, приватный ключ соответствует сертификату. Secret
`turn-tls` с ключами `tls.crt`/`tls.key` копируется из существующего
`gateway-tls` только в namespace `vault-chat-edge`; приложениям дополнительный
Secret не передаётся, значения сертификата и ключа не логируются. Coturn
монтирует его необязательно (`optional: true`), поэтому выключенный Pod
запускается без него.

TURN/TLS шифрует только транспорт между клиентом и relay, а не медиа:
DTLS-SRTP защищает медиа-транспорт отдельно и сам по себе не даёт E2EE от
сервера (см. раздел ниже). Сертификат и приватный ключ принадлежат оператору,
не создаются entrypoint и не хранятся в репозитории; монтируйте их read-only с
доступом только для uid coturn и ротируйте парой с проверкой и перезапуском
coturn. Для этого IP-профиля используется существующий сертификат `PUBLIC_IP` с
точным IP SAN и доверенной клиенту цепочкой; сертификат без нужного IP SAN или
с чужим адресом не подходит. Продление TLS применяет оба Secret (`gateway-tls`
и, если включено, `turn-tls`) и перезапускает Gateway rolling, а coturn —
контролируемым restart; из-за стратегии `Recreate` активные звонки в этот
момент прерываются, это нужно учитывать при планировании.

Код не выполняет production rollout и не открывает firewall. Порт `5349/tcp`
остаётся закрытым, пока отдельная реальная проверка с openssl и coturn на
изолированном стенде не подтвердит TLS >= 1.2, проверку точного IP SAN и
цепочки, отказ при отсутствующем/пустом/нечитаемом сертификате или ключе,
отсутствие DTLS и случайного plaintext fallback у клиента. Только после неё
оператор явно настраивает `ufw allow 5349/tcp` (и firewall провайдера, если
применимо). Rollback отключает профиль, возвращает clear TURN/прежний образ и
закрывает порт (`ufw delete allow 5349/tcp`); проверка столкновений портов при
rollback в кластер и Compose включает `5349/tcp` даже при выключенном профиле и
выдаёт понятный отказ, если порт всё ещё занят. До этого `TURN_TLS_ENABLED`
остаётся выключенным.

## E2EE и неизвестные режимы комнат

Calls принимает только личные комнаты в режимах `PLAIN` и legacy
`UNSPECIFIED` (включая отсутствующее поле в ответе старого Chat). Создание
звонка и последующие команды/чтение проверяют полную карту `Room` от Chat:
`E2EE_V1`, неизвестные/будущие режимы и ошибка адаптера `unsupported`
отклоняются с `FAILED_PRECONDITION` (gRPC code 9), а некорректный/malformed
ответ dependency возвращает безопасную ошибку, но никогда не admission. Всё
это происходит до fingerprint, записи call/participants/command journal, событий
и выделения capacity. Серверная проверка не зависит от UI, поэтому raw/старый
клиент получает тот же отказ. Обычные звонки, legacy двухэлементный ответ Chat и
поведение Auth/membership/not_found/unavailable не меняются. DTLS-SRTP
по-прежнему не является E2EE от сервера; это ограничение первого среза, а не
production rollout.

Проверки перед включением:

```sh
sh scripts/check-deployment.sh
sh scripts/check-monitoring.sh
scripts/vps.sh mtls status
scripts/vps.sh status
```

## Метрики и алерты

При `CALLS_METRICS_ENABLED=true` Calls слушает только
`CALLS_METRICS_ADDR` (VPS: фиксированный адрес отдельной `internal`-сети
`metrics-calls`, порт 50056). Prometheus обращается с хоста; публичный порт не
открывается. Listener обрабатывает один запрос за раз, читает не более 2 КиБ и
завершает запрос не позже 1 с ожидания ввода; scrape не меняет состояние звонков.

Доступны active/capacity, drain, Redis queue/published/dropped, RPC counters и
histograms, Auth/Chat counters и latency. p50/p95/p99 вычисляются через
`histogram_quantile`. Labels не содержат пользователей, комнаты, SDP, candidates
или IP. JSON formatter подавляет тела OTP reports, чтобы состояние процесса со
сигналами не попало в stdout.

Алерты покрывают потерю scrape, capacity >90%, Redis queue >80%, dependency
failures, RPC p99 >500 мс и drain дольше двух минут. Проверка на учебном стеке:

```sh
python3 tests/ops/monitoring_acceptance.py
```

Сценарий поднимает disposable targets и Prometheus, проверяет изоляцию, probe и
failure alerts и удаляет только ресурсы своего project. Не запускать его на
production Docker.

## Drain и остановка

```sh
docker stop -t 15 vault-chat-calls-1
```

SIGTERM сразу переводит health в `NOT_SERVING`, закрывает admission gate и
отклоняет новые `create` с `503` (`capacity`/`unavailable`, Gateway добавляет
`Retry-After: 5`). Каждый gRPC и HTTP create берёт ограниченную monitored-аренду
до авторизации/записи в БД и освобождает её только после записи call,
создания процесса и cast события; после close новые аренды не выдаются.
Ожидание нулевых in-flight create, фактического active count в PostgreSQL,
отсутствия живых call children в supervisor и готовности recovery ограничено
общим дедлайном 9 с, оставляя до 6 с на acceptor/OTP shutdown внутри
15-секундного Docker budget. Активные звонки не завершаются принудительно ради
чистого receipt. Затем в остатке дедлайна events замораживает приём событий (freeze/barrier),
сливает уже принятую очередь и записывает компоненты `admission_*`,
`call_children*`, `recovery_*`, `producer_components_verified` и поля
`events_*`. Локальный приём каждого события синхронный и ограниченный (не
синхронная доставка в Redis); failed/timed-out/unavailable/rejected и потеря
очереди при перезапуске процесса events монотонно учитываются в `dropped`,
`admission_*` и `restart_lost`. Поздний приём после freeze, ошибка Redis,
перезапуск с потерей или незавершённая очередь дают fail-closed receipt.
`producer_quiescence_verified` остаётся `false`: при перезапуске VM теряются
in-memory счётчики и очередь, Redis Pub/Sub остаётся best effort, а неизвестные
publisher-процессы после барьера нельзя доказать глобально остановленными.
При ненулевом active Calls всё равно останавливается; строки и таймеры
восстанавливаются из PostgreSQL при следующем запуске, потерянные события
сверяются клиентами через REST. Установленный P2P media физически не
разрывается сервером — ограничение описано в ADR 0005.

## Recovery и rollback

При падении процесса одного звонка supervisor восстанавливает только его. После
падения VM или контейнера запустить тот же образ; recovery читает все
незавершённые строки и завершает просроченные. Redis потери не восстанавливаются
как Pub/Sub messages: клиенты обязаны сверить state и догрузить signals.

Для отката образа использовать предыдущий проверенный тег:

```sh
scripts/vps.sh update PREVIOUS_IMAGE_TAG
scripts/vps.sh status
```

`update` сначала делает backup. Схема Calls в этом изменении additive, но любой
rollback с несовместимой будущей миграцией запрещён без отдельно проверенного
restore. После rollback проверить create → accept → connected → signal → end,
`up{job="calls"} == 1`, отсутствие новых dependency/internal errors и свободную
capacity. Production configuration verified отмечается только после этих
проверок на самом VPS.

## Воспроизводимый live acceptance

На отдельном локальном stack задать `GATEWAY_URL` и `PROJECT`; сценарий создаёт
только синтетических пользователей и комнаты. При запуске на host с Docker он
также проверяет реальное TURN allocation:

```sh
node tests/ops/calls_live_acceptance.mjs
```

Внутри Node-контейнера передать `INVITE_ALICE`/`INVITE_BOB`, `SKIP_DOCKER=1` и,
если allocation проверяется отдельно, `SKIP_TURN=1`. Не направлять сценарий на
production: регистрация, logout и таймеры меняют состояние сервиса.
