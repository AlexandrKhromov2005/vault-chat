# VPS на Docker Compose (legacy)

> **Исторический документ и артефакт отката.** Docker Compose не является
> текущей production-версией Vault Chat. Текущая конфигурация — один VPS с
> одноузловым [k3s](cluster.md): авторитетное описание — [cluster.md](cluster.md),
> точка входа и маршруты миграции/восстановления — [deployment.md](deployment.md).
> Материал ниже сохранён для истории, существующих Compose-стендов, живого
> отката `scripts/vps.sh cluster rollback --lose-changes` (пока данные кластера
> не разошлись с моментом переноса) и восстановления старых копий. Прямой
> начальной установки production k3s с нуля пока нет (#374): текущий
> `scripts/vps.sh install` по-прежнему устанавливает и запускает Compose.

Здесь описан прежний запуск в Docker Compose. Работающий стек переносится в
одноузловой k3s по [cluster.md](cluster.md).

Поддерживается выделенный Ubuntu 24.04 с публичным IPv4. Для небольшой группы:
2 vCPU, 4 ГБ RAM, 40–60 ГБ SSD. Это один узел MVP: две реплики Gateway
переживают остановку одной из них, но не отказ самого узла.
Все команды администрирования выполняются от root. Аккаунты мессенджера
создаются через «Регистрация» в браузере; Linux-пользователи им не нужны.

## Что устанавливается

`deployments/docker-compose.vps.yml` запускает Auth, Chat, Media, Calls, две
реплики Gateway (`gateway`, `gateway-2`) за HAProxy, четыре PostgreSQL, Redis,
отдельный Redis кэша профилей и закрытое S3. Единственный опубликованный
Docker-порт — 443 у HAProxy ([балансировщик](gateway/load-balancer.md)). Coturn использует host network:
для звонков нужны входящие `3478/tcp+udp` и `50000–50099/udp`; installer
добавляет эти правила в UFW. Их также нужно разрешить в firewall провайдера.

Кэш профилей ([ADR 0004](adr/0004-public-profile-cache.md)) — контейнер
`profile-cache`: 16 МБ с вытеснением `allkeys-lru`, без записи на диск, лимит
32 МБ, свой пароль `PROFILE_CACHE_PASSWORD` и внутренняя сеть, к которой
подключены только реплики Gateway. Его вытеснение не затрагивает счётчики rate limiter в
общем Redis, а при его недоступности Gateway берёт профили из Auth. Удаляя
аккаунт вручную в БД, удалите и ключ `cache:profile:v1:<user_id>`; иначе профиль
виден не дольше 10 минут.
HAProxy работает на уровне TCP и передаёт TLS без расшифровки; TLS 1.3
завершает Gateway. IP клиента Gateway получает из заголовка PROXY protocol v2,
который принимает только от HAProxy ([proxy-protocol](gateway/proxy-protocol.md)).
Nginx на 80 обслуживает ACME и перенаправляет HTTP на HTTPS. Сертификат IP
выдаёт Let's Encrypt; домен не требуется. Certbot 5.8.0 проверяет обновление
каждые шесть часов и после продления перезапускает реплики Gateway по одной,
дожидаясь healthy, так что HAProxy всё время направляет клиентов на живую.

Каждый контейнер имеет лимит RAM, restart policy и ротацию логов 3 × 10 МБ.
Базы и Redis/S3 доступны только в Docker-сети; Redis защищён паролем.
Runtime приложения работает от UID 65532, оба Redis — от UID 999 с read-only
rootfs и сброшенными capabilities. Одноразовая `redis-permissions` без сети
исправляет владельца существующих данных перед запуском. Образы PostgreSQL/Redis
закреплены по digest; приложение использует общий неизменяемый тег образов.

Текущий MinIO — изолированное стендовое хранилище проекта. Для постоянной
эксплуатации заменить поддерживаемым S3. Внутренний gRPC требует [mTLS](mtls.md) по умолчанию,
который включается после обновления образов.
Регистрация доступна только по приглашению; при включённой [доставке почты](mail.md)
требуется подтверждение email. Firewall не заменяет защиту
провайдера от DDoS; публикация Docker-портов ограничивается самим Compose.

## Первый запуск

Использовать только выделенный сервер: installer настраивает Nginx и UFW.
Он откажется заменять чужие Nginx sites. Не копировать чужие JWT-ключи и
пароли разработки. Перед началом обновить ОС; при необходимости перезагрузить.

```sh
apt-get update
apt-get upgrade -y
apt-get install -y git docker.io docker-compose-v2 python3 openssl
systemctl enable --now docker
git clone https://github.com/AlexandrKhromov2005/vault-chat.git /opt/vault-chat
cd /opt/vault-chat
git checkout main
# Подставить IPv4 из панели провайдера:
scripts/vps.sh init YOUR_PUBLIC_IPV4 main
scripts/vps.sh build main
scripts/vps.sh install
scripts/vps.sh status
```

Эти команды используют текущий защищённый `main`; пользователи релиза должны
следовать инструкциям из своего тега.

`init` создаёт `.env.vps` с mode 600 и отдельными случайными паролями, а также
JWT-ключи. Повторный вызов сохраняет значения; другой тег меняется через
`update`. Открыть `https://YOUR_PUBLIC_IPV4/`; `/ready` должен подтвердить
Auth, Chat, Media и Calls. Для ACME нужны входящие TCP 80/443 и исходящий HTTPS;
настроить также firewall в панели провайдера. SSH остаётся на 22.
Installer не меняет пользователей Linux, SSH-ключи и пароль root.

Сборка выполняется последовательно и требует дополнительной памяти/диска.
Предпочтительно собирать на рабочей машине из того же тега, затем передать
образы через `docker save | gzip`, `scp` и `docker load`. Для закрытого
registry потребуется отдельная настройка. Если локальная сборочная сеть
не видит прокси, можно задать `VAULT_BUILD_NETWORK=host`.
Команда build откажется перезаписать существующий тег.

## Обновление

Прочитать changelog и ограничения миграций. Сначала проверить новый релиз
на отдельном стеке. Поставить актуальные scripts/Compose из нужного Git-тега
в checkout, сохранить `.env.vps`, дополнительные `.env.*` и `secrets/`,
собрать/загрузить шесть образов приложений и закреплённый образ coturn:

```sh
cd /opt/vault-chat
scripts/vps.sh backup  # до замены Compose и scripts новым релизом
git fetch origin --tags
git checkout NEW_RELEASE_TAG
scripts/vps.sh build NEW_RELEASE_TAG
scripts/vps.sh update NEW_RELEASE_TAG
```

Update проверяет наличие образов, делает полную копию, меняет только
`VAULT_IMAGE_TAG`, запускает стек с `--wait` и проверяет `/ready`.
Во время смены контейнеров возможен короткий перерыв; WebSocket переподключается.
Миграции выполняются приложением. Автоматического rollback схемы нет:
при несовместимой миграции нужен проверенный restore полного состояния.
Если обновились systemd/Nginx templates, повторить `install`.
При включённом monitoring обновление переводит сеть `events` на `/28`
`172.31.240.96/28` и версионированную физическую сеть
`<COMPOSE_PROJECT_NAME>_events-v2` (для стандартного проекта
`vault-chat_events-v2`); прежнюю сеть удалять не нужно. После обновления
повторите `scripts/vps.sh monitoring install`; безопасная процедура и
обработка пользовательских значений описаны в
[monitoring](monitoring.md#сеть-events-и-миграция-существующего-vps).

### Обновление с v0.6.x и раньше

В v0.7.0 добавляются Calls PostgreSQL, coturn и новые service identity. `init`
намеренно не меняет текущий `VAULT_IMAGE_TAG`, поэтому из checkout v0.7.0 его
запускают с **прежним** тегом, а новый тег выбирает только `update`. Пустая
Calls БД должна существовать до первого backup новым скриптом:

```sh
cd /opt/vault-chat
scripts/vps.sh backup  # старым релизом, до смены checkout
git fetch origin --tags
git checkout v0.7.1
# Подставить публичный IP и прежний VAULT_IMAGE_TAG, например v0.6.1.
scripts/vps.sh init PUBLIC_IP OLD_IMAGE_TAG
scripts/vps.sh build v0.7.1  # либо загрузить заранее собранные образы
docker compose -p vault-chat --env-file .env.vps \
    -f deployments/docker-compose.vps.yml up -d --no-build --wait calls-postgres
scripts/vps.sh update v0.7.1
ufw allow 3478
ufw allow 50000:50099/udp
scripts/vps.sh monitoring install  # если настроен мониторинг
scripts/vps.sh status
```

Существующие пароли, JWT и CA сохраняются; добавляются Calls runtime/owner
пароли, TURN secret, а также Calls и NATS leaf-сертификаты. При использовании
push overlay проверьте `scripts/vps.sh mtls status` для `nats`. Правила TURN
также должны быть открыты во внешнем firewall провайдера.

## Приглашения и права сервисов

Публичная регистрация требует одноразовый код на конкретный email. Оператор:

```sh
scripts/vps.sh invite colleague@example.com
```

Команда выдаёт JSON с `invitation_token`, email и сроком действия (24 часа).
Передайте код адресату по доверенному каналу; он вводится в форме регистрации.
В БД хранится только SHA-256 кода. Проверка email, создание пользователя и
погашение кода выполняются в одной транзакции; повторное применение невозможно.

`auth-migrate`, `chat-migrate`, `media-migrate` и `calls-migrate` получают
owner-пароли БД, применяют схему и настраивают отдельные роли `*_app`. Рабочие контейнеры
получают только runtime-пароли и не могут создавать/удалять таблицы или роли.
`S3_ROOT_*` получает только MinIO и задача `s3-init`; Media использует `S3_*`
с правами только на бакет `vault-chat-media`. Приложения не подключены к чужим
сетям БД; сеть объектов доступна Media, MinIO и задаче настройки хранилища.
VPS Compose требует mTLS; `init` создаёт отдельные сертификаты сервисов.

При обновлении со старого релиза сначала сохраните backup и конфигурацию
старого релиза, затем повторите `init` с текущим IP и текущим тегом: новые
runtime/root-пароли и пароль кэша профилей добавятся, существующие пароли и
JWT-ключи сохранятся.
После доставки новых образов выполняйте `update` с новым тегом. Миграцию с
конфликтующими `Admin`/`admin` нужно предварительно разрешить вручную по
[проверке коллизий](requirements.md#проверка-внешнего-ревью-от-24-октября-2026).
Для восстановления копии берите checkout/Compose того релиза, из которого
она снята: старые образы не содержат новые migration jobs.

## Backup

Новые копии используют формат 2: PostgreSQL dumps Auth, Chat, Media и Calls,
архив объектов и конфигурация шифруются age потоком **до записи на диск**. Приватная age identity хранится
вне VPS и не попадает в backup; серверу нужен только публичный recipient.
Установщик ставит `age` и `rclone`. Настройте root-only файл rclone и добавьте
в `.env.vps`:

```dotenv
BACKUP_AGE_RECIPIENT=age1_PUBLIC_RECIPIENT_FROM_YOUR_OFFLINE_IDENTITY
BACKUP_REMOTE=disaster-recovery:vault-chat
BACKUP_RCLONE_CONFIG=/etc/vault-chat/rclone.conf
```

Recipient создаётся на отдельной машине командой `age-keygen`; приватный файл
сохраните отдельно для восстановления. Синтаксис инструмента описан в
[документации age](https://github.com/FiloSottile/age).
`BACKUP_REMOTE` должен указывать на отдельный SFTP-сервер или внешний S3-бакет.
Для SFTP обязателен `known_hosts_file`, для S3 — HTTPS. Файл конфигурации rclone
должен иметь права `0600`. Локальные/loopback назначения отклоняются.
Без этих настроек backup завершится ошибкой до паузы приложений.

`vault-chat-backup.timer` работает ежедневно в 03:30 по Москве. Приложения и
MinIO приостанавливаются на время снимка; cleanup снимает паузу и при ошибке.
После возобновления работы зашифрованная копия загружается через
[rclone copy](https://rclone.org/commands/rclone_copy/), затем полностью
сверяется с удалённой копией. Только после успеха публикуется удалённый
`COMPLETE` и атомарно создаётся локальный `COMPLETE` формата 2. Ошибка выгрузки
или проверки не считается успешным backup. Локально сохраняется около семи
дней успешных копий; срок хранения на внешней стороне задаётся отдельно.

```sh
scripts/vps.sh backup
systemctl list-timers vault-chat-backup.timer
journalctl -u vault-chat-backup.service
```

Ранее созданные копии формата 1 остаются без шифрования. Перенесите их в
защищённое внешнее хранилище с шифрованием и удаляйте исходники только после
проверки восстановления. При ежедневном расписании возможна потеря до суток
данных; фактические RPO/RTO нужно измерять на объёме вашей установки.

## Restore

Восстанавливать сначала на отдельной машине с тем же IP либо в изолированном
Docker-проекте. Не запускать `init` перед restore. Нужны свежий checkout нужного
релиза, полный каталог backup и все образы из `images.txt` (включая PostgreSQL
и Redis). Можно передать их через `docker save` / `docker load`.

```sh
cd /opt/vault-chat
VAULT_BACKUP_IDENTITY=/path/to/offline-age-identity scripts/vps.sh restore /path/to/complete-backup
scripts/vps.sh install
```

Restore откажется работать, если уже существуют `.env.vps`, `secrets/` или
volumes выбранного проекта. Для формата 2 сначала проверяется целостность
зашифрованных файлов и выполняется расшифрование
в закрытый временный каталог; приватный ключ не извлекается из backup.
Затем проверяются все архивы: запрещаются ссылки и выход за каталог.
После этого восстанавливаются четыре БД и S3,
миграционные задачи заново выдают минимальные права, после чего поднимается
стек и проверяется `/ready`. Он ничего не удаляет при отказе:
после частичного сбоя сохранять получившееся состояние для диагностики.
Перед повтором выбрать новый проект/checkout; существующие данные удалять
только после отдельной проверки и сохранения копии.

На другом IP сначала получить сертификат для нового адреса и обновить
`PUBLIC_IP`/TLS; сертификат старого IP не подходит. Для изолированных проверок
допустимы `VAULT_ROOT`, `VAULT_PROJECT`, `VAULT_BACKUP_ROOT`, `VAULT_READY_URL`: указать отдельные
каталоги, проект, порты и TLS healthcheck в копии Compose. Systemd installer
намеренно работает только с `/opt/vault-chat` и стандартным проектом.

## Запуск всего стека в Docker Compose (из прежнего README)

Нужны Docker с Compose v2 и OpenSSL; Go для этого режима не нужен.
Команды выполняются из корня репозитория.

```sh
sh scripts/gen-jwt-keys.sh
docker compose -f deployments/docker-compose.yml up -d --build --wait
```

Скрипт один раз создаёт в `secrets/` пару ключей RS256 для разработки и не
перезаписывает существующий закрытый ключ. Открытый ключ всегда выводится из
закрытого: скрипт создаёт его заново вместе с новым закрытым ключом, а также
если он отсутствует или не соответствует закрытому. Вторая команда собирает четыре
Go-сервиса, Calls и локальное S3 из закреплённого исходного кода, поднимает четыре
PostgreSQL, Redis событий, Redis кэша профилей и coturn и ждёт healthy. Миграции выполняют отдельные задачи до запуска сервисов.
Первая сборка S3 занимает несколько минут. Ограничение поддержки MinIO и порядок
работы с файлами описаны в [документации Media](media/files.md).

NATS JetStream хранит push-сигналы Chat → Auth и запускается push-оверлеем вместе
с mTLS; см. [push](push.md).

Gateway доступен на `http://localhost:8080`; Auth и Chat открыты только внутри
сети Compose. По этому же адресу открывается [веб-клиент](#веб-клиент).
Проверка — те же запросы, что и при локальном запуске ниже:

```sh
curl --fail http://localhost:8080/health
curl --fail http://localhost:8080/ready
```

Полезные команды:

```sh
docker compose -f deployments/docker-compose.yml ps        # состояние и health
docker compose -f deployments/docker-compose.yml logs -f gateway
docker compose -f deployments/docker-compose.yml up -d --build   # пересобрать после изменений
docker compose -f deployments/docker-compose.yml down      # остановить, данные сохраняются
docker compose -f deployments/docker-compose.yml down -v   # остановить и удалить данные
```

Все порты публикуются только на `127.0.0.1`: PostgreSQL, Redis и MinIO
используют учётные данные для разработки или работают без пароля, поэтому с
других машин они недоступны. Gateway по умолчанию тоже слушает только
loopback; чтобы открыть его в сети (например, для проверки с телефона в
доверенной сети), задайте `GATEWAY_HOST_ADDR=0.0.0.0`.

Если порт на хосте занят, переопределите его переменной окружения: например,
`POSTGRES_HOST_PORT=55432 GATEWAY_HOST_PORT=18080 docker compose ... up -d`.

| Переменная | Сервис | По умолчанию |
|---|---|---|
| `GATEWAY_HOST_ADDR` | Адрес хоста для порта Gateway | 127.0.0.1 |
| `GATEWAY_HOST_PORT` | Gateway (HTTP) | 8080 |
| `POSTGRES_HOST_PORT` | PostgreSQL Auth | 5432 |
| `CHAT_POSTGRES_HOST_PORT` | PostgreSQL Chat | 5433 |
| `CALLS_POSTGRES_HOST_PORT` | PostgreSQL Calls | 5434 |
| `REDIS_HOST_PORT` | Redis | 6379 |
| `MINIO_HOST_PORT`, `MINIO_CONSOLE_HOST_PORT` | MinIO | 9000, 9001 |

Уровни логов задаются через `AUTH_LOG_LEVEL`, `CHAT_LOG_LEVEL` и
`GATEWAY_LOG_LEVEL`, разрешённые CORS-источники — через
`GATEWAY_CORS_ALLOWED_ORIGINS`, срок жизни access token — через
`AUTH_JWT_ACCESS_TTL` (по умолчанию `15m`; для показа обновления токена удобно `2m`).
Остальная конфигурация задана в Compose-файле и совпадает с `.env.example`,
только вместо `localhost` указаны имена сервисов.

Как устроены образы:

- Один `Dockerfile` для всех сервисов: сервис выбирается аргументом сборки
  `SERVICE`, версия Go — аргументом `GO_VERSION` (по умолчанию 1.27.5; держите
  её равной строке `toolchain` в `go.mod`). Бинарники собираются статически
  (`CGO_ENABLED=0`, `-trimpath`).
- Базовые образы закреплены: сборочный — точной версией Go и Alpine
  (`golang:1.27.5-alpine3.24`), runtime — по digest. Новый digest берётся из
  `docker buildx imagetools inspect gcr.io/distroless/static-debian12:nonroot`.
- Runtime-образ — `distroless/static` без shell, запуск от непривилегированного
  пользователя (uid 65532), корневая ФС только для чтения.
- Healthcheck выполняет встроенный бинарник `cmd/healthcheck`: для Auth и Chat —
  стандартный gRPC health check, для Gateway — `GET /health`; для Calls —
  тот же бинарник через скрипт `calls-healthcheck`: gRPC health check без TLS
  на порту `127.0.0.1:50055`, который Calls слушает только на loopback.
  Порядок старта: Chat ждёт healthy Auth и
  Redis, Calls — свою миграцию, PostgreSQL, Auth, Chat, Redis и coturn,
  Gateway — healthy Auth, Chat, Media, Calls и Redis.
  Redis задаёт только порядок старта Chat и не входит в его healthcheck: если
  Redis недоступен, Chat продолжает работать без событий.
- Chat публикует события в Redis сети Compose (`redis:6379`). При остановке
  Compose ждёт до 15 секунд (`stop_grace_period`): до 5 секунд на текущие
  RPC и до 5 секунд (`CHAT_EVENT_DRAIN_TIMEOUT`) на публикацию очереди событий.
- Ключи и сертификаты не попадают в образы: `.dockerignore` исключает
  `secrets/` и `.env`, а ключи JWT монтируются в Auth только для чтения в
  `/run/secrets/`. Скрипт делает файлы ключей читаемыми для пользователя
  контейнера, а каталог `secrets/` — доступным только владельцу. Если ключи
  создавались вручную на Linux, перезапустите скрипт, чтобы исправить права.
- Если запустить стек до создания ключей, на Linux `up` завершится ошибкой
  `bind source path does not exist`, а Docker Desktop создаст на месте ключей
  пустые каталоги и Auth не стартует (`is a directory`). В обоих случаях
  выполните `docker compose ... down`, `sh scripts/gen-jwt-keys.sh` (он удалит
  такие пустые каталоги) и запустите стек снова.
- Gateway в Compose работает по HTTP без TLS; для TLS смонтируйте сертификат
  так же, как ключи, и задайте `GATEWAY_TLS_CERT_PATH` и `GATEWAY_TLS_KEY_PATH`.

## Локальный запуск Auth, Chat и Gateway (из прежнего README)

Нужны Go **1.26+**, Docker с Compose и OpenSSL. Для race-тестов нужен C-компилятор.
В `go.mod` указан toolchain `go1.27.5`: при стандартном `GOTOOLCHAIN=auto` команда
`go` сама скачает и использует его, если локальная версия Go старше.
Все команды выполняются из корня репозитория.

```sh
cp .env.example .env
sh scripts/gen-jwt-keys.sh
go mod download
docker compose -f deployments/docker-compose.yml up -d postgres chat-postgres redis
```

Здесь из Compose запускается только инфраструктура. Если порт занят, задайте
`POSTGRES_HOST_PORT` и другие переменные из таблицы выше и поправьте адреса в `.env`.
Не запускайте одновременно полный стек в Docker и сервисы через `go run`:
они займут одни и те же порты.

Миграции выполняются отдельно от сервисов. Для локального запуска перед `go run`:

```sh
MIGRATION_SERVICE=auth MIGRATION_DATABASE_URL='postgres://auth:YOUR_DB_PASSWORD@localhost:5432/auth_db?sslmode=disable' MIGRATION_RUNTIME_PASSWORD=YOUR_RUNTIME_PASSWORD go run ./cmd/migrate
MIGRATION_SERVICE=chat MIGRATION_DATABASE_URL='postgres://chat:YOUR_DB_PASSWORD@localhost:5433/chat_db?sslmode=disable' MIGRATION_RUNTIME_PASSWORD=YOUR_RUNTIME_PASSWORD go run ./cmd/migrate
```

Подставьте локальные пароли из `.env.example`/`.env` вместо значений
`YOUR_*`; это примеры для локального Compose-стенда.

В первом терминале загрузите переменные и запустите Auth:

```sh
set -a
. ./.env
set +a
go run ./cmd/auth
```

Во втором терминале запустите Chat:

```sh
set -a
. ./.env
set +a
go run ./cmd/chat
```

В третьем терминале аналогично запустите Gateway:

```sh
set -a
. ./.env
set +a
go run ./cmd/gateway
```

Приложения читают переменные окружения; `.env` автоматически не загружается.
По умолчанию Auth слушает `:50051`, Chat — `:50052`, Gateway — `:8080`.
`/ready` требует готовности
Auth и Chat, а если заданы их адреса (как в Compose), то и Media и Calls; Redis
не входит в readiness: обычный API продолжает
работать без лимитера, а вход и регистрация при отказе Redis возвращают `503`.
Chat публикует события в тот же Redis (`CHAT_REDIS_ADDR`) в фоне; если Redis
недоступен, операции выполняются без задержки, а события теряются.

```sh
curl --fail http://localhost:8080/health
curl --fail http://localhost:8080/ready
curl --fail http://localhost:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"demo@example.com","username":"demo_user","password":"YOUR_PASSWORD","invitation_token":"КОД_ИЗ_КОМАНДЫ_INVITE"}'
```

Этот локальный запуск обслуживает Auth API, комнаты и сообщения Chat и WebSocket-события. Для вложений запустите также `cmd/media` с настройками `MEDIA_*` из `.env.example` или используйте полный Compose-стек. Ключи и `.env` исключены из Git через `.gitignore`.

Приглашение для полного Compose-стека создаёт оператор:

```sh
docker compose -f deployments/docker-compose.yml exec -T auth /usr/local/bin/invite demo@example.com
```

Код действует сутки и используется один раз только с указанным email. Для
локального Auth: `go run ./cmd/invite demo@example.com` с `AUTH_DATABASE_URL`.

## Проверки разработки (legacy Compose)

```sh
xmake ci          # Go, integration, web, coverage, VPS, fuzz и govulncheck
xmake deployment  # только scripts/backup/Compose; без root и рабочего VPS
```

Для VPS-проверок нужны Python 3.11+, OpenSSL и Docker Compose v2.
Проверяются повторный init, права секретов, повреждение и опасные пути backup,
разморозка после ошибки, отсутствие открытых data-портов и наличие TLS.
Полное restore проверять также на реальных PostgreSQL/S3 и загруженных данных.

## Ручные проверки с Compose-стендом

Эти команды относятся к разработке и проверке legacy Compose-стенда, не к
production. Пароли в URL подставьте из своего `.env` (локальные значения
описаны в `.env.example`); не используйте production-секреты.

Для ручного прогона только Auth/Chat integration-тестов создайте две отдельные
тестовые БД в запущенном PostgreSQL:

```sh
docker compose -f deployments/docker-compose.yml exec -T postgres \
  createdb -U auth vault_chat_auth_test
docker compose -f deployments/docker-compose.yml exec -T postgres \
  createdb -U auth vault_chat_chat_test

VAULT_CHAT_TEST_DATABASE_URL='postgres://auth:YOUR_DB_PASSWORD@localhost:5432/vault_chat_auth_test?sslmode=disable' \
VAULT_CHAT_TEST_CHAT_DATABASE_URL='postgres://auth:YOUR_DB_PASSWORD@localhost:5432/vault_chat_chat_test?sslmode=disable' \
  go test -race -count=1 ./...
```

Команды `createdb` нужны один раз при подготовке окружения. Этот пример не
подготавливает Media и S3; для полного прогона с их изолированными fixtures
используйте `xmake ci`.

Проверка запущенного Compose-стека: тест ждёт `/ready`, регистрирует двух
новых пользователей, создаёт диалог, открывает WebSocket второго и отправляет
сообщение первого через REST; второй должен получить `message.created` за
10 секунд. Тест обращается к Gateway через опубликованный порт, поэтому
проверяет и связь Chat и Gateway через общий Redis. Адрес Gateway задаётся
переменной `VAULT_CHAT_COMPOSE_GATEWAY_URL` (с учётом `GATEWAY_HOST_PORT`);
без неё тест пропускается:

```sh
docker compose -f deployments/docker-compose.yml up -d --build --wait && \
  VAULT_CHAT_COMPOSE_AUTH_DATABASE_URL='postgres://auth:YOUR_DB_PASSWORD@127.0.0.1:5432/auth_db?sslmode=disable' \
  VAULT_CHAT_COMPOSE_GATEWAY_URL=http://127.0.0.1:8080 \
  go test -tags compose -count=1 ./tests/compose/...
```
