# VPS на Docker Compose (legacy)

> **Исторический документ и артефакт отката.** Docker Compose не является
> текущей production-версией Vault Chat. Текущая конфигурация — один VPS с
> одноузловым [k3s](cluster.md): авторитетное описание — [cluster.md](cluster.md),
> точка входа и маршруты миграции/восстановления — [deployment.md](deployment.md).
> Материал ниже сохранён для истории, существующих Compose-стендов, живого
> отката `scripts/vps.sh cluster rollback --lose-changes` (пока данные кластера
> не разошлись с моментом переноса) и восстановления старых копий. Текущий
> `scripts/vps.sh install` больше не запускает Compose. Исторический раздел
> первого запуска относится к прежнему checkout, не используйте его для нового VPS.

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

## Устаревший локальный Compose

Прежние локальные команды сохранены в истории Git. Актуальные условия только
для legacy fixture, включая обязательные случайные PostgreSQL-пароли и явный
`--env-file .env`, описаны в [legacy-local-compose.md](legacy-local-compose.md).

## Ручные проверки с Compose-стендом

См. [legacy-local-compose.md](legacy-local-compose.md#manual-isolated-checks).
Для полного CI используйте `xmake ci`; он создаёт собственные изолированные
fixtures и не работает с production.
