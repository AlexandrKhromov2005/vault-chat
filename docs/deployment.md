# VPS на Kubernetes (k3s): вход, миграция и восстановление

Текущая production-конфигурация Vault Chat — **один VPS с одноузловым
[k3s](cluster.md)**. Второй VPS не требуется. Это принятая топология: отказ
всего хоста не переживается, Kubernetes автоматически восстанавливает отдельные
Pod после сбоя компонента, а последствия отказа хоста или диска устраняются
восстановлением из внешней резервной копии. Авторитетное описание устройства
кластера, границ доверия, отказов, обновления, backup/restore и ограничений —
[cluster.md](cluster.md).

Docker Compose не является текущей версией. Прежние инструкции по Compose
сохранены как исторический материал и описание живого отката в
[legacy-compose.md](legacy-compose.md).

## Установка с нуля (#374)

На чистом выделенном Ubuntu 24.04 VPS, после размещения checkout в
`/opt/vault-chat`, инициализации `scripts/vps.sh init PUBLIC_IP TAG` и доставки
проверенных образов указанного тега, `scripts/vps.sh install` подготавливает
хост и запускает только k3s. Установка отказывается от существующего Compose
или данных: используйте отдельные пути миграции и восстановления ниже.
Повторная установка с действительным маркером восстанавливает k3s без
запуска Compose. Свежий путь реализован, но полное испытание на чистом стенде
не заменяется unit-тестами; его надо завершить до релиза.

Для звонков нужны входящие `3478/tcp+udp` и `50000–50099/udp`, в том числе в
firewall провайдера. Опциональный TURN/TLS на `5349/tcp` выключен по умолчанию;
в K3s включается только явным `TURN_TLS_ENABLED=true` после отдельной проверки
сертификата. Код не открывает `5349/tcp`: оператор добавляет правило firewall
после приёмки, а при откате закрывает порт. См. [Calls](calls/operations.md) и
[TLS lifecycle](tls-lifecycle.md). Метрики edge слушают только loopback на
19101/19641 и не публикуются наружу.

Ранее проверенные пути получить production k3s:

### 1. Перенос работающего Compose-стека

Исходный Compose-стек остаётся legacy-артефактом отката, пока кластер не принят.
Перенос выполняется из `/opt/vault-chat` от root по
[cluster.md](cluster.md#перенос-с-compose):

```sh
cd /opt/vault-chat
scripts/vps.sh cluster install
scripts/vps.sh cluster import TAG
scripts/vps.sh cluster migrate
```

Если настроен мониторинг (`.env.monitoring`), нужен явный
`scripts/vps.sh cluster migrate --with-monitoring`. Перенос делает backup,
копирует и сверяет данные, отключает автозапуск Compose и создаёт границу
cutover `.env.cluster`; до неё ошибка возвращает Compose, после неё
автоматический откат на устаревший Compose запрещён. Точный порядок, проверки
портов и ограничения preview/почты — в [cluster.md](cluster.md#перенос-с-compose).

### 2. Восстановление backup в пустой k3s-кластер

Для пустого кластера из свежего checkout без `.env.vps` и `secrets/`:

```sh
cd /opt/vault-chat
scripts/vps.sh cluster install
scripts/vps.sh cluster import - < images.tar
VAULT_BACKUP_IDENTITY=/path/to/age-identity scripts/vps.sh cluster restore /path/to/backup
```

`cluster restore` откажется работать, если кластер уже обслуживает людей, и
требует сохранённые образы из backup. Доставка почты в кластер не перенесена;
восстановление backup с мониторингом сейчас выполняется только через Compose
(см. [cluster.md](cluster.md#backup-и-restore) и
[ограничения](cluster.md#ограничения)).

## Эксплуатация, обновление и мониторинг

После cutover `scripts/vps.sh` видит `.env.cluster` и направляет команды в
кластер: `status`, `invite`, `up`, `update TAG`, `backup`, `tls`, `mtls rotate`
и `cluster status`. Образы собираются на другой машине и передаются через
`docker save` / `cluster import`; `update TAG` делает backup, меняет
`VAULT_IMAGE_TAG` и применяет манифесты. Миграции только вперёд, автоматического
отката схемы нет — подробности в [cluster.md](cluster.md#обновление).

На свежем k3s выполните `scripts/vps.sh monitoring install`; повторный запуск
сохраняет пароль Grafana и не поднимает Compose. Существующий мониторинг переносится
явным `cluster migrate --with-monitoring`. Prometheus, Grafana и Alertmanager
работают в приватном namespace, доступ к ним — через локальный port-forward. Метрики и
алерты описаны в [monitoring.md](monitoring.md), ограничения восстановления и
отката — в [cluster.md](cluster.md#ограничения).

## Backup, восстановление после отказа и откат

Ежедневный таймер и `scripts/vps.sh backup` используют внешнее шифрованное
хранилище: приватная age identity хранится вне VPS, а в `.env.vps` оператор
настраивает `BACKUP_AGE_RECIPIENT`, `BACKUP_REMOTE` и
`BACKUP_RCLONE_CONFIG` (root-only файл rclone). Формат копии и прежние
подробности сохранены в [legacy-compose.md](legacy-compose.md#backup);
актуальные процедуры backup и восстановления в кластер — в
[cluster.md](cluster.md#backup-и-restore). Фактические RPO/RTO определяются
расписанием и объёмом установки; при ежедневной копии возможна потеря до суток
данных.

При отказе компонента Kubernetes перезапускает Pod; при отказе всего хоста или
диска восстановите backup в новый k3s-кластер по
[cluster.md](cluster.md#backup-и-restore) либо, если нужен legacy Compose, по
[legacy-compose.md](legacy-compose.md#restore).

Явный откат после cutover:

```sh
scripts/vps.sh cluster rollback --lose-changes
```

Он поднимает остановленный Compose с данными на момент переноса, поэтому всё
записанное в кластере после переноса будет потеряно. Если новые данные нужны,
сначала снимите backup кластера и восстановите его в новый проект/кластер.
Полная процедура и условия проверки портов — в
[cluster.md](cluster.md#откат); инструкции самого legacy Compose — в
[legacy-compose.md](legacy-compose.md).

## Проверка

Проверки кластера и приёмка переноса описаны в
[cluster.md](cluster.md#проверка):

```sh
python3 -m unittest tests.ops.test_cluster
sudo python3 tests/ops/cluster_acceptance.py --tag TAG
```
