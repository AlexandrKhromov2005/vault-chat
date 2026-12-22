# Демонстрационный стенд Kubernetes

Vault Chat в одноузловом кластере [kind](https://kind.sigs.k8s.io/) на своём
компьютере: Gateway в трёх репликах, Auth, Chat, Media, их PostgreSQL, Redis,
MinIO и metrics-server. Стенд показывает Deployment, Service, самовосстановление,
обновление без остановки и метрики Pod. На VPS по-прежнему работает
[Docker Compose](deployment.md); Kubernetes там не развёрнут.

## Запуск

Нужны локальный Docker с Unix-сокетом (Linux, macOS или WSL), Python 3.11+,
OpenSSL, `kubectl` 1.34–1.36 и `kind` 0.33.0. Для Docker достаточно 2 ГБ
свободной памяти. `kind` можно положить в `.tools/bin` проекта:

```sh
mkdir -p .tools/bin
curl -fsSLo .tools/bin/kind https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64
echo "aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d  .tools/bin/kind" | sha256sum -c
chmod +x .tools/bin/kind
```

```sh
python3 scripts/k8s_demo.py up
export KUBECONFIG=$(python3 scripts/k8s_demo.py kubeconfig)
kubectl get pods
```

`up` собирает образы, создаёт кластер `vault-chat-demo` и ждёт готовности.
Первый запуск собирает MinIO из исходного кода и скачивает образ узла, поэтому
кластер лучше поднять заранее: дальше сеть ему не нужна. Повторный `up`
обновляет образы и сохраняет данные. Клиент открывается на
`http://localhost:8088/`; другой порт задаёт `up --port`.

Приглашение для регистрации:

```sh
kubectl exec deploy/auth -- /usr/local/bin/invite alice@example.com
```

`python3 scripts/k8s_demo.py down` удаляет кластер вместе с данными.

У кластера отдельный kubeconfig в `.tools/k8s-demo`. Скрипт обращается только к
нему и не меняет `~/.kube/config`, поэтому другой кластер задеть не может.

## Что показать

Перед каждым шагом удобно держать во втором терминале `kubectl get pods -w`.

**1. Объекты.** Deployment хранит желаемое состояние, ReplicaSet поддерживает
число Pod, Service даёт им один адрес.

```sh
kubectl get deployment,replicaset,pods -l app=gateway -o wide
kubectl get deployment gateway -o jsonpath='{.spec.replicas} -> {.status.readyReplicas}{"\n"}'
kubectl get service gateway
kubectl get endpointslices -l kubernetes.io/service-name=gateway
```

**2. Балансировка.** Каждое новое соединение попадает на случайную реплику.
Имя Pod стоит в начале строки лога:

```sh
for i in $(seq 30); do curl -s -o /dev/null -H "X-Request-ID: demo-$i" http://localhost:8088/health; done
kubectl logs -l app=gateway --prefix --tail=200 | grep '"demo-' | cut -d/ -f2 | sort | uniq -c
```

**3. Самовосстановление.** Удалённый Pod заменяется новым, с другим именем и
адресом, за несколько секунд:

```sh
kubectl delete pod --wait=false "$(kubectl get pods -l app=gateway -o name | head -1 | cut -d/ -f2)"
kubectl get pods -l app=gateway
```

Открытая вкладка чата, если она была подключена к этому Pod, переподключается к
другому и догружает пропущенное ([realtime](chat/realtime.md)).

**4. Масштабирование.**

```sh
kubectl scale deployment gateway --replicas=5
kubectl scale deployment gateway --replicas=3
```

**5. Обновление без остановки.** Новый Pod становится готовым раньше, чем
останавливается старый (`maxUnavailable: 0`):

```sh
kubectl rollout restart deployment/gateway
kubectl rollout status deployment/gateway
kubectl rollout undo deployment/gateway
```

**6. CPU и память.**

```sh
kubectl top node
kubectl top pods --containers
```

## Одинаков ли CPU у трёх реплик

Нет, Kubernetes этого не обещает. Одинаковы образ, настройки, `requests`
и `limits`, а потребление зависит от работы, которая досталась каждой реплике:

- `kube-proxy` выбирает реплику один раз на TCP-соединение и не смотрит на её
  загрузку. Все запросы внутри одного HTTP keep-alive или WebSocket идут в один
  Pod;
- `requests` (50m) — сколько планировщик резервирует на узле, `limits` (500m) —
  квота cgroup, выше которой ядро притормаживает контейнер. Ни то, ни другое не
  выравнивает нагрузку;
- metrics-server показывает среднее за последний интервал опроса, 15 секунд, и
  отстаёт от происходящего.

Это видно на двух нагрузках. Дайте каждой поработать около 40 секунд и смотрите
`kubectl top pods -l app=gateway`:

```sh
# Много соединений: реплики загружены примерно поровну.
while :; do seq 200 | xargs -P 6 -I{} curl -s -o /dev/null http://localhost:8088/health; done
# Одно соединение: работает одна реплика, остальные простаивают.
curl -s -o /dev/null "http://localhost:8088/health?[1-1000000]"
```

Замер на стенде: в первом случае 96m, 102m и 106m, во втором — 1m, 1m и 499m.
Занятая реплика упёрлась в свой `limits.cpu`, хотя у соседних запас был.

## Устройство

| Каталог `deployments/k8s` | Что внутри |
|---|---|
| `kind.yaml` | Узел с закреплённым образом; наружу опубликован один порт, только на `127.0.0.1` |
| `base` | Namespace и NetworkPolicy |
| `data` | PostgreSQL для Auth, Chat и Media и MinIO (StatefulSet с томами), два Redis |
| `jobs` | Миграции и создание бакета |
| `app` | Auth, Chat, Media (по одной реплике) и Gateway (три) |
| `metrics-server` | Манифест релиза без изменений и одна правка для kind |

Границы доверия те же, что на [VPS](c4.md#сети-vps):

- Снаружи доступен только Gateway. Остальные Service имеют тип ClusterIP, а
  NetworkPolicy пускает к каждому Pod только его клиентов: к базе — её сервис и
  задачу миграций, к MinIO — Media и `s3-init`. Выхода в интернет нет.
- gRPC между сервисами идёт по [mTLS](mtls.md) с теми же правами на RPC.
- Пароли владельцев баз получают только задачи миграций и сами базы, root-ключи
  S3 — `s3-init` и MinIO, ключ подписи JWT — Auth.
- Секреты создаются случайными при первом `up` и передаются в кластер через
  stdin; ключ CA остаётся во временном каталоге и удаляется вместе с ним.
- Namespace требует профиль `restricted`: непривилегированный пользователь, без
  capabilities, seccomp. Файловая система контейнеров только для чтения, токен
  Kubernetes API в Pod не монтируется.

Решения, о которых могут спросить:

- **Почему три реплики только у Gateway.** Его состояние общее: лимиты и события
  лежат в Redis, поэтому реплики взаимозаменяемы
  ([балансировка](gateway/load-balancer.md)). У Chat порядок публикации событий
  держит один процесс. Кроме того, gRPC-клиент держит одно соединение, и
  ClusterIP Service не распределил бы вызовы между репликами: нужны headless
  Service с балансировкой в клиенте или service mesh.
- **Почему проба Gateway — `/health`, а не `/ready`.** `/ready` проверяет Auth,
  Chat и Media, и отказ одного из них вывел бы из Service все реплики сразу.
- **Зачем `preStop`.** Gateway перестаёт принимать соединения сразу после
  `SIGTERM`, а `kube-proxy` узнаёт об этом чуть позже. Пауза в 3 секунды
  закрывает этот промежуток: без неё при обновлении часть запросов обрывалась.
- **Почему базы — StatefulSet.** У Pod постоянное имя и свой том, который
  переживает перезапуск. Репликации PostgreSQL это не даёт.

## Ресурсы и отказы

Лимиты памяти повторяют VPS, кроме `s3-init`: 128 МиБ ему не хватало, потому что у
Pod нет swap, и лимит поднят до 256 МиБ. Gateway дополнительно ограничен половиной ядра.

| Отказ | Что происходит |
|---|---|
| Pod Gateway | Service исключает его, ReplicaSet создаёт замену; клиенты этого Pod переподключаются |
| Pod Auth, Chat или Media | Замена за секунды; до неё `/ready` отвечает 503, а запросы к сервису завершаются ошибкой |
| Pod базы | StatefulSet поднимает его с тем же томом; до этого сервис недоступен |
| Pod Redis | События и счётчики лимитов теряются, клиенты догружают сообщения по REST |
| Узел или Docker | Недоступно всё: узел один. После запуска Docker кластер поднимается сам, с теми же данными, примерно за минуту |

## Проверка

```sh
python3 tests/ops/k8s_acceptance.py             # свой одноразовый кластер
python3 tests/ops/k8s_acceptance.py --running   # поднятый стенд, около минуты
```

Первый вариант (или `xmake k8s-acceptance`) создаёт отдельный кластер и
удаляет его. Второй удобен для репетиции; в стенде остаются его тестовые
пользователи. Проверяется, что:

- соединения доходят до всех трёх реплик;
- сообщение, отправленное через одну реплику, приходит в WebSocket на другой;
  вложение скачивается, третий пользователь получает 404;
- пять ролей достают только разрешённые порты и не выходят в интернет;
- привилегированный Pod отклоняется;
- metrics-server видит все реплики;
- при удалении Pod и при обновлении ни один запрос не теряется.

В `xmake ci` прогон не входит. Манифесты и скрипт без кластера проверяет
`tests/ops/test_k8s.py`, в составе `xmake deployment`.

## Ограничения

- Это демонстрация механизмов Kubernetes, а не отказоустойчивое развёртывание:
  узел один, у баз, Redis и MinIO по одной реплике.
- Calls и coturn не разворачиваются: coturn нужна сеть хоста и диапазон
  UDP-портов. Звонков на стенде нет, мониторинга Prometheus тоже.
- Gateway отдаёт HTTP на loopback, как локальный Compose. Все клиенты видны ему
  под адресом узла и делят лимиты запросов по IP.
- Kubernetes не обещает, что политика действует с первого мгновения жизни Pod.
  В kind новый Pod успевал открыть соединение в интернет в первую четверть
  секунды; базы и Redis были закрыты для него сразу.
- `--kubelet-insecure-tls` у metrics-server допустим только в локальном кластере:
  kubelet в kind использует самоподписанный сертификат.
- Автомасштабирование (HPA) не настроено: число реплик меняется вручную.
