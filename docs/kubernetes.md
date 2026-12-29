# Демонстрационный стенд Kubernetes

Vault Chat в одноузловом кластере [kind](https://kind.sigs.k8s.io/) на своём
компьютере: Gateway в трёх репликах, Auth, Chat, Media, их PostgreSQL, Redis,
MinIO и metrics-server. Стенд показывает Deployment, Service, самовосстановление,
обновление без остановки и метрики Pod. Для VPS есть
отдельная установка на k3s: [cluster.md](cluster.md).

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

`python3 scripts/k8s_demo.py down` удаляет только кластер, созданный этим
экземпляром установки, вместе с данными.

У кластера отдельный обычный файл kubeconfig в `.tools/k8s-demo/kubeconfig`
(симлинки отвергаются) и постоянный маркер владения
`.tools/k8s-demo/ownership.json`: уникальный идентификатор кластера, имя и ID
контейнера его узла, действующий локальный Docker endpoint и SHA-256
содержимого kubeconfig. Namespace `vault-chat` один раз задаётся в kubeconfig
при создании до записи маркера.
Перед любой сборкой, загрузкой образов, созданием или удалением `up` и `down`
проверяют, что endpoint — абсолютный локальный Unix-сокет (`DOCKER_CONTEXT`
приоритетнее `DOCKER_HOST`), фиксируют его для дочерних команд, задают для kind
провайдер Docker и не изменяют контексты Docker или `~/.kube/config`. Для
существующего кластера они также сверяют kubeconfig и его SHA-256, маркер,
список узлов kind и фактический ID контейнера узла. После долгой сборки образов
владение проверяется повторно непосредственно перед загрузкой и развёртыванием,
а перед созданием заново проверяется отсутствие кластера и локальных файлов.
`status` тоже отказывает при несовпадении владения, хотя сам только читает.
Чужой одноимённый кластер, прерванный `up`, отсутствующий или устаревший маркер
приводят к отказу: `up` и `down` его не изменяют и не удаляют. Если маркер или
kubeconfig остались без кластера, скрипт тоже не угадывает состояние: проверьте
`.tools/k8s-demo` и Docker вручную и удаляйте только подтверждённые собственные
ресурсы.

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

**7. Сегментация сети.** `default-deny` закрывает все Pod, остальные политики
открывают по одному маршруту. Список на стенде и правила одной из них:

```sh
kubectl get networkpolicy
kubectl describe networkpolicy chat-postgres
```

| Куда | Порт | Кому открыто | Политика |
|---|---|---|---|
| Gateway | 8080 | всем: единственный вход | `gateway` |
| Auth | 50051 | Gateway, Chat, Media | `auth` |
| Chat | 50052 | Gateway, Media | `chat` |
| Media | 50053 | Gateway, Chat | `media` |
| PostgreSQL Auth | 5432 | Auth и его миграция | `auth-postgres` |
| PostgreSQL Chat | 5432 | Chat и его миграция | `chat-postgres` |
| PostgreSQL Media | 5432 | Media и его миграция | `media-postgres` |
| Redis | 6379 | Auth, Chat, Gateway | `redis` |
| Кэш профилей | 6379 | Gateway | `profile-cache` |
| MinIO | 9000 | Media, `s3-init` | `minio` |
| DNS кластера | 53 | всем Pod | `default-deny` (egress) |
| Интернет | любой | никому | нет разрешающей |

Разрешённое и запрещённые соединения из одного и того же Pod. База Auth может
обратиться к Gateway, но не к чужой базе и не в интернет:

```sh
try() { kubectl exec auth-postgres-0 -- nc -z -w 3 "$1" "$2" 2>/dev/null && echo "$1:$2 открыт" || echo "$1:$2 закрыт"; }
try gateway 8080         # открыт
try chat-postgres 5432   # закрыт
try 1.1.1.1 443          # закрыт
```

Дальше шаг меняет стенд. Функция `stand` перед каждой командой проверяет, что
кластер создан этим скриптом, и сама называет kubeconfig и контекст: чужой
`KUBECONFIG` или переключённый контекст на неё не влияют. Если проверка
отказала, команда не выполняется:

```sh
stand() {
  python3 scripts/k8s_demo.py status >/dev/null &&
    kubectl --kubeconfig "$(python3 scripts/k8s_demo.py kubeconfig)" --context kind-vault-chat-demo "$@"
}
```

Если запрещённое открыто, политики не применяются. После перезапуска Docker или
узла kindnet иногда не запускает их обработчик (`could not open nfqueue socket`
в его логе): Pod остаётся `Running`, но пропускается весь трафик. Проверяйте это
перед показом; помогает перезапуск kindnet:

```sh
stand -n kube-system rollout restart ds/kindnet
stand -n kube-system rollout status ds/kindnet
```

Теперь закрыт нужный маршрут, Chat → его база. Держите открытым диалог в
браузере:

```sh
stand patch networkpolicy chat-postgres --type=merge -p '{"spec":{"ingress":[]}}'
```

Сообщения могут отправляться и дальше: политика решает судьбу новых соединений,
а Chat держит открытое. Закройте его со стороны базы:

```sh
stand exec chat-postgres-0 -- psql -U chat -d chat_db -Atc \
  "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'chat_app'"
```

Отправка и чтение сообщений отвечают 504 через 10 секунд (первый запрос может
сразу получить 503). Новый вход, например в приватном окне, и профиль работают:
у Auth своя база. `/ready` остаётся 200, он проверяет сервисы, а не их базы.
Верните политику:

```sh
stand apply -k deployments/k8s/base
```

Следующее сообщение проходит сразу, Pod не перезапускались. NetworkPolicy
отвечает, кто может подключиться, а [mTLS](mtls.md) — кем он является и какие
RPC ему доступны; одно не заменяет другое.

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
- без разрешения `chat-postgres` сообщения отвечают ошибкой, а новый вход работает;
  после возврата политики сообщения проходят без перезапуска Chat;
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
- Политики здесь исполняет kindnet, в k3s на VPS — встроенный контроллер k3s.
  Что открытое соединение переживает запрет, проверено только в kind. UFW на
  хосте VPS этот стенд не проверяет.
- `--kubelet-insecure-tls` у metrics-server допустим только в локальном кластере:
  kubelet в kind использует самоподписанный сертификат.
- Автомасштабирование (HPA) не настроено: число реплик меняется вручную.
