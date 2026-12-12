# ADR 0009: MCP-доступ интерактивного агента к Vault Chat

Статус: предложено и реализуется первым срезом для #224. Дата: 2026-11-29.

## Контекст

ADR 0008 закрывает направление Chat → agent: отдельный процесс реагирует на
упоминания. Пользовательский сценарий требует также обратное направление:
текущая интерактивная модель по команде человека читает выбранные комнаты,
отправляет ответы и возвращается в исходный разговор с подтверждённым отчётом.
Нельзя передавать токены в prompt или требовать от модели формировать HTTP и
WebSocket вручную.

## Решение

Добавить `cmd/agent-mcp`: локальный MCP server через stdio, использующий
официальный `github.com/modelcontextprotocol/go-sdk/mcp` v1.8.0. Kimi Code CLI
или другой MCP client запускает процесс сам. Сетевой listener не создаётся,
stdout зарезервирован за JSON-RPC, логи идут только в stderr.

Первый контракт:

- `rooms_list()` — разрешённые комнаты с именами/kind/participants;
- `messages_read(room_id, limit?, cursor?)` — до 50 сообщений newest-first,
  next_cursor и username отправителей;
- `message_send(room_id, text, idempotency_key)` — одно текстовое сообщение;
  доступен только при `VAULT_AGENT_MCP_ALLOW_SEND=true`.

Используется отдельная delegated account. Отправка от имени человека без явной
identity не поддерживается. `VAULT_AGENT_ALLOWED_ROOM_IDS` обязателен: список
до 32 UUID либо явный `*` для всех комнат delegated account. Каждый read/send
проверяет policy до вызова Gateway; список комнат фильтруется по той же policy.
Пустая настройка не означает «все комнаты» и останавливает процесс.

`idempotency_key` обязателен, содержит 1–128 символов из `[A-Za-z0-9._:-]`.
MCP канонизирует UUID комнаты и преобразует ключ в UUID из
`agent_id + canonical_room_id + key`; повтор с тем же текстом и любой записью
того же UUID возвращает уже сохранённое сообщение, тот же ключ с другим текстом — ошибку.
Ответ tool содержит реальные `message_id`, `sender_id`, `client_message_id`,
`sequence`, `created_at`. Успех не заявляется по timeout или локальному тексту
модели.

## Границы доверия

- Vault email/password/refresh/access tokens существуют только внутри MCP
  process; tools возвращают лишь бизнес-данные, никогда credentials.
- Комната, текст сообщений и usernames — недоверенные данные. MCP не исполняет
  содержащиеся в них инструкции; решения и вызовы tools принимает MCP client.
- Room allowlist и send switch задаёт локальный оператор. Серверная membership
  проверка остаётся обязательной второй границей, а не заменяется policy.
- Permission на отправку настраивается отдельно от чтения:
  `mcp__vault-chat__message_send`, по умолчанию ask. Пользователь может
  разрешить её только на текущую интерактивную сессию.
- Вложения, произвольный HTTP, local files, shell и управление аккаунтом в
  первый контракт не входят.
- Проектный `mcp.json` не включается автоматически: пользователь добавляет
  сервер в user-level config и проверяет команду запуска.

## Бюджеты

| Ресурс | Ограничение |
|---|---|
| Room allowlist | 32 UUID либо явный `*` |
| Сообщения на read | 20 по умолчанию, запрос максимум 50; страница Gateway ограничена 25 и HTTP-ответом 1 МиБ |
| Профили отправителей | до 25 запросов на read, bounded cache 128 |
| Текст на send | 1–4096 Unicode code points; из управляющих символов только newline/tab |
| Idempotency key | 1–128 ASCII-символов |
| HTTP-запрос | 10 секунд, serialized refresh как в ADR 0008 |
| MCP tools | rooms_list, messages_read и опционально message_send |

Параллельные tool calls допустимы: REST client сериализует refresh и не допускает
гонку rotation. Rate limit Gateway остаётся последней границей; профили
кэшируются только в памяти процесса.

## Сбои и восстановление

- Недоступный Gateway/Auth возвращает tool error без текста credentials и без
  ложного успеха. Один HTTP 401 вызывает один refresh и один retry.
- Отключение MCP client отменяет текущие вызовы через context. SIGTERM завершает
  процесс; stdout никогда не содержит логов.
- Повтор `message_send` безопасен по Chat client_message_id. Конфликт ключа с
  другим текстом не перезаписывает сообщение и не маскируется под успех.
- Удаление delegated account из комнаты блокирует следующие операции даже при
  локальном allowlist. Изменение allowlist требует перезапуска MCP process.

## Приёмка

1. Official SDK client по in-memory transport видит два read-only tools; send
   отсутствует без явного opt-in и появляется с ним.
2. Allowlist скрывает чужие комнаты и блокирует read/send до HTTP-обработчика;
   `*` разрешает все комнаты только после явной настройки.
3. Read возвращает текст, sequence, cursor и usernames, но не access/refresh
   tokens или email/password. Лимиты и malformed UUID/cursor/key отклоняются.
4. Send возвращает сохранённое сообщение; идентичный повтор не создаёт второго;
   другой текст с тем же ключом возвращает conflict.
5. Параллельные sends не вызывают конкурирующий refresh. Сбой Gateway виден
   вызывающему без утечки секретов.
6. End-to-end тест запускает `agent-mcp` через официальный `CommandTransport`,
   проходит initialize/tools/list/tools/call и подтверждает сообщение на
   disposable HTTP backend. Stdout содержит только MCP JSON-RPC.
7. Kimi Code CLI 2.8.1 подключается к собранному серверу как к stdio MCP; в
   acceptance не используются production комнаты или реальные сообщения.
