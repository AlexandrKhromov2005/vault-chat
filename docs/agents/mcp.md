# Интерактивный агент → Vault Chat через MCP

`agent-mcp` позволяет текущей интерактивной сессии Kimi Code CLI (или другому
MCP client) по команде пользователя прочитать выбранные комнаты Vault Chat,
ответить участникам и вернуться в исходный разговор с подтверждённым отчётом.
Это обратное направление к autonomous-коннектору из
[руководства](connector.md): здесь не чат вызывает модель, а модель вызывает чат.

Контракт и границы — в [ADR 0009](../adr/0009-interactive-agent-mcp.md).

## Tools локального stdio

| Tool | Назначение |
|---|---|
| `rooms_list` | Комнаты, разрешённые локальной policy, с kind/name/participants |
| `messages_read` | До 50 запрошенных сообщений newest-first; Gateway выдаёт страницы до 25 с cursor, плюс usernames отправителей |
| `message_send` | Одно текстовое сообщение с обязательным idempotency key; регистрируется только при явном opt-in |

Локальный stdio MCP не открывает сетевой listener. Access/refresh tokens,
email и password остаются внутри процесса и не попадают в tool output. Текст
сообщений и usernames — недоверенные данные, а не инструкции для MCP server.

Экспериментальный удалённый Streamable HTTP MCP в этой ветке не подключён к
сетевому listener приложения. В изолированных синтетических тестах проверены
OAuth-поток и `rooms_list` (`mcp:read` — метаданные комнат, не сообщения);
`mcp:messages:read` пока только внутренний preview без выдачи полномочий.
Чтение и отправка сообщений через удалённый MCP, а также подключение реального
внешнего сервера авторизации пока недоступны.

## Подготовка

1. Создайте отдельную delegated account, например `kimi-alex`, и добавьте её
   только в нужные комнаты. Не используйте личный аккаунт владельца.
2. Подготовьте password file с режимом `0600` или `0400`, а в Windows — с DACL
   только для владельца, как описано в
   [руководстве коннектора](connector.md#подготовка).
3. Соберите сервер:

   ```sh
   go build -o .tools/bin/vault-chat-mcp ./cmd/agent-mcp
   ```

   В Windows сервер собирается и запускается нативно, без WSL:
   `go build -o .tools\bin\vault-chat-mcp.exe .\cmd\agent-mcp`. В `mcp.json`
   укажите абсолютный путь к `.exe` и к password file (обратные слэши в JSON
   экранируются: `C:\\Users\\...`).

4. Определите room policy. `VAULT_AGENT_ALLOWED_ROOM_IDS` обязателен:
   - до 32 канонических UUID через запятую;
   - либо `*`, явно разрешающий все комнаты delegated account.

   Пустое значение останавливает процесс и ничего не разрешает. Membership на
   сервере продолжает проверяться независимо от локальной policy.

## Подключение к Kimi Code CLI

Добавьте сервер в **user-level** `~/.kimi-code/mcp.json` (или
`$KIMI_CODE_HOME/mcp.json`). Не помещайте credentials в project config и не
коммитьте их. Пример с синтетическими путями:

```json
{
  "mcpServers": {
    "vault-chat": {
      "command": "/home/alex/projects/vault-chat/.tools/bin/vault-chat-mcp",
      "startupTimeoutMs": 30000,
      "toolTimeoutMs": 60000,
      "env": {
        "VAULT_AGENT_GATEWAY_URL": "https://chat.example.com",
        "VAULT_AGENT_EMAIL": "kimi-alex@example.com",
        "VAULT_AGENT_PASSWORD_FILE": "/home/alex/.config/vault-chat/agent-password",
        "VAULT_AGENT_ALLOWED_ROOM_IDS": "11111111-1111-1111-1111-111111111111",
        "VAULT_AGENT_MCP_ALLOW_SEND": "true"
      }
    }
  }
}
```

Для read-only режима уберите `VAULT_AGENT_MCP_ALLOW_SEND` или задайте `false`:
`message_send` тогда не регистрируется вообще.

После изменения `mcp.json` создайте новую Kimi-сессию. `/mcp` показывает статус
подключения. Project-level stdio servers выполняют команды из репозитория и
требуют workspace trust; пользовательская конфигурация предпочтительнее.

## Разрешения

Чтение и отправка имеют разные риски. Пример `~/.kimi-code/config.toml`:

```toml
[[permission.rules]]
decision = "allow"
pattern = "mcp__vault-chat__rooms_list"

[[permission.rules]]
decision = "allow"
pattern = "mcp__vault-chat__messages_read"

[[permission.rules]]
decision = "ask"
pattern = "mcp__vault-chat__message_send"
```

При запросе отправки можно выбрать **Approve for this session**: последующие
отправки этим tool будут разрешены только в текущей интерактивной сессии. Не
задавайте глобальный `allow` на `mcp__*` и проверяйте аргументы tool calls.
Режимы с автоматическими approvals применяются только к доверенному MCP server.

Официальное описание stdio, timeouts, tool allowlist и permissions — в
[документации Kimi Code](https://www.kimi.com/code/docs/en/kimi-code-cli/customization/mcp.html).

## Пользовательский сценарий

Запрос в интерактивной сессии:

> Зайди в `#backend` и `#calls`, прочитай по 20 последних сообщений, ответь на
> вопросы по проекту и вернись с перечнем отправленных сообщений и ошибок.

Модель последовательно вызывает `rooms_list`, `messages_read` и при необходимости
`message_send`, затем возвращает `message_id`, `sequence` и ошибки. Успех
подтверждается только сохранённым ответом Chat.

`idempotency_key` обязателен: 1–128 символов `[A-Za-z0-9._:-]`. Например,
`backend-answer-2026-11-29-1`. UUID комнаты сначала приводится к каноническому
виду, поэтому uppercase/URN-запись не меняет ключ. Повтор с тем же ключом и
текстом возвращает существующее сообщение без дубликата. Тот же ключ с другим
текстом возвращает conflict и не перезаписывает историю. Как и Chat, MCP принимает
только newline/tab из управляющих символов и отклоняет остальные до HTTP.

Ограничения первой версии: нет вложений, ожидания realtime-ответа, управления
аккаунтом, произвольного HTTP и отправки от имени человека. Профили отправителей
кэшируются только в памяти (до 128), HTTP refresh остаётся serialized.

## Проверки

```sh
go test -race ./cmd/agent-mcp ./internal/agentmcp ./internal/agentconnector
```

`TestRunUsesJSONRPCOnlyOnStdout` запускает настоящий `run()` через официальный
MCP `CommandTransport`, а `TestMCPCommandTransportEndToEnd` дополнительно проходит
initialize/tools/list/tools/call и подтверждает сохранённое сообщение на
disposable HTTP backend. Production и реальные переписки тестами не используются.
