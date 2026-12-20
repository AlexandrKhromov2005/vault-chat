# Android client: message search and context navigation

Message search in one plain room and opening a result's history context. The
server side is described in [Messages](../chat/messages.md) and
[gateway.yaml](../api/gateway.yaml); history and live events are in
[sync.md](sync.md).

## Components

| Component | Role |
|---|---|
| `MessageSearch` | Search state holder for one open screen: validates nothing locally beyond a non-empty query, runs one job at a time, cancels and invalidates older work, and holds results in memory |
| `ConversationViewModel` | Owns the search controller in `viewModelScope`, gates opening/searching on the room's current `encryptionMode == "plain"`, opens context and tracks the highlighted target |
| `ChatSync.searchMessages` | Sends `POST /api/v1/rooms/{room_id}/messages/search` through the signed-in `ChatRequests` path at user priority with `limit = 20` and the returned cursor; checks the page before it reaches the UI |
| `ChatSync.openContext` | Sends `GET /api/v1/rooms/{room_id}/messages?limit=50&after={target-1}` at user priority and stores the checked context block |
| `Timeline.context`, `ChatDao.applyContext` | Replace the room's stored message block with the contiguous returned block; other rooms and the outbox stay intact, and outgoing rows are resolved like other writes |
| `MessageSearchPanel` | Compose panel with the query field, explicit prefix/phrase controls, loading/empty/error/retry/more states, and clickable results |

Search results are not a source of truth and are never inserted into the Room
timeline just to resolve names. Sender names are read from the existing
profiles table (filled by `ChatSync`); missing profiles are loaded in the
background through the existing profile-priority path, and the caller's own
sender is localized. The highlighted target is part of the conversation screen
state, not a database write.

## Trust boundaries

- **Search responses are input from the network.** `searchPage` checks that a
  page belongs to the requested room, has at most 20 messages, has valid
  message fields, is strictly newest first, is before the cursor when paging
  further, and has either an empty or a canonical cursor equal to the last
  returned sequence. A malformed page is an invalid response and is not shown
  as results.
- **Search is plain-room only.** The top-bar action is exposed only when the
  room is present and its stored `encryptionMode` is `plain`. Before a request
  the view model re-reads the room and refuses non-plain/unknown modes without
  a network call; the server repeats the check and rejects E2EE rooms with
  `409` (`FAILED_PRECONDITION`). There is no fallback to ciphertext,
  placeholders, attachments or relevance search.
- **Stale answers are dropped.** Every new query, mode change, close, room
  switch or screen clear cancels the running job and increments a generation;
  an answer is applied only if its generation and captured room, query, mode
  and cursor still match. Pagination captures the query, mode and cursor when
  the page is requested, not when the response arrives.
- **Query text and errors are not logged.** Requests carry the query in the
  POST body (never the URL); UI error text is mapped from the existing
  `ApiException` categories and no query/result text is written to logs.
- **Text is rendered as plain text.** Result sender, time and message text are
  Compose `Text`, never HTML/WebView or executable markup.

## Search and context behaviour

- Opening search shows an empty panel for a plain room; closing clears query,
  status, error and results.
- Submitting sends `{"query": ..., "mode": "prefix"|"phrase", "cursor": "",
  "limit": 20}`. Results are newest first. A successful empty page shows the
  empty state; a failure shows the normal error and a retry button that repeats
  the same query, mode and cursor. Further pages are requested explicitly with
  the returned `next_cursor` and appended in order.
- Selecting a result closes the search panel, requests context with
  `after = sequence - 1` and the normal history limit 50, validates it with the
  catch-up rules in `Pages.kt`, and replaces the room's timeline block. The
  block starts at `target`, ends at the highest returned sequence, and keeps a
  sensible previous `lastRead` clamped to `0..newest`.
- `Timeline.context` reports the block from `target`; `target = 1` has no
  older history, while `target > 1` leaves older history reachable with
  `cursor = target`. `ChatSync.loadOlder` then extends the block normally, and
  later catch-up/live messages remain contiguous from the newest returned
  sequence.
- The screen highlights the target with a clear bubble background and the
  `message-highlighted` test tag, and scrolls it into view in the reverse
  message list, accounting for outgoing rows and day headings before the
  stored rows. The highlight survives older-page insertion and is cleared on
  ordinary screen/room reset and when the room disappears.
- Existing `Messages` call sites keep working through the default
  `highlighted = null` parameter.

## Resource budgets

| Budget | Value | Why |
|---|---|---|
| Search page | 20 results, one request job per open screen | Matches the Gateway default; a new query, close or screen leave cancels older work |
| Search pagination | One explicit request per "show more" using the returned cursor | No unbounded prefetch of search results |
| Search/context priority | User priority in `ChatSync` | The user waits for the answer and has a room open |
| Context page | 50 messages, one request with `after = target - 1` | Bounds navigation to a search hit; older history remains paged on demand |
| Sender names | Existing profile priority and cached profile table | Search results reuse the same name budget as the rest of the chat UI |
| Retry | Repeats only the failed query/mode/cursor on explicit tap | No automatic loop after errors |

All requests share the signed-in session's 429 pause and gateway rate budget.
Search is backend plaintext only; local E2EE search remains #201.

## Failure behaviour

| Failure | Behaviour |
|---|---|
| Non-plain or unknown room mode | No enabled search action; opening/searching is refused locally and sends no request |
| Search network/5xx/429/invalid response | Normal error state; "Повторить" repeats the same request; results are not fabricated |
| Empty result page | Empty status shown, no results, no error |
| Context request `404` | Room is forgotten by `ChatSync`; the screen closes through the existing room-gone path |
| Context request fails or is malformed | Nothing is replaced; the current timeline stays as it was |
| Older history fails | Existing timeline and highlight stay; the existing retry path for older pages remains |
| Search closed or screen left | Search state clears, pending search work is cancelled, and late answers are ignored |
| Query edited or mode changed | Older work is cancelled and previous results/error clear before the next explicit submit |
| Database write failure in context | Nothing is replaced; no crash, timeline unchanged |

## Acceptance tests

- `MessageSearchTest` (Robolectric Compose): plain-room top-bar action and
  controls, prefix/phrase newest-first results, loading/empty/error/retry,
  pagination cursor append, sender/time/literal text, context `after=2`,
  highlight/scroll and older history `cursor=3`, E2EE/unknown no-action and no
  request, close/leave stale-result dropping and no cross-room data.
- `TimelineContextTest`: context block replacement, bounded `lastRead`,
  target 1 older boundary, malformed/foreign pages rejected.
- `ContextDaoTest`: room-local replacement, outbox preservation, older page
  extension and catch-up gap/extension after context.
- `OpenContextTest`: `after = target - 1` request, stored block, older cursor
  `= target`, and no older request for target 1.
- `MessageSearchControllerTest`: late old-query answers dropped, close drops
  late answers, pagination captures query/mode/cursor, retry repeats failed
  request, stored and later-loaded sender names.
- `MessageSearchPageTest`: newest-first/cursor validation and malformed search
  pages rejected.
