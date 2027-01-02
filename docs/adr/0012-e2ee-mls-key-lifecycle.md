# ADR 0012: E2EE на MLS, идентичность устройств и жизненный цикл ключей

Статус: предложено для #198. Дата: 2026-12-09. Это проектное решение, а не
заявление о работающем E2EE. До завершения interop spike и acceptance все
комнаты остаются незашифрованными на прикладном уровне.

## Контекст

Нужны личные и групповые комнаты, несколько устройств пользователя, offline
доставка, добавление и отзыв устройств без централизации приватных ключей.
Сервер должен маршрутизировать и хранить ciphertext, но не получать текст и
содержимое вложений. Текущая политика «новый участник видит всю историю»
([requirements](../requirements.md), ревью п. 11) несовместима с удалением
исторических ключей и должна быть ограничена не-E2EE комнатами.

Web и Android не должны развивать независимые криптографические реализации:
расхождение сериализации или состояния может потерять сообщения либо ослабить
проверки. Нужны стандартный групповой протокол, переносимые test vectors и
явная модель восстановления после потери устройства.

## Решение

### Протокол и библиотека

Выбираем **MLS (RFC 9420)** и один общий Rust core на **OpenMLS 0.9.2**:
`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (ciphersuite 1, MTI). Криптография
и MLS state machine не пишутся собственными силами.

- Web получает тонкий WASM wrapper с OpenMLS feature `js`; secure randomness и
  время предоставляются браузером через поддерживаемый wrapper.
- Android получает тонкий Kotlin wrapper через UniFFI над тем же Rust core.
- Обе обёртки используют одинаковые TLS-serialized MLS objects и общий набор
  тестов. Произвольного выбора ciphersuite или параметров из сообщения нет.
- OpenMLS 0.9.2 фиксируется в lockfile spike. Обновление — отдельный PR с
  regression и storage-migration tests, а не автоматическое обновление.
  Версия 0.9.2 обязательна для исправления GHSA-p276-g3f3-wwgh; регрессия
  tamper-then-valid проверяет откат ratchet после отклонённого private message.
  Это не заявляет полный аудит или исправление других advisory.

OpenMLS уже проверяет RFC validation pipeline и имеет независимый аудит SRLabs.
Исправления публиковались в 0.7.3/0.8.1, но одна Low-находка оставалась открытой
на момент отчёта; формулировка не означает закрытие всех находок. Android targets
и WASM в upstream CI преимущественно собираются, а не являются готовой
поддерживаемой нами клиентской библиотекой. Наши wrappers, lifecycle и UI требуют
отдельной приёмки. Наличие audit не является аудитом Vault Chat.

### Идентичность пользователя и устройства

Криптографический субъект — **устройство**, а не Auth session и не только
`user_id`. Каждое устройство один раз генерирует Ed25519 identity keypair и
случайный `device_id`. Приватный ключ не покидает защищённое хранилище
устройства и не выгружается на Gateway/Auth/Chat.

`BasicCredential.identity` содержит каноничную TLS-запись:

```text
"vault-device-v1" || user_uuid || device_uuid || sha256(identity_public_key)
```

Signature public key MLS leaf должен совпадать с ключом в этом утверждении.
Клиент отклоняет credential с неизвестной версией, другим пользователем,
повторным `device_id` или несовпадающим ключом. Username и Auth `sid` не
используются как стабильная криптографическая identity.

Auth связывает `device_id` с текущей сессией, а Chat публикует открытые ключи
только владельцам разрешённых комнат. Это обеспечивает авторизацию, но само по
себе не доказывает ключ против скомпрометированного сервера.

1. **Первое устройство** создаёт identity после входа; UI показывает отпечаток
   и отмечает его как требующий проверки. TOFU на собственном устройстве не
   делает чужой первый ключ доверенным автоматически.
2. **Дополнительное устройство** получает разрешение пользователя на старом
   устройстве. `DeviceLink` подписан старым и новым ключами. Его каноничная
   TLS-запись начинается с domain label `vault-device-link-v1` и содержит
   `user_id`, оба `device_id`, оба открытых ключа, номер `device_list_version`,
   одноразовый challenge и короткий срок действия. Подпись MLS-объектов и
   DeviceLink невзаимозаменяемы.
3. Каждое изменение устройств подтверждается подписанным **DeviceList** с label
   `vault-device-list-v1`, `user_id`, монотонной версией и полным списком
   доверенных и отозванных устройств с их ключами. Подписывает оставшееся
   доверенное устройство, при Add также новое. Клиент хранит максимальную
   принятую версию и отклоняет rollback. DeviceLink без соответствующего списка
   недостаточен.
4. При отзыве новый DeviceList явно перечисляет сохранённые ранее привязанные
   устройства: они остаются доверенными независимо от отозванного автора link.
   Не перечисленные устройства теряют доверие и подлежат Remove. Если подписать
   новый список некому, recovery создаёт новую identity generation и требует
   внесерверной проверки. Сервер, скрывший более новый DeviceList, может сохранить
   устаревшее доверие у offline-клиента; это остаточный риск, а не гарантия
   мгновенного глобального отзыва.
5. Add разрешается только после валидного актуального DeviceList/DeviceLink либо
   явной внесерверной сверки отпечатка на устройстве, имеющем право Add.
   Непроверенный первый или recovery-ключ не добавляется «с предупреждением»:
   Add и отправка блокируются до явной проверки. Если непроверенный leaf всё же
   появился в принятом состоянии, клиент блокирует отправку.
6. Смена ключа без валидного `DeviceLink` — видимое предупреждение, а не silent
   update. Отзыв Auth session прекращает новые сетевые операции, но не заменяет
   MLS Remove устройства из каждой комнаты.

#### Канонический DeviceLink/DeviceList core

Общий Rust core фиксирует байтовый контракт до подключения Web/Android storage.
Это криптографическая библиотека и явный trust state machine, а не доверие к
первому списку от сервера и не product enrollment.

`DeviceLink` имеет фиксированные 316 байт: ASCII `vault-device-link-v1`, затем
`user_id[16]`, `old_device_id[16]`, `new_device_id[16]`, оба raw Ed25519 public
key по 32 байта, новую `list_version:u64`, `challenge[32]`, `issued_at:u64` и
`expires_at:u64` (big-endian секунды), затем две raw 64-байтовые подписи старого
и нового ключа. Подписываются первые 188 байт без отдельного MLS `SignContent`.
TTL строго больше нуля и не превышает 600 секунд; проверка требует
`issued_at <= now < expires_at`. Nil ID/challenge, одинаковые устройства/ключи,
weak keys и нестрогие подписи отклоняются.

`DeviceList` начинается с ASCII `vault-device-list-v1`, `user_id[16]` и
`version:u64`. Затем идут два canonical `VLBytes`: entries и signatures.
`VLBytes` использует минимальный QUIC-varint префикс **байтовой** длины.
Entry занимает 49 байт (`device_id[16] || public_key[32] || revoked:u8`, где
допустимы только 0/1); signature — 80 байт (`device_id[16] || signature[64]`).
Entries и signatures отсортированы по device ID без повторов; signer должен
существовать в списке и быть неотозванным. Подпись списка покрывает domain,
user, version и ровно canonical entries `VLBytes`, но не набор signatures.
Публичный ключ не может повторяться в разных entries. JSON/hex wrappers строго
отклоняют unknown fields, uppercase/non-canonical UUID/hex, trailing и oversized
input. Детерминированные fixed-seed Add v2/Revoke v3 vectors находятся в
`interop/e2ee/test-vectors/device-identity.json`.

`TrustAcceptor` создаётся только через явно подтверждённое caller'ом состояние.
Каждое обновление имеет ровно следующую версию и атомарно заменяет state после
всех проверок. Add разрешает ровно одно новое trusted устройство, валидный Link
с двумя подписями и ровно две подписи списка: сохранённого ранее trusted и нового
устройства. Revoke/update не разрешает additions и требует ровно одну подпись
ранее trusted устройства, которое остаётся trusted. Изменение ключа существующего
ID и повторный ввод revoked ID запрещены. Не перечисленные устройства переходят
в revoked с прежним ключом; явно сохранённые linked devices не теряют доверие
при отзыве автора их Link.

Challenge сохраняется в durable state только после успешного Add; повтор
отклоняется, истёкшие tombstones удаляются при обработке. Ошибка не меняет
версию, entries или replay state. State JSON является сериализацией, но не
шифрованием: защищённое platform storage, single-owner lock и per-user
сериализация/CAS при сохранении обновлений остаются обязанностью клиента. Rust,
UniFFI и WASM exports формируют canonical signing payload и собирают Link/List из
внешних Ed25519-подписей, поэтому platform key остаётся неэкспортируемым. Encode
exports выдают canonical wire; `decode_device_link` и `decode_device_list`
(UniFFI и `_wasm`) проверяют canonical wire и подписи, но decode — не доверие и не
меняет trust state. UniFFI/WASM также экспортируют
`trust_bootstrap`, `trust_accept_add` и `trust_accept_revoke_or_update` (`_wasm`
для WASM); dispatcher `trust_accept_update` не экспортируется, и вызывающий явно
выбирает Add или Revoke/Update. Первое состояние задаётся явным локальным
`trust_bootstrap`, а не TOFU из серверного wire; серверный wire всегда
недоверенный, `now` — локальное время вызывающего. Trust wrappers принимают и
возвращают opaque canonical JSON без parse/re-serialize и отдают типизированную
ошибку с фиксированным Display `invalid trust operation` без деталей. Core
ограничивает размеры wire/JSON после получения входа, поэтому FFI-вызывающие
должны ограничивать входы до копирования через границу. Web Worker хранит accepted
и pending trust в отдельной IndexedDB схемы 2, использует origin/account Web Lock
и accepted-version CAS, а external-signature publication коммитит только после
подтверждённого exact-wire REST ответа/reconcile. Android trust storage и
подключение доверия к MLS membership/UI остаются следующими срезами.

Auth durable storage хранит текущий DeviceList и optional DeviceLink как opaque
wire и не заменяет клиентскую проверку подписей. Каждый blob ограничен 64 КиБ.
Bootstrap начинается с version 1 без Link; retry текущей версии с идентичными
байтами идемпотентен, а следующая запись требует ровно `version + 1`. Per-user
advisory lock сериализует публикации, SQL trigger запрещает прямой version skip,
rollback и смену владельца, runtime role не может удалить состояние и начать
версии заново. PostgreSQL tests покрывают concurrent identical/conflicting
updates, изоляцию пользователей, malformed/oversized state, direct DML и outage.
gRPC distribution уже связывает Publish с владельцем access token и разрешает Get
любому authenticated caller для canonical target UUID; conflict, not found,
invalid input и unavailable получают фиксированные статусы. Gateway REST принимает
и возвращает even-length lowercase hex, ограничивает body 280 КиБ и каждый wire
64 КиБ. Web protected trust storage и distribution orchestration подключены к
этим REST routes; Android protected trust storage остаётся следующим срезом.

### KeyPackages

Устройство подписывает KeyPackages своим identity key. Клиент перед Add
проверяет подпись, credential, ciphersuite, срок и то, что устройство входит в
текущий набор участников комнаты. Hash reference выбранного пакета сохраняется
устройством и сверяется с полученным Welcome; отдельный серверный журнал Add
не считается доказательством.

- Обычный KeyPackage одноразовый: сервер атомарно выдаёт и помечает consumed до
  создания Welcome; повторная выдача запрещена.
- На устройстве поддерживаются до 16 неизрасходованных обычных пакетов и один
  явно помеченный last-resort пакет. Срок любого пакета — не более 28 суток;
  клиент пополняет запас при остатке двух. Add принимает пакет только с не
  менее чем 24 часами оставшегося срока.
- Подписанный `Lifetime` присутствует у leaf с источником `KeyPackage`.
  `skip_lifetime_validation` при Welcome не включается: срок KeyPackage
  проверяется при Add и входе нового участника. Получатель немедленно после
  Welcome выпускает Update Commit, который меняет HPKE-ключ leaf и эпоху MLS,
  но не создаёт новый подписанный `Lifetime`: в OpenMLS 0.9.2 источники leaf
  `Update` и `Commit` не содержат этого поля. Application messages остаются
  заблокированы до подтверждённого обеими сторонами перехода эпохи и проверки
  текущих membership, доверия и авторизации; ACK доставки Welcome недостаточен.
- Срок удаления активного leaf — отдельная аутентифицированная политика
  приложения, которая должна быть связана с конкретными устройством, комнатой,
  группой, эпохой и durable membership state. Начальный срок не позже проверенного
  `not_after` исходного KeyPackage; Update сам по себе его не продлевает.
  Правила продления ещё требуют отдельного решения и проверки, до них отсутствие
  достоверного срока или неизвестный lifecycle блокируют отправку. Сохраняется
  требование удаления по наступлении **более раннего** из событий: 30 суток
  неактивности или 24 часа до окончания аутентифицированного срока leaf;
  комната остаётся `membership_pending` до Remove+Commit.
- Last-resort пакет используется только при пустом обычном запасе и заменяется
  после использования. Устройство сопоставляет hash reference каждого полученного
  Welcome со своим списком опубликованных пакетов и отклоняет неизвестный hash.
  Это обнаруживает подмену или повтор только в полученных устройством Welcome;
  скрыть операцию drop/partition сервер всё равно может.
- Welcome привязан к выбранному KeyPackage hash, `room_id`, `group_id` и набору
  добавляемых устройств. Чужой, истёкший, уже consumed или повторно заменённый
  пакет отклоняется.
- OpenMLS 0.9.2 расходует найденный локальный KeyPackage после успешного
  TLS-декодирования Welcome и ratchet tree, даже если Welcome затем отклонён
  (повреждённый Welcome или корректно сформированное дерево чужой группы) либо
  не совпал ожидаемый `group_id`. Поэтому pair core не поддерживает повтор того
  же Welcome с тем же участником: recovery — новые owner/joiner сессии, новый
  `group_id` и новый Add. Подтверждение доставки Welcome (join acknowledgement)
  и общие изменения membership остаются будущей работой.

Сервер может отказать в обслуживании или исчерпать пакеты, но без приватного
identity key не может создать валидный пакет устройства.

Первый срез общего Rust core для KeyPackages выполняет только автономную проверку
входного TLS-serialized пакета против уже принятого локального `TrustAcceptor`.
Пакет ограничен 16 КиБ, декодируется exact TLS и проверяется через upstream
`validate` MLS 1.0 с pinned MTI ciphersuite; ожидаемые user/device ID и локальный
`now` передаются явно. BasicCredential обязан в точности содержать
`vault-device-v1 || user_id || device_id || sha256(trusted_public_key)`, leaf
signature key — совпадать с доверенным Ed25519 ключом, а срок — быть валиден на
`now`, не длиннее 28 суток и иметь не менее 24 часов остатка. Проверка не создаёт
и не изменяет trust state, не авторизует членство в комнате, не связывает Welcome
hash и не обеспечивает одноразовую выдачу; это автономный Rust-примитив для
будущей работы над membership/epoch, а не product E2EE или client integration.
Старый 16-байтовый credential pair spike `MlsSession` отклоняется.

Тонкие клиентские bindings `key_package_metadata` (UniFFI) и
`key_package_metadata_wasm` проверяют пакет тем же core, затем получают стандартный
OpenMLS `KeyPackage::hash_ref` (32 байта, lowercase hex). Они принимают только
локально принятый и защищённый `TrustState` JSON (до 256 КиБ), каноничные user/device
UUID, bounded lowercase hex-пакет (до 16 КиБ после decode) и локальное время `now`.
Результат — каноничный JSON с публичными `ref`, `user_id`, `device_id`,
`trust_version`, `ciphersuite`, `not_before`, `not_after` и `last_resort`; версия и
timestamps представлены десятичными строками без потерь u64 в JavaScript.
Ошибки одинаковые: `invalid key package`, без входных данных. FFI не создаёт доверие
из серверной строки: защищённое хранилище вызывающего задаёт уже принятый state.
До FFI вызывающий ограничивает входы до копирования. Metadata не авторизует
членство, не доказывает свежесть trust после вызова, не расходует пакет и
не связывает Welcome. Fixture generator создаёт новый синтетический публичный
пакет с текущим временем для Node/WASM и Kotlin/UniFFI без экспорта ключа.

Native Rust-only срез выпуска обычного KeyPackage (`issue_key_package` →
`IssuedKeyPackage`) принимает уже принятый `TrustAcceptor`, каноничные
user/device UUID и внешний синхронный `openmls_traits::signatures::Signer`:
сырой приватный ключ идентичности в Rust не передаётся. До первого вызова
signer проверяются принятый пользователь, активное неотозванное устройство и
non-nil ID; credential выводится как
`vault-device-v1 || user_id || device_id || sha256(trusted_public_key)`.
Фиксированы ciphersuite 1 и 7-суточный срок от локального `SystemTime` с
checked arithmetic без входного `now`. Обёртка signer проверяет схему Ed25519,
ограничивает каждый MLS payload 16 КиБ, требует ровно 64 байта подписи и
проверяет `verify_strict` доверенным публичным ключом, закрываясь при ошибке до
публикации. Результат непрозрачен (не `Clone`/не `Debug`), держит один
приватный эфемерный `OpenMlsRustCrypto` provider и отдаёт только public wire и
стандартный OpenMLS `hash_ref`; глобальной карты handle нет, а безопасная
zeroization не заявляется: эфемерный provider не предназначен для защиты от
чтения памяти процесса. Пакет независимо проверяется существующим
`validate_key_package` против того же trust и локального времени и обязан быть
обычным (`last_resort == false`). LeafNode capabilities нового выпуска задаются
`room_context_capabilities()`: MLS 1.0, ciphersuite 1, Basic credential и
private-use extension capability `0xF101` (`vault_chat_room_v1`). После
независимой проверки `validate_key_package` issuance отдельно проверяет
`leaf_node().capabilities().extensions()` (не KeyPackage extensions) через
crate-private helper и отклоняет пакет без `0xF101`; `IssuedKeyPackage::seal` и
`issue_sealed_key_package` переиспользуют этот путь без изменения FFI-контракта,
а restore сохраняет capability в восстановленном пакете. Обычная
`validate_key_package` по-прежнему принимает валидный legacy-пакет без
capability, но helper сообщает, что он не поддерживает extension;
LastResort-правила не меняются. Это тестируемый in-memory prerequisite, а не
durable protected storage; API выпуска исключён из wasm32-сборки (синхронный
platform signer и native clock), нет моста к асинхронному browser WebCrypto
signer и операционного E2EE; тесты покрывают реальный Welcome join с provider-held
пакетом и его одноразовое расходование, отказы signer/trust до подписи,
неизменность trust и отсутствие утечки приватного ключа через публичный API.
Это не активация E2EE и не привязка к комнате: выданный `0xF101` — только
capability в подписанном LeafNode KeyPackage, а не фактическое требование.
GroupContext `RequiredCapabilities` задаёт room_context primitive; native
room-bound `TrustedPairSession` (см. ниже) теперь fail-closed использует это
требование и проверяет `0xF101` у проверенного peer KeyPackage до Add/Welcome,
чтобы legacy-пакет не мог войти в bound-комнату; legacy `create`/`join`
остаются non-room-bound и не активируют E2EE.

Native Rust-only кодировка зашифрованной записи KeyPackage
(`IssuedKeyPackage::seal` → `SealedKeyPackageRecord`;
`restore_key_package` → `RestoredKeyPackage`) потребляет выданный handle и
восстанавливает обычный пакет в новый приватный in-memory provider. Шифруется
только типизированный OpenMLS `KeyPackageBundle` как JSON storage, а не весь
provider: AES-256-GCM со случайным 96-битным nonce, запись версии 1 ограничена
64 КиБ (`version || nonce || ciphertext+tag`), plaintext и wire имеют отдельные
бюджеты. Доменно-разделённый AAD связывает версию, ненулевой 32-байтовый scope,
каноничные user/device, версию trust и 32-байтовый hash reference; при seal и
restore проверяются ожидаемые identity/ref и актуальный trust state, а срок —
по реальным локальным часам `SystemTime` с остатком не менее 24 часов. Это
консервативная проверка кодека, а не окончательная policy допуска Welcome.
`Zeroizing` best-effort очищает ключ обёртки и сериализованный plaintext, но не
весь provider, wire или запись и не гарантирует очистку памяти. Это
по-прежнему in-memory native-only срез без durable storage, platform keystore,
UniFFI/WASM exports и backup/export интеграции; валидный сохранённый blob можно
повторно подставить после перезапуска, поэтому single-owner lock, атомарные
durable consume+journal и защита от backup/export остаются обязанностью
platform storage. Формат версии 1 привязан к закреплённому OpenMLS 0.9.2;
обновления схемы требуют отдельного теста миграции. Platform storage также
должен ограничивать число шифрований одним wrapping key и управлять его ротацией.

Первый серверный срез хранения обычных KeyPackages в Auth PostgreSQL —
аддитивная миграция 0011 и таблица `mls_key_packages` — хранит untrusted
opaque wire и заявленные клиентом metadata: каноничные user/device UUID,
32-байтовый declared reference, SHA-256 wire digest, вычисляемый сервером,
положительную `trust_version` в пределах BIGINT и `not_before`/`not_after`.
Сервер не проверяет подпись пакета, credential, ciphersuite, hash ref или trust
state: wire, reference и lifetime остаются недоверенными входными данными, а
клиент обязан сверить их с защищённым принятым trust. Repository methods
проверяют только структурные границы (wire 1..16 КиБ, declared lifetime
≤ 28 суток, не менее 24 часов остатка и `not_before` не в будущем по часам БД),
composite FK на enrolled device, активность неотозванного device и точное
совпадение с текущей опубликованной opaque `trust_version` (без интерпретации
DeviceList как принятого клиентского доверия). Per-user advisory lock совпадает
с отзывом устройств и DeviceTrust. Per-device уникальны и reference, и wire
digest; одинаковые байты с другой меткой, изменённые metadata и consumed/stale
retry отклоняются. SQL check/trigger запрещают менять identity/reference/digest/
lifetime и откатывать consumed, а auth runtime не имеет DELETE на таблицу.
Публикация идемпотентна только для идентичного retry ещё допустимого
неизрасходованного пакета. Rolling 24-часовой admission-бюджет ограничивает 64
успешными уникальными публикациями на device и 512 на пользователя по всем
устройствам и версиям trust; он считается по неизменяемому `published_at` и
часам БД (захваченный `now`, cutoff `now - interval '24 hours'`), включает
consumed и устаревшие строки, проверяется под тем же per-user advisory lock
ограниченными индексными запросами с `LIMIT` после idempotent retry, conflict и
16-eligible cap и до `INSERT`. Исчерпание возвращает отдельную ошибку
`ErrKeyPackagePublicationBudget`; точный допустимый retry разрешён и при
исчерпанном бюджете. Аддитивная миграция 0012 добавляет только индексы
`(user_id, published_at)` и `(user_id, device_id, published_at)`; 0011 не
изменяется. Это repository guard, а не глобальный rate limit или абсолютный
предел строк БД; дополнительные ограничения перед публичным API описаны ниже.
Выдача (`take`) атомарна
по user+device и текущей версии, допускает не более 16 допустимых
неизрасходованных обычных пакетов на device (истёкшие и относящиеся к старой
версии не считаются), помечает пакет consumed до создания Welcome, очищает wire,
но навсегда сохраняет consumed tombstone с reference/digest/metadata и возвращает
исходные байты один раз только после commit транзакции. Это не гарантия против
владельца БД. Публичного API/gRPC/Gateway, авторизации комнаты или членства,
проверки подписи и trust, last-resort пакетов, Welcome/hash binding и доставки в
этом срезе нет; дальнейшее ограничение общего объёма строк, retention и
сервисные квоты/rate limits остаются отложенными.

Аддитивная миграция 0013 добавляет отдельный nullable `retired_at` для
постоянного вывода из оборота обычных KeyPackages, которые больше не могут быть
выданы, но wire которых не передавался. Это отдельное состояние от `consumed_at`:
`consumed_at` по-прежнему означает атомарно выданный и очищенный wire после
`Take`, а `retired_at` — никогда не выданный wire, удалённый из хранения;
timestamps взаимоисключающие, оба требуют `wire IS NULL`, отсутствие обоих —
`wire IS NOT NULL`; retired tombstone неизменяем, не может перейти в consumed
или восстановить wire, а metadata/reference/digest сохраняются навсегда.
Публикационный бюджет продолжает считать retired строки, digest uniqueness не
меняется: повтор reference или digest под текущей trust-версией отклоняется.
`RetireKeyPackages` — внутренний repository-метод без public API/gRPC/Gateway,
service wiring, job или scheduler: он валидирует каноничные user/device UUID,
берёт тот же per-user advisory lock, требует известное устройство (revoked
допускается), блокирует trust/device строки и захватывает часы БД после блокировок.
Отсутствующая trust-строка не выводится как устаревшая. За один вызов атомарно
выводится детерминированная порция не более 64 строк, только если `not_after`
строго меньше часов БД (фактическое истечение, без 24-часового eligibility
горизонта), `trust_version` строго меньше существующей текущей
`device_trust_states.version` или `revoked_at` владеющего устройства не NULL;
повторные вызовы идемпотентны, DELETE не выполняется. Guard проверяет те же
условия для прямого DML, запрещает вывод live-строки, `retired_at < published_at`
и смену terminal-состояния; partial retirement index и обновлённые
eligible-index/repository predicates исключают retired строки даже при откате
часов. Это не абсолютный лимит строк и не GC/retention: 64 — только размер
пачки, строки могут накапливаться; планирование фоновой очистки wire,
retention tombstones и публичный endpoint остаются отложенными. Старый бинарник после появления retired строк
небезопасен для выдачи: он не фильтрует `retired_at` в count/take predicates и
может выбрать или посчитать retired tombstone как eligible, хотя trigger не даст
превратить его в consumed и вернуть wire; поэтому откат кода без retired строк
допустим только при отсутствии таких строк. Down-миграция 0013 намеренно
отказывает, если есть retired строки, потому что исходный wire не восстановить;
при их отсутствии она восстанавливает ровно ограничения/index 0011 и старый
guard.

Клиентский read-only адаптер `DeviceTrustManager.keyPackageMetadata` (Android) и
`DeviceIdentity.trustKeyPackageMetadata`/Worker (Web) использует только принятый
локальный `TrustState`, привязанный к серверу, аккаунту и subject user. При
отсутствии принятого состояния или наличии pending публикации операция
отклоняется. Ожидаемый device UUID и lower-case hex (до 16 КиБ decoded) проверяются
до FFI; время берётся с локальных часов, а не из сетевого сообщения или аргумента
вызова. После FFI повторно проверяются scope/version принятого состояния,
отсутствие pending и актуальная сессия; изменение snapshot приводит к отказу.
Возвращаются только восемь проверенных публичных полей metadata, включая точную
версию в строке. Web считывает accepted+pending в одной транзакции IndexedDB;
Android перечитывает полный snapshot защищённого TrustStore. Это проверка
принятого состояния на момент чтения, не блокировка будущего отзыва; она не
авторизует комнату, не создаёт KeyPackage, не расходует его и не включает E2EE.
Операция не изменяет локальное состояние и не обращается к API.

### Комнаты и envelope

Одна MLS group соответствует одной E2EE-комнате; каждое устройство занимает
отдельный leaf. `group_id` создаётся случайным 128-битным значением и
однозначно связывается с `room_id`. Обязательное GroupContext extension
`vault_chat_room_v1` содержит `room_id`, схему, неизменяемый признак E2EE,
`room_kind=direct|channel` и для канала `owner_user_id`; у DM владельца нет.
Extension входит в аутентичный GroupInfo в Welcome, поэтому новому участнику не
нужна недоступная при clean history цепочка старых Commit. Клиент проверяет его
при создании, Welcome и каждом обновлении группы. Владелец в версии 1 неизменяем;
при потере всех его устройств канал не восстанавливается, а создаётся новый.

Первый изолированный Rust-примитив `interop/e2ee/src/room_context.rs` реализует
только direct-профиль. Тип extension `0xF101` относится к private-use диапазону
[IANA MLS Extension Types](https://www.iana.org/assignments/mls/mls.xhtml).
Payload ровно 37 байт: ASCII `vault_chat_room_v1` (18 байт), затем три байта
`0x01` (версия 1, режим E2EE, вид direct), затем 16 байт ненулевого `room_id`
в UUID network-byte order. Поля владельца и trailing bytes отсутствуют;
неизвестные схемы/режимы/виды, неверная длина, nil UUID, отсутствующая или
дублированная extension и несовпадение ожидаемой комнаты отклоняются.
Тест на настоящих OpenMLS group/Welcome проверяет в том числе разные комнаты с
одинаковым `group_id`, проверку до `StagedWelcome::into_group`, отказ
`add_members` для legacy KeyPackage без capability `0xF101` и успешный Add
поддерживаемого участника. Отдельный helper объявляет support extension, MLS
1.0, текущий ciphersuite и Basic credential. Конструктор room-context теперь
добавляет в GroupContext стандартный `RequiredCapabilities` extension, который
по строгому точному профилю требует ровно private-use extension `0xF101` и не
допускает дополнительных extension/proposal/credential требований; верификация
сначала проверяет каноничный payload и совпадение комнаты, затем наличие ровно
одного такого `RequiredCapabilities` с этим точным списком. Так различаются
выданная capability в LeafNode (её рекламирует issuance) и фактическое
требование в GroupContext: OpenMLS применяет его при Add/Welcome, а
`StagedWelcome`/GroupInfo должны нести валидный room context и required
extension до `into_group`. Это не активация E2EE: проверки переходов epoch,
постоянное хранение, доставка Welcome и product UI пока не подключены к этому
примитиву. Native `trusted_pair` использует room-context для явных room-bound
`create_room_bound`/`join_room_bound` и проверяет `0xF101` fail-closed у
проверенного peer/local KeyPackage и собственного leaf bound-группы, отклоняя
legacy-пакет и legacy Welcome. Native UniFFI exports
`create_room_bound_pair_session`, `join_room_bound_pair_session` и
`PairSession::room_bound_context` добавлены поверх этого core; legacy
`create_pair_session`/`join_pair_session` (и `send`/`decrypt` таких сессий)
остаются non-room-bound и не меняют контракт. WASM exports, transport,
Android UI/product integration и активация E2EE при этом не добавляются.
Каналы также пока не реализованы.

#### Native room-bound `TrustedPairSession` и UniFFI (in-memory)

Поверх существующих native `TrustedPairSession::create`/`join` добавлены
явные `create_room_bound`/`join_room_bound`, принимающие ненулевой `room_id`
отдельно от `group_id`; комната из группы не выводится и fallback на legacy
нет. `room_id` и `group_id` — независимые явные каноничные lowercase non-nil
UUID входы с разной семантикой: равенство их байтов не является обходом
привязки и поэтому не отклоняется отдельной косметической проверкой, а каждое
поле независимо связывается в GroupContext и AAD.

Native UniFFI exports повторяют этот контракт через
`create_room_bound_pair_session` и `join_room_bound_pair_session`
(`createRoomBoundPairSession`/`joinRoomBoundPairSession` в Kotlin): оба требуют
явные каноничные lowercase non-nil `group_id` и `room_id`, отклоняют nil,
uppercase, compact/no-hyphen и прочие неканоничные значения, а также не делают
legacy fallback. Create возвращает `PairSessionCreateResult` с opaque
`PairSession` и bounded Commit/Welcome/RatchetTree. Join возвращает opaque
`PairSession`, принимает protected self/peer `TrustState` JSON, zeroized
32-байтовый wrapping key, 32-байтовый nonzero scope, lowercase 64-символьный
nonzero reference, bounded sealed record, Welcome и ratchet tree; ошибки
типизированы общим `PairSessionException` с фиксированным Display
`trusted pair operation rejected` без деталей и входных данных.

`PairSession::room_bound_context` (Kotlin `roomBoundContext`) возвращает
публичный `RoomBoundContext` только с каноничными lowercase `room_id`,
`group_id`, `self_device_id` и текущей MLS `epoch`; ключи, provider,
credential, trust state и transport state не экспортируются. Getter, `send` и
`decrypt` на каждом вызове заново разбирают текущие protected self/peer
accepted `TrustState` snapshots и требуют их совпадения с сохранённым
snapshot, неизменные roster, keys, peer index и bound GroupContext; изменение
или отзыв trust отклоняется до подписи/ratchet processing без мутации
состояния. Все методы `PairSession` берут внутренний `Mutex` через
nonblocking `try_lock`: занятый или poisoned lock fail-closed, поэтому
reentrant callback не блокирует и не deadlock'ит handle. Getter на legacy
non-room-bound сессии отклоняется без fallback.

- Bound create проверяет подписанную LeafNode capability `0xF101` у
  проверенного peer KeyPackage до создания группы/вызова signer, строит
  `MlsGroupCreateConfig` с `capabilities(room_context_capabilities())` и
  `with_group_context_extensions(construct_room_context_extensions(room_id))`,
  а после создания и после merge проверяет собственный leaf capability
  `0xF101` вместе с GroupContext.
- Bound join восстанавливает sealed KeyPackage и независимо проверяет
  capability `0xF101` локального пакета до расхода staged Welcome; после
  `StagedWelcome::new_from_welcome` проверяет существующий `expected_group_id`
  и `verify_room_context_extensions(staged.group_context().extensions(),
  expected_room_id)` до `into_group`, отклоняя missing/malformed/wrong room и
  неверный strict `RequiredCapabilities` (только `0xF101`, без proposal и
  credential требований). До `into_group` bound join также требует наличия
  `staged.own_leaf_node()` и `staged.welcome_sender()` с capability `0xF101`;
  после `into_group` повторно проверяет собственный leaf capability и
  GroupContext, затем roster identity. Legacy join отклоняет любой
  room-binding extension или `RequiredCapabilities` с требованием `0xF101` в
  аутентичном GroupContext и не принимает bound Welcome; bound join, в свою
  очередь, отклоняет legacy Welcome.
- Bound сессия хранит expected `room_id`; `require_trust` при каждом
  create/decrypt сообщении повторно проверяет собственный leaf capability
  `0xF101` и bound GroupContext вместе с неизменным trust snapshot, roster,
  key/credential, sender/replay, size и LastResort правилами.
- Для bound create/decrypt только: AAD обязан быть strict canonical TLS
  `AadWire` ровно 74 байта (`version=1`, `room_id`, `group_id`, `epoch`,
  `sender_device_id`, `client_message_id`, `content_type=1`) с exact decode из
  `envelope.rs`, ненулевым `client_message_id`, текущим
  `self.group.epoch().as_u64()`, ожидаемыми room/group и sender device
  (`self_device_id` при создании, `peer_device_id` при decrypt). Ошибка AAD
  отклоняется до MLS crypto/ratchet processing; legacy произвольный bounded
  AAD не меняется. Существующая аутентификация AAD, подпись, replay и размеры
  сохранены.
- Ограничения: состояние и Welcome/ratchet по-прежнему только в памяти, без
  durable single-owner storage, atomic sealed-record consumption/journal или
  replay-resistance между перезапусками; caller по-прежнему обязан атомарно
  расходовать/журналировать KeyPackage и хранить состояние. UniFFI exports
  добавлены только для native core: нет WASM exports, Android UI/product
  storage, транспорта/доставки, product UI или активации E2EE, epoch transitions
  через Commit и multi-device/membership оркестрации. Rust и Kotlin host tests
  покрывают реальный two-way bound обмен с каноничной 74-байтовой AAD из UUID
  bytes и epoch getter, публичный metadata getter, отказ при изменении trust,
  wrong room/group, nil и неканоничные входы, отказ legacy join с bound Welcome
  и bound join с legacy Welcome, wrong AAD до успешного decrypt, replay и отказ
  getter на legacy сессии; исходный legacy тест сохранён.

Envelope версии 1 содержит `version`, `room_id`, `group_id`, `epoch`,
`sender_device_id`, `client_message_id`, `content_type` и TLS-serialized MLS
PrivateMessage. Каноничная AAD — TLS-конкатенация полей версии, комнаты, группы,
эпохи, устройства, client-generated ID и типа содержимого (ровно 74 байта).
Клиент проверяет, что дубликаты этих полей совпадают с MLS message и ожидаемой
комнатой.

Каноничная wire-форма v1 фиксирована и совпадает с существующим серверным
`internal/chat/validator/encrypted_envelope.go`: 74-байтная AAD-разметка, затем
беззнаковая big-endian `u32` длина payload (байты 74..78) и ровно непустой
payload; общий размер не больше 64 КиБ. Прежняя Rust-сериализация с QUIC
variable-length `VLBytes` отклоняется; dual-decoding/fallback намеренно
отсутствует, потому что существующий сервер никогда не принимал этот вариант,
а неоднозначный разбор ослабил бы единый контракт.

Серверный `message_id` и sequence нельзя включать в AAD до их выдачи. Они нужны
только для истории и catch-up. `client_message_id` сохраняет идемпотентность
повторной отправки. Replay в другой комнате, с другой эпохой или другим типом
содержимого отклоняется. Сервер проверяет только структурные лимиты и текущее
членство, не пытаясь проверить plaintext.

Application messages используют MLS PrivateMessage. Membership Proposals и
Commits используют подписанные MLS PublicMessage: сервер видит тип, эпоху и
списки Add/Remove для маршрутизации и снятия `membership_pending`, но не может
изменить их без нарушения подписи/transcript hash. Welcome передаётся отдельно.
Произвольные application Proposals в PublicMessage не разрешены.

Коммиты получают серверный порядок. Клиент с stale epoch не перезаписывает
состояние: загружает authoritative commits, применяет их и повторяет свою
proposal/commit только если она ещё допустима. Несовпадение transcript hashes —
ошибка синхронизации с блокировкой отправки, а не автоматический выбор ветки.
Сервер атомарно сохраняет `last_remove_epoch` и отклоняет application message
из более ранней эпохи, если оно поступило после Remove+Commit. Получатель также
отклоняет такое сообщение по серверному sequence, даже если `max_past_epochs`
позволяет его расшифровать. Сообщение, принятое и упорядоченное до Remove,
остаётся старым plaintext эпохи и не отзывается.

Outbox до попытки отправки хранит plaintext только в защищённом хранилище.
Шифрование происходит при отправке под блокировкой комнаты. После шифрования
новое MLS state и запись с **тем же** ciphertext, `client_message_id` и epoch
атомарно сохраняются до сетевого вызова. При потере ответа клиент сначала ищет
`client_message_id` в истории. Если записи нет и Remove не прошёл, повторяет
сохранённый ciphertext; если запись есть, повтор не нужен. После подтверждённого
`stale_epoch` без сохранённого сообщения можно зашифровать текст заново под тем
же ID: существующая запись с другим ciphertext по-прежнему даёт 409. Если исход
первой попытки неизвестен и членство изменилось, автоматического перешифрования
нет — требуется сверка истории либо явное действие пользователя с новым ID.

### Членство и история

**Для E2EE-комнат выбирается clean history.** Новый участник получает Welcome и
только последующие эпохи. Старые ciphertext могут оставаться на сервере, но
исторические ключи ему автоматически не выдаются. Пользователь может вручную
переслать/процитировать выбранный текст в текущей эпохе; массового экспорта
исторических ключей нет.

Добавление устройства требует Add Proposal+Commit+Welcome после проверки device
identity. **Права проверяются у автора каждой Proposal, а не у автора Commit.**
Commit над уже проверенными допустимыми Proposals может выпустить любой
оставшийся участник, включая Commit чужого Remove: MLS запрещает self-Remove, но
не требует совпадения proposal signer и committer. Клиент проверяет `user_id` и
права signer по credential leaves и `vault_chat_room_v1`; ответ сервера нужен
для сетевой авторизации, но не заменяет эту проверку.

- Свои устройства добавляет доверенный leaf того же пользователя. Если такого
  leaf не осталось, recovery существующего участника канала добавляет владелец,
  а в DM — другой текущий участник; оба случая требуют явной сверки нового
  отпечатка. Нового участника канала добавляет только владелец. Начальный Add
  собеседника в DM выполняет создатель, после формирования DM специальной роли
  создателя нет.
- Свои leaves может предложить удалить доверенный leaf владельца аккаунта.
  В канале владелец может предложить Remove любого текущего участника; в DM это
  может сделать любой из двух текущих участников для себя или собеседника.
  Обычный участник канала не может удалить чужое устройство, но может подписать
  собственный Leave/Remove, который коммитит другой оставшийся участник.
- Потеря единственного устройства владельца канала означает read-only до
  миграции в новую комнату: неизменяемый `owner_user_id` не позволяет назначить
  преемника без доверенной подписи. DM после потери устройства восстанавливается
  через Add вторым участником, а не через несуществующего владельца.
- В канале остальные участники доверяют проверке ключа владельцем, а не считают
  её собственной сверкой. UI различает `locally verified` и `verified by owner`.
  В DM recovery-ключ проверяет сам второй участник.

Серверное удаление немедленно закрывает удалённому устройству Auth/Chat и
переводит комнату в `membership_pending`. До применения соответствующего
Remove+Commit **все** клиенты блокируют новые application messages, а сервер
отклоняет их для этой комнаты; Proposals и Commits при этом разрешены. Commit
может выпустить любой оставшийся участник после проверки авторов Proposals, поэтому
offline-инициатор и собственный Leave не блокируют комнату, если online есть хотя
бы один другой участник. Если такого клиента нет, комната остаётся read-only.
Несовпадение server membership и MLS leaves не выбирает одну из сторон молча и не
разрешает отправку. Повторный join — новый Add с новым Welcome, а не выдача
прежних epoch secrets.

Режим `plain`/`e2ee` выбирается при создании комнаты и неизменяем. Нельзя
включить E2EE для существующей истории или незаметно переключить E2EE обратно в
plain. Миграция — создание новой комнаты с явным уведомлением участников.
Смешанные plaintext/ciphertext сообщения в одной комнате запрещены.

### Rotation, потеря и revocation

- Add, Remove и смена device identity требуют нового Commit немедленно.
- Устройство выполняет MLS Update не реже 100 отправленных им сообщений или
  семи активных дней, что наступит раньше; membership operations не ждут этого
  таймера.
- После компрометации сначала отзываются сессии и удаляется устройство, затем
  оставшиеся участники выполняют Update/Commit. Одной серверной записи revoke
  недостаточно для криптографического исключения.
- Потерянное устройство удаляется владельцем с другого доверенного устройства.
  Если доверенных устройств не осталось, account recovery создаёт **новую**
  identity generation. Участники видят предупреждение и должны заново проверить
  ключ; старая история не восстанавливается автоматически.
- `max_past_epochs=5` ограничивает только **опоздавшие** сообщения, полученные
  после Commit. Для offline catch-up сервер отдельно хранит упорядоченные Commits
  и ciphertext до 30 суток, а клиент последовательно применяет все промежуточные
  эпохи без ограничения в пять. При превышении времени или бюджета хранения
  сообщения явно помечаются как недоступные; восстановление выполняется через
  новый Welcome после повторного Add. Клиент не скрывает пропуски и не сбрасывает
  состояние молча.

Компрометация устройства раскрывает его текущее и ещё сохранённое состояние до
удаления. Удалённые секреты прошлых эпох защищены только если хранилище
действительно выполняет необратимое удаление.

### Хранилище и миграции

Приватные ключи и MLS state хранятся в platform keystore/encrypted storage.
Обычные файлы, WebStorage без защиты, Git, логи, push payload и crash reports не
используются для ключей. **MLS state, sender ratchets и epoch secrets не входят в
backup клиента**, browser sync/export или переносимые recovery bundles. Android
сохраняет `allowBackup="false"`; Web не экспортирует и не синхронизирует хранилище
групп. Восстановление создаёт новое устройство и, при отсутствии доверенного
DeviceLink, новую identity generation; доступ возвращается только через новый
Add+Welcome после проверки. Так исключается откат ratchet и воскрешение удалённых
секретов из старой копии. Серверный backup содержит только ciphertext и публичные
device records.

OpenMLS storage считается доверенным и не перепроверяет прочитанное состояние,
поэтому хранилище защищается от подмены и неограниченного копирования. Реализация
`delete_` обязана удалять ключи без истории значений и backup plaintext.

На `(device_id, group_id)` существует только один владелец mutable MLS state.
Web использует origin-wide Web Lock и один dedicated Worker; другие вкладки лишь
отправляют ему запросы и не открывают независимую группу. Android сериализует
операции process-wide lock и OS file lock на случай дополнительного процесса.
Невозможность получить lock блокирует операцию, а не создаёт второй state.

`StorageProvider` синхронный, а IndexedDB асинхронный. Поэтому WASM wrapper
выполняет MLS-операцию над синхронным in-memory write buffer, затем одной
IndexedDB transaction атомарно записывает новое состояние, pending ciphertext и
journal marker. Только после завершения transaction Worker разрешает сетевую
отправку. При ошибке/крахе до commit буфер отбрасывается и загружается последнее
durable state; ciphertext ещё не покидал устройство. При крахе после commit
повторяется именно сохранённый ciphertext. Android выполняет аналогичную
транзакцию синхронного storage до сетевого вызова. Так исключаются SecretReuse из
двух вкладок и повторное использование поколения после незавершённой записи.

Версия схемы хранится отдельно. Миграция выполняется при остановленной MLS
обработке в новый store, с проверкой групп и атомарной заменой. Откат на старую
копию запрещён после первой отправки/обработки новой версией: ratchet state уже
мог измениться. Для OpenMLS 0.9.2 используется self-describing формат; plaintext
migration bundles не пишутся во временные файлы и не попадают в ошибки.

## Модель угроз и видимые метаданные

| Граница | Гарантия | Остаточный риск |
|---|---|---|
| Пассивный сервер/БД/S3 | Видит только ciphertext тела и вложений | Метаданные, размер, тайминг и доступность не скрываются |
| Активный сервер | Не может подписать чужой KeyPackage или прочитать корректно защищённый plaintext при явно проверенных ключах | Может drop/reorder/partition, скрыто исчерпывать last-resort пакеты, скрывать новый DeviceList и пытаться подменить identity; клиент обнаруживает только полученные несовпадения |
| Подмена identity | Domain-separated DeviceLink, монотонные DeviceList, подписи, отпечатки и предупреждения | Первый bootstrap и recovery без второго устройства требуют внешней проверки; offline-клиент может не узнать об отзыве |
| Владелец канала | Только его подписанные Proposals авторизуют membership других пользователей | Владелец или его скомпрометированное устройство может добавить произвольный ключ и читать будущие сообщения; участники доверяют именно этой проверке |
| Скомпрометированное устройство | Remove + новый Update ограничивает будущий доступ после восстановления | Уже полученный plaintext и ciphertext, упорядоченный до Remove, не отзываются; malware вне гарантий MLS |
| Недоверенный input | Строгая TLS-декодировка и проверка AAD; обёртки проверяют бюджеты hex/byte до собственного hex-декодирования/выделения decoded bytes и до явного копирования WASM `Uint8Array`; полученный application plaintext проверяется по бюджету после MLS-расшифровки | DoS внешними/членскими сообщениями ограничивается бюджетами, не устраняется; UniFFI `String`/`Vec` и WASM `&str` уже маршалируются/выделяются до Rust-проверок, поэтому caller/transport должен ограничивать их до FFI |

Сервер по-прежнему видит `user_id`, `room_id`, `group_id`, `device_id`,
membership, epoch, `content_type`, время, размер ciphertext, client IDs, push
`room_id`, IP на Gateway и ошибки доставки. Имена файлов, подписи и текст должны
шифроваться вместе с содержимым.
Анонимность, скрытие социального графа, защита от трафик-анализа и гарантированное
восстановление утерянного plaintext не обещаются.

## Бюджеты первого этапа

| Ресурс | Ограничение |
|---|---|
| Доверенные устройства | 16 на пользователя |
| DeviceList | До 256 trusted+revoked entries, wire ≤ 64 КиБ |
| DeviceLink | TTL ≤ 10 минут; до 32 неистёкших challenge tombstones в durable trust state |
| MLS leaves | 256 на комнату |
| Pair core spike | Один владелец и один добавленный участник; второй Add отклоняется. Create/join: handshake PublicMessage, application PrivateMessage, `max_past_epochs=5` |
| KeyPackages | 16 обычных + 1 last-resort на устройство; срок ≤ 28 суток; при Add остаётся ≥ 24 часов; публикаций ≤ 64/device и ≤ 512/пользователь за rolling 24 часа |
| Сообщение | plaintext ≤ 16 КиБ; envelope ≤ 64 КиБ |
| Membership objects | Commit ≤ 128 КиБ, Welcome ≤ 64 КиБ, RatchetTree ≤ 128 КиБ, ≤ 32 Add в одном Commit |
| Вложение | существующий предел 10 МиБ; отдельная chunking-схема в #200 |
| Опоздавшие сообщения | Не более 5 прошлых эпох относительно уже применённого Commit |
| Offline catch-up | Упорядоченные Commits и ciphertext до 30 суток; ≤ 4096 Commit objects на комнату |
| Неактивность/срок leaf | `membership_pending` через 30 суток неактивности либо за 24 часа до аутентифицированного срока leaf приложения, что раньше; отправки блокируются до Remove+Commit. Неизвестный срок блокирует отправку; Update не продлевает срок автоматически |
| Sender ratchet на leaf/эпоху | До 256 out-of-order сообщений и maximum forward distance 1024; превышение отклоняется без прокрутки |
| Период Update | Сразу после Welcome, затем 100 собственных сообщений или 7 активных дней |
| Обработка | Один lock-владелец на устройство/комнату; durable state и ciphertext до сети; stale commit не запускает неограниченные retries |

Превышение лимитов возвращает явную ошибку. Не создаются неограниченные очереди
KeyPackages, commits, replay или восстановления истории. Превышение offline
retention создаёт явный gap и требует нового Add+Welcome, а не пропуск Commits.

## Отклонённые альтернативы

- **Signal/Double Ratchet.** Зрелый двухсторонний ratchet и официальные Android
  artefacts, но группы и multi-device потребовали бы отдельного Sender Keys
  слоя. Официальный libsignal предназначен для Signal, имеет Node native addon,
  а не поддерживаемый browser WASM API. Отдельный JS-порт на Web дал бы второй
  протокол/реализацию и усложнил interop.
- **mls-rs.** Стандартный MLS, WASM и configurable providers подходят, но на
  дату решения проект прямо указывает отсутствие полного независимого security
  audit. OpenMLS выбран из-за аудита, существующих межбиблиотечных interop tests
  и использования в других приложениях. mls-rs можно добавить позже как второй
  interop oracle, а не второй production state machine.
- **Собственный pairwise E2EE или общий статический group key.** Не даёт
  требуемых membership epochs, FS/PCS и стандартной приёмки; отклонено.
- **Автоматическая выдача исторических ключей новому участнику.** Сохраняет старую
  UI-политику ценой расширения доступа ко всему прошлому и необратимого retention
  ключей. Отклонено в пользу clean history.
- **Смешанный режим в существующей комнате.** Допускает downgrade и неоднозначные
  ожидания UI. Миграция только в новую E2EE-комнату.

## Проверка и gates

1. **Interop spike до product code.** Один Rust/OpenMLS core собирается в WASM и
   Android/Kotlin wrapper. Выбранные `cipher_suite=1` записи из официальных
   `mls-implementations/test-vectors`: `crypto-basics.json`, `secret-tree.json` и
   `message-protection.json`. Обе платформы проверяют известные outputs, а не
   только self-generated round-trip. Первый срез проверяет все шесть секций
   `crypto-basics.json` из OpenMLS `openmls-v0.9.0` (commit
   `3a3e35de3feeca8f6605143c464d5452ae584d43`), SHA-256
   `e42d1ad35b6b863ae5f23093515e34abc24d8008c55336fd978c35fbcf7f9572`:
   `ref_hash`, `expand_with_label`, `derive_secret`, `derive_tree_secret`,
   `sign_with_label` и `encrypt_with_label`. Все JSON structs используют
   `deny_unknown_fields`; повреждение подписи и tree secret имеет отдельные
   регрессии. `secret-tree.json` того же pinned commit проверен на Rust, WASM и
   Kotlin: SHA-256 `08f92e6272452e2c832e32d38e16cf0c4aa28967e47d3842c60bc354c6b67a94`,
   21 case, sender-data, все 574 leaf/generation records. Отдельные регрессии
   отклоняют повреждённый leaf key и unknown fields; вход ограничен 2 МиБ,
   256 leaves и generation 1024. `message-protection.json` того же pinned commit
   (SHA-256 `1d29f6eca12a219f459d9c889488d39694aefc70828fba6be7bface176a81787`, один
   ciphersuite-1 case): общий Rust core проверяет application PrivateMessage и
   public/private proposal; WASM и Kotlin вызывают тот же core. Для application
   PrivateMessage проверяются MLS header, group/epoch binding, sender-data AEAD,
   application ratchet, content AAD, plaintext, нулевой padding и Ed25519 signature.
   Для public proposal проверяются MLS public header, group/epoch, sender Member(1),
   строгое TLS-декодирование ProposalIn, равенство proposal, Ed25519 signature над
   FramedContentTBS (WireFormat::PublicMessage) и membership tag — HMAC
   membership_key над TBS || signature; отсутствующий или несовпадающий tag
   отклоняется. Для private proposal повторно используются sender-data AEAD и
   расшифровка содержимого с handshake ratchet; проверяются ProposalIn, нулевой
   padding, равенство proposal и signature над реконструированным PrivateMessage
   FramedContentTBS с Member(1). Для pinned commit `040100070000` проверяются
   точные body bytes, public/private signature, confirmation tag и membership HMAC;
   другие commit bodies отклоняются как unsupported. Так проверены все секции
   pinned ciphersuite-1 case, но general commit parsing и product/storage acceptance
   остаются отдельными gates, поэтому #198 не закрывается автоматически.
   Текущие векторы проверяют примитивы `openmls_rust_crypto` и нашу кодировку
   MLS-меток, но не межплатформенное MLS-состояние: обе обёртки вызывают один Rust core.
   `test-utils`/`js-test` относятся только к spike и не переносятся в product
   dependency profile.

   Rust фиксируется `rust-toolchain.toml` на 1.94.0, WASM wrapper — wasm-pack
   0.15.1; Gradle вызывает Cargo с `--locked`. До product code добавляются
   `cargo audit`, `cargo deny` и coverage-guided fuzzing всех parser/validator
   entry points. На текущем lockfile review выявило RUSTSEC-2026-0387
   (`crypto-bigint`), -0620 (`curve25519-dalek` 4.1.3), -0330 и -0331
   (`libcrux-kem`). Для ciphersuite 1 заявленная достижимость пока ограничена:
   P-256 не используется, -0620 требует nightly/AVX-512, `libcrux-kem` не входит
   в Linux/WASM build. Это не постоянные ignore: product gate должен заново
   проверить advisory и либо обновить зависимости, либо зафиксировать точечное
   обоснование и срок пересмотра.

   Текущий spike добавляет opaque per-instance `MlsSession` в WASM и
   UniFFI/Kotlin поверх настоящего in-memory MLS-состояния: Add/Welcome,
   PrivateMessage в обоих направлениях, проверку AAD и отклонение tamper/replay.
   Это pair core: создатель и один добавленный участник, второй Add отклоняется
   до изменения состояния группы, а общий multi-member Commit не поддерживается.
   Create и join конфигурации задают `PURE_PLAINTEXT_WIRE_FORMAT_POLICY`
   (handshake/Commits — PublicMessage, application messages — PrivateMessage) и
   `max_past_epochs=5`. Committed acceptance запускает живой Node/WASM Alice и
   Kotlin Bob в обоих направлениях без экспорта приватных ключей, provider или
   group state.
   Обёртки проверяют бюджеты hex/byte inputs до собственного hex-декодирования и
   выделения decoded bytes, а в WASM — до явного копирования `Uint8Array`, и
   обеспечивают изоляцию экземпляров. UniFFI `String`/`Vec` и WASM `&str` уже
   маршалируются/выделяются до Rust-проверок, поэтому caller/transport должен
   ограничивать их до FFI. Размер полученного application plaintext проверяется
   после MLS-расшифровки.

   Это по-прежнему не production E2EE: durable platform storage, Web
   Worker/IndexedDB, Android Keystore, outbox/retry, multi-device и реальный UI
   здесь не реализованы. Эти границы остаются обязательными для #199.

   Воспроизводимые команды spike на Linux (Kotlin использует
   `target/debug/libvault_e2ee.so`):
   ```bash
   cd interop/e2ee
   cargo test --lib --bins --locked --jobs 2
   wasm-pack build --dev --target nodejs --out-dir pkg
   cargo run --locked --example key_package_fixture -- pkg/key_package_fixture.json
   node web_test.mjs
   ../../android/gradlew -p kotlin test --no-daemon --max-workers=2
   ```
   Общий `xmake ci` эти команды пока не запускает, поэтому его receipt не
   заменяет отдельный результат Rust/WASM/Kotlin.
2. **Portable envelope.** Web и Android получают один зафиксированный
   `passive-client-welcome.json`, затем независимо проверяют одинаковый epoch
   authenticator и ciphertext. Неверный room/group/device/client ID, unknown
   version, replay, trailing bytes и другой ciphersuite отклоняются.

   Первый срез общего core кодирует и строго декодирует versioned envelope и
   каноническую AAD в WASM и Kotlin. Wire v1 — 74-байтная AAD, фиксированная
   big-endian `u32` длина и точный непустой payload, всего не больше 64 КиБ.
   Общий synthetic fixture `interop/e2ee/test-vectors/envelope-v1.json`
   проверяется в Rust, серверном Go parser, WASM и Kotlin. Core отклоняет
   прежний QUIC `VLBytes` без fallback, nil идентификаторы, unknown
   version/content type, пустой opaque MLS payload, неверную/огромную длину,
   trailing bytes и любой proper prefix. Тестовый payload не является валидным
   MLS PrivateMessage: сверка дубликатов с реальным MLS message, replay и
   `passive-client-welcome` остаются следующими gates. Этот срез не включает
   product E2EE.
3. **Identity.** Подмена первого/нового device key, отсутствие DeviceLink,
   повторный device ID и revoked KeyPackage не дают доверенного Add. Отдельный
   тест доказывает, что комната с непроверенным leaf не отправляет сообщения;
   Welcome с неизвестным устройству KeyPackage hash отклоняется. DeviceList
   отклоняет rollback и подпись без domain separation; отзыв сохраняет только
   явно перечисленные связанные устройства. Скрытие новой версии сервером
   отображается как остаточный риск, а не проходит за синхронное состояние.
4. **Membership.** Новый/повторный участник не читает прошлые эпохи; обычный
   участник канала не может авторизовать Add/Remove чужих leaves, но другой
   участник может коммитить допустимый чужой Proposal. Тесты покрывают Leave без
   self-Remove, DM recovery, неактивный DM, offline-инициатора и потерю
   единственного устройства владельца канала с явным переходом к новой комнате.
   Новый участник по GroupInfo extension проверяет владельца без старой истории;
   подделка `owner_user_id` и неправомерный Commit отклоняются.
   `membership_pending` не пропускает application messages. Ciphertext старой
   эпохи после Remove отклоняется сервером и получателем; retry сначала сверяет
   историю и никогда молча не меняет ciphertext под существующим ID. Истёкший
   KeyPackage не допускает Add/Welcome. Update после входа, двустороннее
   подтверждение эпохи, текущая авторизация, отдельный аутентифицированный срок
   leaf (без автоматического продления) и Remove до expiry проверяются отдельно.
   Offline catch-up проходит более пяти эпох по сохранённой цепочке;
   опоздавшие сообщения старше пяти эпох отклоняются. Concurrent commits
   восстанавливаются без fork; ratchet generation за пределами бюджета
   отклоняется без выделения памяти под пропущенный диапазон.
5. **Recovery.** Потеря устройства, recovery без старого ключа, offline за пределами
   retention и недоступный KeyPackage service дают понятное состояние UI без
   молчаливого сброса или выдачи старых ключей. Восстановленный backup не
   содержит MLS state/ratchets/epoch secrets и не может возобновить отправку без
   нового Welcome.
6. **Storage.** Crash во время миграции, повторная миграция, запрет rollback после
   использования, отсутствие ключей в логах, client/server backup и browser sync,
   сохранение Android `allowBackup="false"` и проверка delete_ обязательны. Две
   Web-вкладки и два Android-процесса не получают независимый mutable state.
   Fault-injection точки — после MLS mutation до storage commit, после storage
   commit до сети и после сети до ответа: ни одна не допускает SecretReuse,
   потери допустимого ciphertext или неявного rollback.
7. Docs/ADR проходят обычный `xmake ci`; это проверяет отсутствие регрессий
   инфраструктуры, но не объявляет криптографическую приёмку. Для spike
   используется pinned Rust/WASM/Android toolchain.

## Внутренняя выдача одноразового KeyPackage для direct-room

Auth предоставляет внутренний `TakeKeyPackageForRoom` только проверенному
mTLS-клиенту Chat; Gateway и остальные сервисы не имеют доступа к этому RPC.
Auth извлекает пользователя из действующей сессии, проверяет каноническую
идентичность целевого устройства и ожидаемую версию доверия, атомарно
погашает один пакет без fallback или автоматического retry. В Chat отдельная
проверка одним SQL-снимком требует private E2EE direct-room с неизменной парой
и ровно двумя текущими участниками. Chat RPC теперь подключает проверку, выводит собеседника из неизменной пары,
фиксирует бюджет инициатора, вызывает Auth ровно один раз и проверяет метаданные
ответа. Сам RPC разрешён только Gateway с проверенным mTLS. Внешний POST
`/api/v1/rooms/{room_id}/key-packages/take` требует access token, каноничное
устройство и версию доверия, не принимает идентичность собеседника от клиента.
Возвращает ограниченные публичные метаданные и wire, Cache-Control: no-store;
не повторяет запрос автоматически. Необходимо продолжить клиентскую проверку
доверия и Welcome. Production E2EE не активируется этим срезом.

## Бюджет инициатора выдачи KeyPackage

В Chat хранится отдельный журнал допущенных попыток выдачи: не более 32 на
инициатора и не более 4 на пару инициатор–пользователь назначения за последние
24 часа, независимо от комнаты, устройства назначения или версии доверия.
В PostgreSQL все попытки одного инициатора сериализуются транзакционной
advisory-блокировкой; время определяется БД после захвата блокировки.
Разрешение должно быть зафиксировано до обращения к Auth. Оно не возвращается
при недоступности Auth, отсутствии пакета или потере ответа. В журнал не
попадают пакеты, ключи или токены; просроченные записи удаляются при следующей
успешной попытке инициатора, максимум 32 строки на инициатора.
Это ограничение не защищает от коалиции разных скомпрометированных аккаунтов.
Chat RPC использует актёра только из токена и проверяет состав комнаты до резерва. После
включения выдачи откат с удалением журнала обнулит бюджет, поэтому запрещён
без отдельного решения по сохранению ограничений.

## Инициатор Android (в памяти)

`TrustedPairInitiationManager` получает один обычный KeyPackage через
неповторяемый транспорт, сверяет принятую trust-версию, активные записи
устройств, собственный защищённый ключ, метаданные и digest. Native OpenMLS
проверяет пакет и создаёт пару через внешний signer в защищённом хранилище
identity. Сторона получателя использует локальный одноразовый журнал;
двусторонний тест использует реальные native-сессии обоих участников.
Состояние пары остаётся только в памяти, сеть ещё не доставляет Welcome/Commit.
Связка room/group в результате не заменяет обязательное аутентифицированное
GroupContext extension. До его внедрения, постоянного хранения ratchet и
проверки восстановления работающий E2EE-интерфейс не включается.

### Android room-bound адаптер (в памяти)

`TrustedPairInitiationManager.initiateRoomBound` и
`TrustedPairJoinManager.joinRoomBound` подключены к native UniFFI
`createRoomBoundPairSession`/`joinRoomBoundPairSession` без legacy fallback.
Оба явно принимают каноничные lowercase non-nil `room_id` и `group_id`
(а также `peer_device_id`; join дополнительно требует canonical reference),
проверяют их до HTTP-запроса или обращения к журналу и отклоняют nil,
uppercase, compact/no-hyphen и прочие неканоничные значения.
`TrustedPairReceiver.roomBoundContext()` возвращает
только публичные `room_id`, `group_id`, `epoch` и `self_device_id`; на
legacy-сессии getter отклоняется. Bound `send`/`decrypt` требуют каноничный
74-байтовый AAD
`version=1 || room_id[16] || group_id[16] || epoch:u64 big-endian ||
sender_device_id[16] || client_message_id[16] || content_type=1` в network
byte order, а receiver после ошибки `send` закрывается и уничтожает
native-сессию.

`TrustedPairJoinManager.joinRoomBound` атомарно потребляет pending-запись
KeyPackage из локального журнала до native join: успешный join оставляет
consumed tombstone без wire/sealed, а отказ (неверные `room_id`/`group_id`,
legacy/bound Welcome mismatch) тоже оставляет неизменяемый tombstone, поэтому
повтор невозможен без нового пакета. `TrustedPairInitiationTest.kt`
(Robolectric с реальным native core и существующим синтетическим fixture)
проверяет `initiateRoomBound`/`joinRoomBound`, расход журнала, публичный
контекст обоих участников, каноничный 74-байтовый AAD, реальный двусторонний
native encrypt/decrypt, отказ неверных room/group/malformed AAD с
восстановлением после bad decrypt, replay, legacy/bound смешивание Welcome с
tombstone, ошибку send с закрытием receiver и nil/noncanonical prevalidation
до HTTP/журнала. Каждый негативный сценарий использует свежий выданный пакет;
исходные legacy-тесты сохранены.

Ограничения остаются явными: это in-memory адаптер для native core. Он не
доставляет Commit/Welcome/ratchet tree по сети, не хранит MLS group/ratchet
состояние на диске (журнал хранит только одноразовый KeyPackage и
tombstone), не реализует handshake delivery/acknowledgement, durable
single-owner session storage или replay-resistance между перезапусками, не
добавляет Android UI/product storage, WASM exports, epoch transitions,
multi-device/membership оркестрацию и не активирует E2EE; legacy
`initiate`/`join` остаются non-room-bound, а bound-комнаты не включаются в
product UI.

## Последствия и следующие срезы

- #199 использует выбранные wrappers для сообщений; #200 отдельно определяет
  encryption/chunking вложений; #201 — клиентский индекс уже расшифрованных
  сообщений; #202 — миграцию и совместимость.
- E2EE-комнаты не поддерживают серверный search, previews plaintext и чтение
  содержимого администратором. AI-агент из #224 сможет получить текст только как
  явно добавленное доверенное устройство на стороне владельца.
- Calls не становятся E2EE автоматически: DTLS-SRTP и будущий SFU требуют
  отдельного решения. Push остаётся data-only sync hint без текста.
- Первый production rollout запрещён до interop, security review, recovery drills
  и явного отображения clean-history политики в Web/Android.

## Источники

- [RFC 9420: Messaging Layer Security](https://datatracker.ietf.org/doc/html/rfc9420).
- [OpenMLS repository and supported targets](https://github.com/openmls/openmls).
- [OpenMLS WebAssembly requirements](https://book.openmls.tech/user_manual/wasm.html).
- [OpenMLS credentials](https://book.openmls.tech/user_manual/identity.html) и
  [KeyPackages](https://book.openmls.tech/user_manual/create_key_package.html).
- [OpenMLS persistence and storage trust](https://book.openmls.tech/user_manual/persistence.html).
- [OpenMLS 0.9.2 migration](https://book.openmls.tech/user_manual/migration.html).
- [Независимый аудит OpenMLS SRLabs](https://blog.phnx.im/openmls-independent-security-audit/).
- [mls-rs: возможности и security notice](https://github.com/awslabs/mls-rs).
- [libsignal: поддерживаемые пакеты и ограничение использования](https://github.com/signalapp/libsignal).
- [MLS implementations и переносимые test vectors](https://github.com/mlswg/mls-implementations).
