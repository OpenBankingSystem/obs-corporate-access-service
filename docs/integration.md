# Підключення корпоративного доступу

Дата: 2026-10-09. Публічний artifact `ua.obs:obs-corporate-access-api:0.1.0-SNAPSHOT`, proto `obs.access.v1`. Синхронна взаємодія — gRPC із mTLS.

## Напрямки викликів

| Викликач → власник | RPC / дозвіл |
| --- | --- |
| Access → Auth | GetIdentityStatus; workload Access у AUTH_IDENTITY_READERS |
| Access → Corporate | ReadClient; workload Access у CORPORATE_READERS |
| Auth → Access | ListAccessibleProfiles, ResolveProfileAccess; workload Auth у ACCESS_AUTH_CALLERS |
| Card Management → Access | ResolveProfileAccess, CheckProfilePermission; workload Card Management у ACCESS_RESOURCE_CALLERS |
| Corporate → Access | ResolveProfileAccess, CheckProfilePermission; workload Corporate у ACCESS_RESOURCE_CALLERS |
| Bank/onboarding workflow → Access | GrantMembership, ReplaceMembership, GetMembership, ListMemberships; окрема ідентичність у ACCESS_ADMINISTRATORS |
| Web/mobile backend компанії → Access | CompanyMemberService від імені корпоративного користувача; ACCESS_MEMBER_MANAGERS. ListEffectivePermissions — ACCESS_RESOURCE_CALLERS |
| Ticket → Access | ResolveProfileAccess у режимі auth-context і CheckProfilePermission `MESSAGES_READ`/`MESSAGES_SEND` на кожен клієнтський запит; ACCESS_RESOURCE_CALLERS |
| Bank/onboarding workflow → Access | RegisterRole, ReplaceRole, GetRole, ListRoles, ListPermissionDefinitions; та сама адміністративна ідентичність |

Ресурсний сервіс отримує userId/profileId/legalEntityId з перевіреного Auth-контексту. Знання UUID і самого mTLS недостатньо для браузерного користувача: ці RPC доступні лише визначеним довіреним workloads, які відповідають за перевірку токена, сесії та прив'язку до цільового ресурсу. Довільні заголовки userId або role не є підтвердженням прав.

Для Auth задайте `AUTH_ACCESS_ADDRESS=obs-corporate-access-service:9094`. Старий AUTH_CORPORATE_ADDRESS залишено fallback для конфігурації, протокол Auth уже canonical obs.access.v1.

Для клієнтського Corporate задайте `CORPORATE_HTTP_CLIENT_PERMISSIONS=dns:///obs-corporate-access-service:9094` разом із клієнтським Auth endpoint і його mTLS-конфігурацією. Поточний obs.corporate.v1 контракт обслуговується compatibility adapter у Access. Не використовуйте цей endpoint як банківський permission service: bank-повноваження працівників мають окремого власника.

При запуску всіх сервісів на одному localhost задайте різні порти, наприклад Auth gRPC 9090, Corporate gRPC 9092, Access gRPC 9094. Тоді ACCESS_AUTH_ADDRESS=localhost:9090, ACCESS_CORPORATE_ADDRESS=localhost:9092, AUTH_ACCESS_ADDRESS=localhost:9094, а клієнтський permission target Corporate — localhost:9094. Імена мають відповідати DNS SAN серверних сертифікатів.

## Налаштувати ролі компанії

Довірений банківський workflow спочатку авторизує працівника для цільової компанії, потім викликає адміністративний API. Ролі корпоративного користувача не замінюють цю перевірку й не відкривають адміністративні RPC. UI може отримати доступні 41 пар через `ListPermissionDefinitions` з порожнім protobuf JSON `{}`; довільні business features не реєструються через API ролей.

Для перегляду ролей компанії викликайте `ListRoles`:

```json
{
  "legalEntityId": "01900000-0000-7000-8000-000000000011",
  "pageSize": 50
}
```

`pageSize=0` означає default 50, допустима явна межа — 1–100. Ролі повертаються лексично за назвою. Для продовження передайте `nextPageToken` як `pageToken` із тією самою цільовою компанією; token є звичайною останньою назвою ролі попередньої сторінки. Він не містить секрету, не авторизує компанію й не обходить вимогу `ACCESS_ADMINISTRATORS`. Конкретне визначення можна прочитати через `GetRole` із `legalEntityId/name`.

Для кожної компанії один раз створюються редаговані VIEWER, OPERATOR, APPROVER та OWNER. Власну роль можна додати через `RegisterRole`, а будь-яку роль, включно з початковими, змінити через `ReplaceRole`. Назва — `[A-Z][A-Z0-9_]*`, до 64 символів; визначення з такою самою назвою в іншій компанії незалежне. `RolePermission` містить лише точний `featureCode/action`; DENY та resource scopes належать індивідуальним membership overrides.

Мутації потребують `idempotencyKey`, заміна також поточної `expectedRevision`. `ReplaceRole.permissions` — повний новий набір: передайте збережені grants разом із доданими; порожній список забирає всі grants ролі. Повторна ініціалізація не перезаписує змінених ролей. [Canonical protobuf JSON реєстрації та заміни ролі](../README.md#ролі-компанії).

Після commit нові перевірки прав використовують актуальне визначення ролі без перепризначення її користувачам. Revision membership не змінюється, але `policyRevision` у resolve/check включає поточні версії його ролей. Не парсьте значення й не використовуйте його замість нової перевірки доступу. Для конфлікту версії перечитайте `GetRole`, сформуйте повний новий список grants і новий idempotency key.

## Додати доступ людини до компанії

Довірений workflow спочатку отримує userId через Auth provisioning, створює персональний профіль, знаходить або створює компанію в Corporate. До списку доступних профілів потрапляють лише ACTIVE компанії; доступ можна призначити до їх активації, але використання ще заборонене.

Виклик `obs.access.v1.AccessAdministrationService/GrantMembership`:

```json
{
  "idempotencyKey": "customer-company-access-1",
  "userId": "01900000-0000-7000-8000-000000000001",
  "legalEntityId": "01900000-0000-7000-8000-000000000011",
  "policy": {
    "roles": ["VIEWER"],
    "positionDisplayName": "Бухгалтер"
  }
}
```

userId і legalEntityId у прикладі ілюстративні; передайте реальні ID від їхніх власників. Access перевіряє існування й стан identity та існування компанії поза транзакцією БД. Повертається AccessMembership із новим profileId, ACTIVE, revision=1. Повтор того самого caller/key/payload повертає первинну відповідь. Інший payload із тим самим ключем — FAILED_PRECONDITION. Інше створення тієї самої пари userId/companyId — ALREADY_EXISTS. Для зміни використовуйте ReplaceMembership.

У `policy.roles` можна передати будь-які визначені ролі цієї компанії, включно з власними. Назва не є правом сама по собі: після редагування VIEWER її користувачі отримують саме нові grants. `policy.overrides` додає індивідуальні ALLOW або обмежує grants через DENY, який має пріоритет над усіма призначеними ролями й ALLOW. Роль компанії A не використовується для membership компанії B. [Приклад власної ролі з індивідуальним дозволом та DENY](../README.md#дозволи-матриць-підписів).

## Перемикання компанії

1. Клієнт завершує Auth login/MFA й отримує базовий access token з audience obs-client-profiles.
2. `GET /api/auth/profiles` із Bearer base token повертає доступні профілі та opaque profileReference. Внутрішні UUID у UI не передаються.
3. `POST /api/auth/profiles/select` із тим самим base token та тілом `{"profileReference":"<значення зі списку>"}` повторно перевіряє членство в Access.
4. Auth видає токен obs-corporate-api з перевіреними user/profile/company. Для іншої компанії клієнт повторює select з іншим profileReference й базовим токеном.
5. Corporate перевіряє токен у Auth, актуальне членство та CORPORATE_DETAILS_READ/READ у Access перед читанням картки.

Для POST застосовується чинна Auth CSRF-політика; браузер отримує CSRF token через `/api/auth/csrf` і надсилає його в указаному headerName. Базовий токен потрібен для списку й наступного перемикання; вибраний corporate token призначений для корпоративних операцій. Налаштування refresh/cookie залишаються в Auth.

Список профілів має pageSize 0 / 50 за замовчуванням, максимум 100, cursor із TTL 15 хвилин, прив'язаний до користувача й розміру сторінки. При великій кількості недоступних компаній сторінка може бути неповною або порожньою з nextPageToken; клієнт продовжує, доки cursor не порожній. Список є поточним представленням, а select повторно перевіряє доступ.

## Блокування й редагування

`ReplaceMembership` повністю замінює статус і політику, потребує idempotencyKey та expectedRevision. Передайте всі потрібні roles, overrides, строки й positionDisplayName; пропущені поля політики очищаються.

```json
{
  "idempotencyKey": "block-access-1",
  "profileId": "<profileId із GrantMembership>",
  "expectedRevision": "1",
  "status": "MEMBERSHIP_STATUS_BLOCKED",
  "policy": {"roles": ["VIEWER"], "positionDisplayName": "Бухгалтер"}
}
```

BLOCKED можна повернути до ACTIVE новою зміною. REVOKED — термінальне відкликання й перманентний бан: профіль не можна реактивувати, а людину — додати до компанії знову. DISMISSED (звільнення) теж закриває профіль, але людину можна додати знову з новим profileId. Нові запити перевірки після commit бачать зміну, включно з іншими репліками сервісу. Уже авторизований запит, який одночасно виконується в іншому сервісі, не скасовується розподіленим блокуванням.

Недоступність Access або Corporate не дозволяє новий контекст/операцію. При ABORTED / REVISION_CONFLICT перечитайте GetMembership і сформуйте новий запит із новою версією й ключем. Управління людськими bank-повноваженнями, каталогом працівників, UI та їхнім Auth — окремий наступний сценарій; адміністративний workload цього сервісу не надає користувачу банківські повноваження автоматично.
