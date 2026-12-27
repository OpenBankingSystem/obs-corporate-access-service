# Модель і правила доступу

Один персональний userId може мати корпоративні профілі в кількох компаніях. Таблиця memberships має унікальну пару user_id + legal_entity_id. UUID v7 генерується в Access лише для profile_id і власних технічних записів. Чужі user/company IDs перевіряються через їхні API, без FK до чужих схем.

Membership зберігає статус ACTIVE/BLOCKED/REVOKED, policy, valid_from/valid_until, revision і час змін. Початок строку включний, кінець виключний: validFrom <= now < validUntil. Відсутня межа означає необмежений строк із цього боку. Дати й політика нормалізуються до мікросекунд PostgreSQL.

Spring Data JPA з @Version і pessimistic lock захищає Replace; ідемпотентність і унікальність створення серіалізуються PostgreSQL advisory locks у транзакції. Mutation receipt, зміна й аудит записуються атомарно. RPC до залежностей не утримують транзакцію чи row lock.

## Ролі компанії

Role definition зберігається в Access і належить одній `legalEntityId`. Назва відповідає `[A-Z][A-Z0-9_]*`, має до 64 символів і є унікальною в компанії. `AccessRole` містить набір grants `RolePermission`, revision, createdAt і updatedAt. Ролі з однаковою назвою в різних компаніях незалежні. Membership зберігає посилання на визначення ролей своєї компанії; відсутня в цій компанії роль відхиляється під час призначення.

Чотири ролі нижче створюються один раз для кожної компанії. Це редаговані початкові визначення, а не спеціальні ролі з правами в коді перевірки. `VIEWER + ...` у таблиці описує початковий список grants; ролі не успадковують одна одну під час наступних змін.

| Роль | Дозволи |
| --- | --- |
| VIEWER | CORPORATE_DETAILS_READ/READ, ACCOUNTS_READ/READ, PAYMENTS_READ/READ, DOCUMENTS_READ/READ, SIGNATURE_MATRIX_READ/READ, ACQUIRING_READ/READ |
| OPERATOR | VIEWER + PAYMENTS_CREATE/CREATE, PAYMENTS_UPDATE/UPDATE, PAYMENTS_SEND/SEND, PAYMENTS_CANCEL/CANCEL, DOCUMENTS_CREATE/CREATE, ACQUIRING_REFUND/CREATE |
| APPROVER | VIEWER + PAYMENTS_APPROVE/APPROVE |
| OWNER | OPERATOR + APPROVER + ACCESS_MANAGE/MANAGE + п'ять дозволів керування матрицею підписів + BUDGETS_READ/READ, BUDGETS_MANAGE/MANAGE, ACQUIRING_MANAGE/MANAGE |

`RegisterRole` створює будь-яку роль із підтримуваними grants у цільовій компанії. `ReplaceRole` повністю замінює список grants за `expectedRevision`, включно з порожнім списком; VIEWER, OPERATOR, APPROVER і OWNER змінюються за тим самим правилом. Повторна ініціалізація компанії не відновлює змінені початкові grants. Ролі можна поєднати: їхні grants об'єднуються. OWNER не має wildcard або обходу DENY. ACCESS_MANAGE — бізнесовий дозвіл майбутнього корпоративного workflow; він сам по собі не дозволяє адміністративний gRPC, який потребує окремого workload.

`GetRole` знаходить визначення за company/name. `ListRoles` вимагає company, має pageSize default 50 / maximum 100 і повертає ролі лексично за назвою. `pageToken` — остання назва з попередньої сторінки, звичайний курсор продовження без секрету або авторизації. Усі сторінки є адміністративним запитом у явно заданій компанії. `ListPermissionDefinitions` приймає порожній запит і повертає 46 явних підтримуваних пар для UI. Додавання бізнесового feature потребує розширення контрольованого каталогу, створення ролі цього не робить.

П'ять окремих пар керування: `SIGNATURE_GROUPS_MANAGE/MANAGE`, `SIGNATURE_GROUP_MEMBERS_MANAGE/MANAGE`, `SIGNATURE_ORDER_MANAGE/MANAGE`, `SIGNATURE_APPROVAL_RULES_MANAGE/MANAGE`, `SIGNATURE_OTP_MANAGE/MANAGE`. Це початкові grants OWNER; можна включити будь-яку пару в будь-яку роль або надати її окремим ALLOW у membership. Керування групами не надає керування складом, черговістю, правилами чи OTP автоматично; кожна частина перевіряється окремо. Права матриці також не надають ACCESS_MANAGE чи PAYMENTS_APPROVE. [Приклади ролей](../README.md#ролі-компанії) та [призначення й індивідуальних винятків](../README.md#дозволи-матриць-підписів).

Перевірка дозволу враховує повний userId/profileId/legalEntityId, активне членство, строки й ACTIVE статус компанії. Невідповідний або чужий профіль повертає allowed=false без реквізитів компанії. Невідомий коректно сформований feature/action відхиляється рішенням allowed=false; некоректний формат запиту — INVALID_ARGUMENT. Дозволи на платежі не замінюють MFA/signing purpose, ліміти, maker/checker та інші правила сервісу операцій.

## Статуси й відпустка

ACTIVE і BLOCKED можна змінювати. REVOKED — перманентний бан: профіль закритий, і пара user + company лишається зайнятою назавжди. DISMISSED — звільнення: профіль закритий, але частковий унікальний індекс не враховує DISMISSED, тож людину можна додати знову з новим profileId. Відпустка зберігається як `vacation_from/vacation_until`; поки `vacation_from <= now < vacation_until`, resolve, check і список компаній відмовляють, після закінчення доступ повертається без жодної зміни запису.

## Делеговане керування людьми

`CompanyMemberService` виконує дії корпоративного користувача (actor) над колегами. Порядок у транзакції: idempotency lock → lock ролей компанії → shared lock membership actor і exclusive lock membership цілі в порядку profileId. Потім перевірки: actor належить заявленій компанії, активний і не у відпустці, має `MEMBERS_*` дію на рівні компанії; ціль — інша людина цієї компанії з актуальною revision і не закрита; для дій, що зачіпають доступ, actor покриває всі дозволи цілі до й після зміни (`PolicySnapshot.covers`: кожна пара каталогу на рівні компанії та кожен ресурс із ALLOW). `EditMember` змінює лише картку й межі делегування не має. `ReplaceMemberPermissions` повністю замінює overrides колеги: результат має лишитися в межах прав actor, тож ALLOW можливий лише на те, що actor має сам на тому самому scope. Відмова не розкриває, яка саме перевірка не пройшла, крім `DELEGATION_LIMIT_EXCEEDED` і `SELF_MANAGEMENT_DENIED`.

## Винятки

`RolePermission` містить лише featureCode/action, які надаються членствам цієї компанії з призначеною роллю. DENY і resource scope в role definition відсутні. `PermissionRule` у membership містить точну пару featureCode/action, ALLOW або DENY, а також обидва resourceType/resourceId чи жодного. Ролі й overrides приймають лише 41 пар явного підтримуваного каталогу, незалежного від визначень ролей. Невідомі ролі своєї компанії, wildcard та неповний resource scope відхиляються.

Виняток без ресурсу застосовується до компанії; виняток із ресурсом — лише до цієї точної пари. DENY має пріоритет над будь-якими ролями та ALLOW незалежно від порядку правил. Приклад заборони зміни певного платежу:

```json
{
  "roles": ["OPERATOR"],
  "overrides": [{
    "featureCode": "PAYMENTS_UPDATE",
    "action": "UPDATE",
    "effect": "PERMISSION_EFFECT_DENY",
    "resourceType": "PAYMENT",
    "resourceId": "payment-123"
  }]
}
```

Сервіс операції повинен передавати правильний scope цільового ресурсу, отриманий із власної бізнесової моделі. Entity-scope запит не є перевіркою права на конкретний платіж. Release/Ops toggles не створюють права й не обходять перевірку.

## Доступ до карток

Каталог містить `CARDS/READ`, `CARDS/ISSUE`, `CARDS/MANAGE` та `CARDS/TOKENIZE`. Card Management перевіряє поточне членство й відповідний дозвіл перед кожною операцією. Перегляд та керування конкретною карткою використовують `CARD/cardId`; список, видача та токенізація — `CARDS/clientId`. Нові пари потрібно явно додати до потрібних company roles або membership overrides. Банківські callbacks та розкриття PAN потребують окремих workload allowlists у Card Management.

## Актуальність ролей і відкликання

Кожен resolve/check читає membership і всі його поточні role definitions в одному repeatable-read snapshot PostgreSQL. Потім перевіряється актуальний стан компанії через gRPC поза транзакцією. Позитивні рішення та скомпільовані grants не кешуються між запитами.

Після commit зміна ролі впливає на наступну перевірку всіх membership, які її використовують, на всіх репліках. Власна revision membership при зміні role definition залишається незмінною. `policyRevision` рішення охоплює версію membership та назви/версії його ролей; поточний формат `m:<membershipRevision>:r:<sha256(role names + revisions)>`, довжина до 128 символів. Споживач зберігає це як opaque audit version і повторно перевіряє право для кожної захищеної операції.

Зміна статусу, строків або індивідуальних overrides теж застосовується після commit. Уже авторизований паралельний запит не скасовується розподіленим блокуванням. При несправності сховища або Corporate stale positive fallback відсутній.

## Workload security й аудит

Auth callers можуть list/resolve профілів; resource callers — resolve/check; administrators — grant/replace/get/list членств, register/replace/get/list ролей і list каталогу дозволів. Адміністратори мають окремі workload identities, без перетину з query allowlists. При порожній конфігурації всі RPC заборонені. Сертифікат має один однозначний SPIFFE URI SAN, виданий довіреним CA; CN і userId metadata не використовуються.

Audit events записують workload, дію, цільове членство або company/role, попередню/нову revision, fingerprint запиту й час. Мутація ролі, її idempotency receipt і аудит атомарні. Токенів або паролів немає в API керування доступом. Передавання перевіреного людського actor окремим контрактом ще не визначене: довірений bank workflow перевіряє повноваження працівника до будь-якого адміністративного виклику й має власний аудит цієї перевірки. Це не повний bank staff permission service.

Compatibility adapter має той самий guard і реєстр, з obs.corporate.v1 лише для поточного Corporate. Нові споживачі мають використовувати canonical obs.access.v1.
