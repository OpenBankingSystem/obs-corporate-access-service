# OBS Corporate Access Service

Java 25, Spring Boot 4.0.11, Spring Data JPA, Spring Security, PostgreSQL 18, Spring gRPC.

Сервіс зберігає корпоративні профілі користувачів: членство `userId + legalEntityId`, статус, строки дії, ролі й точні дозволи. Профіль має власний UUID v7 `profileId`. Auth володіє ідентичністю й сесіями, Corporate — даними компанії, User Profile — персональними реквізитами та налаштуваннями. Прямих читань чужих схем немає.

Реалізовано:

- `GrantMembership`, `ReplaceMembership`, `GetMembership`, `ListMemberships`: надання, повна зміна політики, блокування й термінальне відкликання.
- `ListAccessibleProfiles`, `ResolveProfileAccess`, `CheckProfilePermission`: список компаній, вибір профілю та актуальна перевірка бізнесового дозволу.
- `RegisterRole`, `ReplaceRole`, `GetRole`, `ListRoles`, `ListPermissionDefinitions`: ролі з власними наборами прав для кожної компанії та явний каталог підтримуваних дозволів. VIEWER, OPERATOR, APPROVER, OWNER — редаговані початкові ролі.
- Точні ALLOW/DENY для членства в компанії або конкретного ресурсу. DENY має пріоритет над усіма ролями й ALLOW, невідомі можливості не дозволяються.
- Строки validFrom/validUntil; неактивна компанія або членство не дають доступу.
- Ідемпотентні зміни, revision, транзакційний аудит, захист від конкурентного створення/редагування.
- mTLS, точні workload allowlists і окремі ідентичності для Auth, ресурсних сервісів та адміністративних workflow.
- Узгоджений snapshot членства й поточних визначень ролей у PostgreSQL на кожен запит; актуальний статус компанії через gRPC.
- Власна схема `corporate_access`, Flyway, Actuator health/readiness, Dockerfile та локальний PostgreSQL Compose.

Клієнт перемикає компанію через наявні Auth HTTP маршрути `/api/auth/profiles` і `/api/auth/profiles/select`. Auth переведено на окремий artifact `obs-corporate-access-api` та адресу цього сервісу. Для поточного Corporate є сумісний legacy gRPC adapter; він виконує ту саму політику. Адміністративні зміни доступні довіреному банківському/onboarding workflow, який має перевірити повноваження працівника до виклику. Окремий bank Auth/policy та адміністративний HTTP UI не реалізуються цим сервісом.

## Ролі компанії

Роль — збережене в Access визначення для конкретної `legalEntityId`: назва, набір дозволів, revision та час змін. Назва має формат `[A-Z][A-Z0-9_]*`, довжину до 64 символів і є унікальною всередині компанії. Компанії можуть мати різні права для однакової назви ролі. Membership посилається на назви ролей своєї компанії; кілька ролей об'єднують свої дозволи.

VIEWER, OPERATOR, APPROVER, OWNER створюються для компанії один раз із початковими наборами, описаними в [моделі доступу](docs/access-model.md#ролі-компанії). Кожну з них можна змінити через `ReplaceRole`, включно з порожнім набором прав; повторна ініціалізація не перезаписує зміни. Власні ролі створюються через `RegisterRole`. Спеціального обходу перевірок для OWNER немає.

Ролі містять лише точні grants із 46 підтримуваних пар `featureCode/action`. `ListPermissionDefinitions` повертає цей каталог для адміністративного UI; довільні коди, wildcard, DENY і resource scope в ролях не приймаються. Індивідуальні ALLOW/DENY та ресурсні винятки зберігаються в `MembershipPolicy.overrides`; DENY перемагає незалежно від призначених ролей або окремого ALLOW.

Приклад canonical protobuf JSON для `AccessAdministrationService.RegisterRole`:

```json
{
  "idempotencyKey": "company-a-signature-coordinator-v1",
  "legalEntityId": "01900000-0000-7000-8000-000000000011",
  "name": "SIGNATURE_COORDINATOR",
  "permissions": [
    {"featureCode": "SIGNATURE_MATRIX_READ", "action": "READ"},
    {"featureCode": "SIGNATURE_GROUPS_MANAGE", "action": "MANAGE"},
    {"featureCode": "SIGNATURE_GROUP_MEMBERS_MANAGE", "action": "MANAGE"}
  ]
}
```

`ReplaceRole` повністю замінює список прав і потребує поточної `expectedRevision`. Приклад додає керування черговістю всім членствам із цією роллю:

```json
{
  "idempotencyKey": "company-a-signature-coordinator-v2",
  "legalEntityId": "01900000-0000-7000-8000-000000000011",
  "name": "SIGNATURE_COORDINATOR",
  "expectedRevision": "1",
  "permissions": [
    {"featureCode": "SIGNATURE_MATRIX_READ", "action": "READ"},
    {"featureCode": "SIGNATURE_GROUPS_MANAGE", "action": "MANAGE"},
    {"featureCode": "SIGNATURE_GROUP_MEMBERS_MANAGE", "action": "MANAGE"},
    {"featureCode": "SIGNATURE_ORDER_MANAGE", "action": "MANAGE"}
  ]
}
```

Зміни ролі застосовуються після commit до наступної перевірки права на будь-якій репліці. Revision самого membership при цьому не змінюється; `policyRevision` у рішенні враховує і версію membership, і версії його ролей. Це opaque значення для аудиту, а не дозвіл використовувати старе рішення.

`GetRole` приймає `legalEntityId/name`. `ListRoles` потребує `legalEntityId`, повертає ролі за назвою в лексичному порядку, `pageSize` за замовчуванням 50, максимум 100. `nextPageToken` — остання назва попередньої сторінки; вона не містить секрету й не надає авторизації. Усі п'ять RPC доступні лише `ACCESS_ADMINISTRATORS`; довірений банківський workflow авторизує людину перед викликом. Будь-які права ролі, включно з `ACCESS_MANAGE/MANAGE`, самі по собі не відкривають адміністративні RPC.

## Дозволи матриць підписів

Рішення приймається за конкретною парою `featureCode/action`, поточними визначеннями ролей і членством у компанії. Користувач може отримати керування групами, учасниками, черговістю, правилами погодження або OTP через власну роль, зміну наявної ролі чи індивідуальний `ALLOW`.

| Дозвіл | Дія | Область зміни |
| --- | --- | --- |
| SIGNATURE_MATRIX_READ | READ | Перегляд матриці компанії |
| SIGNATURE_GROUPS_MANAGE | MANAGE | Створення, видалення, кількість і назви груп |
| SIGNATURE_GROUP_MEMBERS_MANAGE | MANAGE | Склад учасників груп |
| SIGNATURE_ORDER_MANAGE | MANAGE | Послідовність, етапи й паралельне підписання |
| SIGNATURE_APPROVAL_RULES_MANAGE | MANAGE | ANY, ALL і кворум груп |
| SIGNATURE_OTP_MANAGE | MANAGE | Вимога OTP під час підписання |

`SIGNATURE_MATRIX_READ/READ` входить у початкові VIEWER, OPERATOR, APPROVER та OWNER. П'ять дозволів керування за замовчуванням входять в OWNER; після редагування кожна роль має саме збережений набір прав. Каталог підтримуваних пар визначений незалежно від будь-якої ролі. Невідомі пари залишаються забороненими.

Правило без `resourceType/resourceId` діє в компанії конкретного membership. Право користувача в компанії A не поширюється на його профіль у компанії B. `DENY` має пріоритет над ролями й `ALLOW`. BLOCKED/REVOKED, завершення строку членства або неактивна компанія відмовляють у доступі навіть за наявності правила. Надання прав матриці не надає `ACCESS_MANAGE/MANAGE`, `PAYMENTS_APPROVE/APPROVE` чи право призначати права іншим користувачам.

Надання відбувається через `AccessAdministrationService.GrantMembership`. Приклад canonical protobuf JSON призначає власну роль `SIGNATURE_COORDINATOR`, створену вище, та окремо додає конкретному користувачу керування OTP:

```json
{
  "idempotencyKey": "coordinator-company-a-signature-otp-v1",
  "userId": "01900000-0000-7000-8000-000000000001",
  "legalEntityId": "01900000-0000-7000-8000-000000000011",
  "policy": {
    "roles": ["SIGNATURE_COORDINATOR"],
    "overrides": [
      {
        "featureCode": "SIGNATURE_OTP_MANAGE",
        "action": "MANAGE",
        "effect": "PERMISSION_EFFECT_ALLOW"
      }
    ]
  }
}
```

Для існуючого профілю використовується `AccessAdministrationService.ReplaceMembership`. Це повна заміна policy: передавайте також дозволи, які треба зберегти. Приклад зберігає власну роль та індивідуальний дозвіл OTP, але забороняє цьому користувачу змінювати черговість, навіть якщо роль це дозволяє:

```json
{
  "idempotencyKey": "coordinator-company-a-signature-order-deny-v2",
  "profileId": "01900000-0000-7000-8000-000000000045",
  "expectedRevision": "1",
  "status": "MEMBERSHIP_STATUS_ACTIVE",
  "policy": {
    "roles": ["SIGNATURE_COORDINATOR"],
    "overrides": [
      {
        "featureCode": "SIGNATURE_OTP_MANAGE",
        "action": "MANAGE",
        "effect": "PERMISSION_EFFECT_ALLOW"
      },
      {
        "featureCode": "SIGNATURE_ORDER_MANAGE",
        "action": "MANAGE",
        "effect": "PERMISSION_EFFECT_DENY"
      }
    ]
  }
}
```

UUID і revision у прикладах потрібно замінити на фактичні значення з Auth/Corporate/Access. Адміністративний RPC потребує окремої ідентичності з `ACCESS_ADMINISTRATORS`; довірений workflow перевіряє повноваження людського виконавця до виклику. Бізнесовий дозвіл матриці сам по собі не дає доступу до цього RPC. Сервіс матриць перевіряє точні дозволи для частин конфігурації, які змінюються.

## Збірка та тести

Для запуску потрібен SunJSSE з `X25519MLKEM768` (перевірено на Temurin 25.0.5.1). [Спільна політика TLS 1.3](../obs-tls/README.md) забороняє класичний обмін ключами. Перед прямим викликом Maven виконайте `mvn -f ../obs-tls/pom.xml install`.

Потрібні Java 25, Maven, Docker і сусідній `obs-auth-service`:

```bash
bash scripts/verify.sh
```

Скрипт встановлює лише Auth API та перевіряє Access. Тести застосовують міграції до ізольованого PostgreSQL 18 і викликають справжній gRPC сервер із mTLS. Перевіряються ізоляція користувачів/компаній, права на ресурс, DENY, строки, відкликання, актуальність рішень між репліками, idempotency, гонки та сумісність legacy. Залежності Auth/Corporate у тестах контрольовані; запуск у вашому середовищі ще потребує конфігурації.

## Запуск

```bash
docker compose up -d
SPRING_PROFILES_ACTIVE=dev java -jar app/target/obs-corporate-access-app-0.1.0-SNAPSHOT.jar
```

Compose запускає тільки PostgreSQL на `127.0.0.1:5436`, база й користувач `obs_access`, пароль `local-access-only` призначений лише локальному оточенню. Перед запуском задайте змінні:

| Змінна | Призначення |
| --- | --- |
| ACCESS_DB_URL | Наприклад jdbc:postgresql://localhost:5436/obs_access |
| ACCESS_DB_USERNAME, ACCESS_DB_PASSWORD | Власний користувач БД |
| ACCESS_TLS_CERTIFICATE, ACCESS_TLS_PRIVATE_KEY, ACCESS_TLS_CA | PEM шляхи для mTLS сервера і вихідних клієнтів |
| ACCESS_CURSOR_KEY | Base64 окремого випадкового 32-byte ключа; спільний для реплік |
| ACCESS_AUTH_ADDRESS | obs-auth-service:9090 за замовчуванням |
| ACCESS_CORPORATE_ADDRESS | obs-corporate-service:9090 за замовчуванням |
| ACCESS_AUTH_CALLERS | Точні SPIFFE URI SAN Auth, comma-separated |
| ACCESS_PROFILE_READERS | Ресурсні сервіси зі зведенням за компаніями людини (`account`, `esign`, `payment`): дозволяє лише `ListAccessibleProfiles` для користувача з перевіреного токена |
| ACCESS_RESOURCE_CALLERS | Точні SPIFFE URI SAN Corporate та інших перевірених ресурсних сервісів |
| ACCESS_ADMINISTRATORS | Окрема SPIFFE ідентичність довіреного workflow керування доступом |
| ACCESS_MEMBER_MANAGERS | SPIFFE URI SAN web/mobile backend компанії для `CompanyMemberService`; не може збігатися з ACCESS_ADMINISTRATORS |
| ACCESS_GRPC_PORT, ACCESS_HTTP_PORT | 9094 та 8084 за замовчуванням |

Адміністративні ідентичності не можуть перетинатися з query-ідентичностями. Порожні allowlists забороняють RPC. Plaintext або локального bypass немає. HTTP порт обслуговує лише health; користувацькі маршрути перемикання належать Auth.

У production слід налаштувати migration job/runtime role, збереження аудиту та очищення idempotency receipts. Image і сервіси в кластер не публікувалися.

- [Підключення, надання доступу та перемикання компанії](docs/integration.md)
- [Контракт, ролі й актуальність рішень](docs/access-model.md)
- [Власники feature codes, прав на рахунки, лімітів і делегування](docs/authorization-boundaries.md)

## Backoffice: адміністративний перелік членств

`AccessAdministrationService.ListMemberships` приймає userId та/або legalEntityId (принаймні один UUID v7, обидва фільтри поєднуються через AND), pageSize 1–100 (default 50), pageToken. Повертає повні AccessMembership з політикою, revision та всіма станами, включно з BLOCKED/REVOKED; існуючий ListAccessibleProfiles залишається клієнтським списком лише доступних компаній. Pagination cursor шифрується окремим контекстом і прив'язаний до обох фільтрів, pageSize та 15-хвилинного строку.

RPC дозволено виключно ACCESS_ADMINISTRATORS. Backoffice має авторизувати працівника до виклику та записати аудит перегляду/зміни без персональних даних. URI цього workload не додавайте до ACCESS_AUTH_CALLERS або ACCESS_RESOURCE_CALLERS. ReplaceMembership зберігає expectedRevision та idempotency, компанія і користувач членства незмінні. BO endpoint з компанією A не може змінювати membership компанії B.

Kafka company migration commands and recovery guarantees: [docs/kafka-migration.md](docs/kafka-migration.md).

## Керування людьми компанії

Корпоративний користувач сам керує людьми своєї компанії через `CompanyMemberService`. Кожна дія має окремий дозвіл каталогу:

| Дія | RPC | Дозвіл |
| --- | --- | --- |
| Перелік людей компанії, всі статуси | ListCompanyMembers | `MEMBERS_READ/READ` |
| Додавання | AddMember | `MEMBERS_ADD/CREATE` |
| Редагування картки (посада тощо) | EditMember | `MEMBERS_EDIT/UPDATE` |
| Оновлення ролей | UpdateMemberRoles | `MEMBERS_UPDATE/UPDATE` |
| Індивідуальні ALLOW/DENY, зокрема на рахунки | ReplaceMemberPermissions | `MEMBERS_PERMISSIONS/MANAGE` |
| Блокування / розблокування | ChangeMemberStatus BLOCK / UNBLOCK | `MEMBERS_BLOCK/MANAGE` / `MEMBERS_UNBLOCK/MANAGE` |
| Перманентний бан | ChangeMemberStatus BAN | `MEMBERS_BAN/MANAGE` |
| Звільнення | ChangeMemberStatus DISMISS | `MEMBERS_DISMISS/MANAGE` |
| Відпустка | SetMemberVacation | `MEMBERS_VACATION/MANAGE` |

Workload (web/mobile backend компанії) входить до `ACCESS_MEMBER_MANAGERS` і передає `actor` — userId, profileId, legalEntityId з перевіреного corporate-context токена, як для `CheckProfilePermission`. Access сам перевіряє в одній транзакції зі зміною: actor — активний член тієї самої компанії й не у відпустці, має потрібний дозвіл, ціль — інша людина. Для всіх дій, що зачіпають доступ, actor має щонайменше все, що має ціль, до й після зміни (на рівні компанії та на кожному ресурсі з ALLOW). Тому HR не заблокує власника, не призначить роль, ширшу за свою, і ніхто не діє над собою.

Редагування картки (`MEMBERS_EDIT`) прав не надає, тому межа делегування до нього не застосовується: звичайний VIEWER із цим дозволом редагує картку будь-кого, крім своєї. Індивідуальні ALLOW/DENY колеги замінює людина з `MEMBERS_PERMISSIONS`: ALLOW — лише в межах власних прав на тому самому scope, DENY — лише колезі, якого вона покриває. Банківський менеджер ставить ті самі винятки через `ReplaceMembership`. `CompanyMember` показує колегу разом із його винятками.

`DISMISSED` закриває профіль, але людину можна знову додати — вона отримає новий profileId, історія лишається. `REVOKED` — перманентний бан: повторне додавання й `GrantMembership` для цієї пари відхиляються. Відпустка `[from, until)` забирає доступ (resolve, check, список компаній) лише на свій час і повертає його сама, без фонових задач; `SetMemberVacation` без періоду завершує її достроково.

`CorporateProfileAccessService.ListEffectivePermissions` повертає людині всю таблицю каталогу з `granted` на рівні компанії — для екрана «мої права». Доступ — як у `CheckProfilePermission` (`ACCESS_RESOURCE_CALLERS`).

Усі `MEMBERS_*` отримує роль OWNER: нові компанії — під час створення ролей, наявні — один раз міграцією V6 (рішення бізнесу від 2026-10-12, виняток із правила «нова можливість не потрапляє в наявні ролі»). Змінені ролі отримали нову revision; права, які компанія потім прибере, міграція не повертає.

## Листування з банком

Звернення в ticket-service належать компанії. `MESSAGES_READ/READ` дозволяє бачити все листування компанії, `MESSAGES_SEND/SEND` — створювати звернення, відповідати, додавати файли й закривати. Ticket-service питає `CheckProfilePermission` на кожен клієнтський запит, тому його workload має бути в `ACCESS_RESOURCE_CALLERS`. Обидва дозволи міграція V6 додала чотирьом стандартним ролям, щоб ніхто не втратив наявного листування; їх можна прибрати через `ReplaceRole`.

## Payroll permissions

Каталог підтримує `PAYROLL:READ`, `PAYROLL:MANAGE`, `PAYROLL:CALCULATE`, `PAYROLL:CREATE_PAYMENTS`. Розрахунок і створення платіжних чернеток — окремі права. Для проєктних обмежень payroll передає `resourceType=PAYROLL_PROJECT` і UUID проєкту як `resourceId`; scoped DENY має пріоритет над рольовим дозволом. Права додаються до явної корпоративної ролі чи membership override через адміністративний контракт; нові permissions не надають доступ автоматично. Workload зарплатного сервісу треба включити до `ACCESS_RESOURCE_CALLERS` для mTLS перевірок членства та прав.


Транзакційний аудит, події, outbox та Kafka relay: [docs/audit.md](docs/audit.md).
