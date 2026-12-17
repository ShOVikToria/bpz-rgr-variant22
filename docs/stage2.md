# 2 АВТОМАТИЗОВАНИЙ АНАЛІЗ ЗАХИЩЕНОСТІ

## 2.1 Конфігурація інструментів статичного аналізу, SCA та сканування секретів

Відповідно до принципу «зсуву ліворуч» (shift-left) та практик захищеного життєвого циклу розроблення (NIST SSDF, OWASP SAMM), виявлення дефектів безпеки має відбуватися автоматизовано на рівні вихідного коду та залежностей ще до розгортання продукту. Згідно з методикою лабораторної роботи 6 і профілем аудиту варіанта № 22 («контроль доступу»), на другому етапі виконано три взаємодоповнювальні види автоматизованого аналізу застосунку OWASP WebGoat `v2026.5` у контейнеризованому середовищі Docker: статичний аналіз коду (SAST), аналіз складу програмного забезпечення з формуванням специфікації SBOM (SCA) та сканування секретів. Конфігурацію застосованих інструментів наведено в таблиці 2.1.

Таблиця 2.1 – Конфігурація інструментів автоматизованого аналізу захищеності

| Вид аналізу | Інструмент (образ Docker) | Область сканування (scope) | Конфігурація / набір правил | Вихідний артефакт |
|---|---|---|---|---|
| SAST | Semgrep (`semgrep/semgrep:latest`) | Модулі Java: `container`, `lessons/idor`, `lessons/missingac`, `lessons/jwt`, `lessons/spoofcookie`, `lessons/hijacksession` (106 файлів) | Власне правило `rules/java_access_control.yml` + реєстри `p/java`, `p/jwt` | `scans/semgrep.json` |
| SCA / SBOM | Trivy (`aquasec/trivy:latest`) | Зібраний артефакт застосунку `webgoat/webgoat:v2026.5` (`--pkg-types library`) | Формат `--format cyclonedx` (SBOM) та `--scanners vuln` (пошук CVE) | `scans/sbom.json`, `scans/sca_trivy.json` |
| Пошук секретів | Gitleaks (`zricethezav/gitleaks:latest`) | Увесь вихідний код і ресурси `webgoat/src/main` | Стандартний набір правил (`--no-git`, регулярні вирази й ентропія) | `scans/gitleaks.json` |

Для виявлення дефектів контролю доступу, специфічних для каркаса Spring Boot та бібліотеки `jjwt`, розроблено власне YAML-правило Semgrep у файлі `rules/java_access_control.yml`:

```yaml
rules:
  - id: rgr-v22-java-missing-method-ac
    languages: [java]
    severity: ERROR
    message: >
      Контролер обробляє станозмінний HTTP-запит (@PostMapping/@PutMapping/@DeleteMapping)
      без декларативної анотації авторизації (@PreAuthorize/@Secured/@RolesAllowed) або
      виконує небезпечний розбір JWT без обов'язкової перевірки підпису (.parse()).
      Порушення контролю доступу (CWE-862, CWE-639, CWE-347).
    metadata:
      cwe:
        - "CWE-862: Missing Authorization"
        - "CWE-639: Authorization Bypass Through User-Controlled Key"
        - "CWE-347: Improper Verification of Cryptographic Signature"
      owasp:
        - "A01:2021 - Broken Access Control"
      category: security
    pattern-either:
      - patterns:
          - pattern: |
              @$MAPPING(...)
              $RET $METHOD(...) { ... }
          - metavariable-regex:
              metavariable: $MAPPING
              regex: ^(PostMapping|PutMapping|DeleteMapping)$
          - pattern-not: |
              @PreAuthorize(...)
              $RET $METHOD(...) { ... }
          - pattern-not: |
              @Secured(...)
              $RET $METHOD(...) { ... }
          - pattern-not: |
              @RolesAllowed(...)
              $RET $METHOD(...) { ... }
      - pattern: Jwts.parser().setSigningKey(...).parse(...)
```

Правило `rgr-v22-java-missing-method-ac` реалізує два патерни пошуку через `pattern-either`. Перша гілка знаходить усі станозмінні методи контролерів (`@PostMapping`, `@PutMapping`, `@DeleteMapping`), які не захищено на рівні методу анотаціями Spring Security / Jakarta (`@PreAuthorize`, `@Secured`, `@RolesAllowed`). Друга гілка виявляє небезпечний виклик `Jwts.parser().setSigningKey(...).parse(...)`, який, на відміну від `parseClaimsJws(...)`, приймає непідписані JWT-токени із заголовком `"alg": "none"` (CWE-347). Поєднання власного правила зі стандартними наборами `p/java` та `p/jwt` дало змогу перевірити 106 Java-файлів у межах профілю аудиту без жодної помилки парсингу.

[ВСТАВИТИ СКРИНШОТ: Вивід команд PowerShell із запуском Semgrep у Docker (видно кількість просканованих файлів 106, запущених правил 61 і знайдених 31 знахідку, включно з власним правилом rgr-v22-java-missing-method-ac)]

Рисунок 2.1 – Запуск статичного аналізу коду (SAST) за допомогою Semgrep із власним YAML-правилом

Для аналізу складу програмного забезпечення (SCA) використано сканер Trivy із прапором `--pkg-types library` на образі `webgoat/webgoat:v2026.5`, що забезпечує точний облік фактично упакованих у `webgoat.jar` залежностей Maven без змішування з системними пакетами базової ОС. Сформований артефакт `scans/sbom.json` відповідає стандарту **CycloneDX 1.7** та містить **228 компонентів** і **229 графів залежностей**.

[ВСТАВИТИ СКРИНШОТ: Вивід команд PowerShell із запуском Trivy у Docker (генерація scans/sbom.json у форматі CycloneDX і scans/sca_trivy.json) та перевіркою кількості компонентів SBOM (228)]

Рисунок 2.2 – Результати аналізу складу ПЗ (SCA) та формування специфікації SBOM у форматі CycloneDX

Сканування секретів виконано інструментом Gitleaks (`zricethezav/gitleaks:latest`) за вихідним кодом і ресурсами `webgoat/src/main` (6,77 МБ), а всі сирі JSON-звіти трьох сканерів оброблено скриптом `tools/parse_scans.py` із формуванням зведеного файлу `reports/scans_summary.txt`.

[ВСТАВИТИ СКРИНШОТ: Вивід команд PowerShell із запуском Gitleaks (14 знахідок) та агрегатора python tools/parse_scans.py зі зведеною статистикою за трьома видами аналізу]

Рисунок 2.3 – Результати сканування секретів Gitleaks та агрегованого парсингу звітів у `parse_scans.py`

## 2.2 Зведена таблиця знахідок та результати тріажу

Сирі звіти автоматизованих сканерів не є кінцевим результатом аудиту, оскільки статичні аналізатори та пошукові регулярні вирази часто генерують хибнопозитивні спрацювання (False Positives, FP) — наприклад, на маршрутах автентифікації, навчальних вікторинах або прикладах у документації. Для кожної зі **100 знахідок** (31 знахідка Semgrep, 55 уразливостей залежностей Trivy SCA та 14 спрацювань Gitleaks) виконано ручний тріаж із перевіркою відповідного фрагмента вихідного коду чи конфігурації.

Критерії віднесення знахідки до **істинної (TP)** або **хибнопозитивної (FP)**:
- для SAST: знахідка вважається **TP**, якщо кінцева точка змінює критичний стан або права без перевірки повноважень чи приймає непідписаний/неперевірений токен; і **FP**, якщо це публічна форма логіну/реєстрації, тренувальна форма перевірки текстової відповіді чи маршрут із реалізованою перевіркою сесії/власника;
- для SCA: знахідка вважається **TP**, якщо вразлива бібліотека реально входить до складу робочого застосунку та її вразливий компонент досяжний; і **FP**, якщо вектор атаки вимагає механізму, вимкненого в конфігурації WebGoat (наприклад, TLS/HTTP2 SNI або HTTP DIGEST автентифікація);
- для Gitleaks: знахідка вважається **TP**, якщо секрет, ключ або пароль жорстко закодовано у виконуваному коді Java або JS; і **FP**, якщо збіг припадає на маркер формату PEM (`-----BEGIN PRIVATE KEY-----`) чи ілюстративний текст документації (`.adoc`).

Зведені результати автоматизованого аналізу та тріажу подано в таблиці 2.2 (знахідки `D-09`–`D-43` бібліотеки `xstream 1.4.5` згруповано за рівнем критичності із зазначенням усіх 35 ідентифікаторів CVE для збереження компактності).

Таблиця 2.2 – Зведена таблиця знахідок автоматизованого аналізу та результати тріажу

| № | Інструмент | Правило / CVE / CWE | Розташування (файл:рядок або пакет) | Рівень | Вердикт | Технічне обґрунтування |
|---|---|---|---|---|---|---|
| S-01 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `container/mailbox/MailboxController.java:58` (`POST /mail`) | ERROR | **FP** | У `WebSecurityConfig` спеціально дозволено `POST /mail` для доставки листів уроками через `RestTemplate` без сесії; читання (`GET /mail`) захищено автентифікацією. |
| S-02 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `container/mailbox/MailboxController.java:67` (`DELETE /mail`) | ERROR | **TP** | Метод `deleteAllMail()` видаляє всі записи поштової скриньки без перевірки ролі чи власника повідомлень. |
| S-03 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `container/users/RegistrationController.java:36` (`POST /register.mvc`) | ERROR | **FP** | Публічний маршрут самостійної реєстрації нових користувачів (`permitAll()`); перевірка привілеїв до створення акаунта не застосовна. |
| S-04 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/hijacksession/HijackSessionAssignment.java:41` (`POST /HijackSession/login`) | ERROR | **FP** | Маршрут входу до уроку доступний кожному користувачеві; справжня вразливість міститься в генераторі `hijack_cookie`, а не в анотації контролера. |
| S-05 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/idor/IDORDiffAttributes.java:26` (`POST /IDOR/diff-attributes`) | ERROR | **FP** | Навчальний ендпоїнт перевірки текстової відповіді здобувача, не звертається до захищених об’єктів чи привілеїв. |
| S-06 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-639) | `lessons/idor/IDOREditOtherProfile.java:40` (`PUT /IDOR/profile/{userId}`) | ERROR | **TP** | Відсутня перевірка належності `userId` поточному `authUserId` і дозволено перезапис поля `role` із тіла `UserProfile` (IDOR + Mass Assignment, CWE-639, CWE-915). |
| S-07 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/idor/IDORLogin.java:47` (`POST /IDOR/login`) | ERROR | **FP** | Кінцева точка автентифікації облікового запису `tom` у межах уроку; декларативна роль на вході не потрібна. |
| S-08 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-639) | `lessons/idor/IDORViewOwnProfileAltUrl.java:32` (`POST /IDOR/profile/alt-path`) | ERROR | **FP** | У тілі методу наявні явні перевірки `idor-authenticated-as` та збігу сегмента URL з `authUserId`. |
| S-09 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/JWTDecodeEndpoint.java:20` (`POST /JWT/decode`) | ERROR | **FP** | Навчальна форма перевірки декодування токена користувачем; критичний стан не змінюється. |
| S-10 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/JWTQuiz.java:24` (`POST /JWT/quiz`) | ERROR | **FP** | Ендпоїнт перевірки відповідей теоретичного тесту без операцій над привілеями. |
| S-11 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/JWTRefreshEndpoint.java:49` (`POST /JWT/refresh/login`) | ERROR | **FP** | Точка первинного входу для отримання JWT та refresh-токена за логіном і паролем. |
| S-12 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/JWTRefreshEndpoint.java:83` (`POST /JWT/refresh/checkout`) | ERROR | **FP** | Авторизація виконується за заголовком `Authorization: Bearer`, а не через роль сесії; дефект парсера зафіксовано окремо в `S-13`. |
| S-13 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-347) | `lessons/jwt/JWTRefreshEndpoint.java:91` (`Jwts.parser()...parse(...)`) | ERROR | **TP** | Метод `.parse()` замість `.parseClaimsJws()` приймає непідписаний токен з `"alg": "none"`, дозволяючи обійти автентифікацію. |
| S-14 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/JWTRefreshEndpoint.java:108` (`POST /JWT/refresh/newToken`) | ERROR | **FP** | Авторизація запиту базується на парі токенів у заголовку і JSON-тілі; сама вразливість перевірки підпису винесена в `S-15`. |
| S-15 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-347) | `lessons/jwt/JWTRefreshEndpoint.java:121` (`Jwts.parser()...parse(...)`) | ERROR | **TP** | Виклик `.parse()` при оновленні токена допускає обробку непідписаних токенів `"alg": "none"`. |
| S-16 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/JWTSecretKeyEndpoint.java:59` (`POST /JWT/secret`) | ERROR | **FP** | Метод коректно перевіряє підпис через `.parseClaimsJws(token)` (рядок 63) і перевіряє клейм `admin`; відсутність `@PreAuthorize` зумовлена логікою токена. |
| S-17 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-347) | `lessons/jwt/JWTVotesEndpoint.java:141` (`getVotes`, `.parse(...)`) | ERROR | **TP** | Небезпечний розбір `access_token` через `.parse()` дозволяє підробити клейм `"user"` без підпису й отримати дані `Views.UserView`. |
| S-18 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/JWTVotesEndpoint.java:167` (`POST /JWT/votings/{title}`) | ERROR | **FP** | Доступ контролюється токеном `access_token` з cookie; сам дефект обходу підпису в цьому методі відображено в `S-19`. |
| S-19 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-347) | `lessons/jwt/JWTVotesEndpoint.java:177` (`vote`, `.parse(...)`) | ERROR | **TP** | Виклик `.parse()` дозволяє накручувати лічильник голосів від імені будь-якого користувача без підпису. |
| S-20 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/JWTVotesEndpoint.java:192` (`POST /JWT/votings`, `resetVotes`) | ERROR | **TP** | Адміністративна дія скидання голосів не захищена роллю Spring Security і покладається лише на вразливий розбір cookie-токена. |
| S-21 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-347) | `lessons/jwt/JWTVotesEndpoint.java:200` (`resetVotes`, `.parse(...)`) | ERROR | **TP** | Метод `.parse()` приймає підроблений токен з `"alg": "none"` та `"admin": true`, дозволяючи несанкціоноване скидання всіх голосів. |
| S-22 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/claimmisuse/JWTHeaderJKUEndpoint.java:40` (`POST /JWT/jku/follow/{user}`) | ERROR | **FP** | Демонстраційна заглушка, яка повертає статичний рядок і не змінює прав або даних БД. |
| S-23 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/claimmisuse/JWTHeaderJKUEndpoint.java:49` (`POST /JWT/jku/delete`) | ERROR | **TP** | Привілейована операція видалення/скидання не захищена авторизацією та довіряє довільному ключу з заголовка `jku`. |
| S-24 | Semgrep | `tainted-url-host` (CWE-918) | `lessons/jwt/claimmisuse/JWTHeaderJKUEndpoint.java:57` (`new URL(jku.asString())`) | ERROR | **TP** | Неперевірений URL із заголовка `jku` токена передається в `JwkProviderBuilder`, створюючи SSRF і можливість підсунути власний публічний ключ. |
| S-25 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:48` (`POST /JWT/kid/follow/{user}`) | ERROR | **FP** | Демонстраційна заглушка без доступу до привілейованих даних або БД. |
| S-26 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:57` (`POST /JWT/kid/delete`) | ERROR | **TP** | Відсутня авторизація Spring Security, а заголовок `kid` конкатенується в SQL-запит вибору ключа підпису (CWE-862, CWE-89). |
| S-27 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/missingac/MissingFunctionACHiddenMenus.java:26` (`POST /access-control/hidden-menu`) | ERROR | **FP** | Форма перевірки розв’язку завдання на виявлення прихованих пунктів меню в HTML. |
| S-28 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/missingac/MissingFunctionACUsers.java:76` (`POST /access-control/users`) | ERROR | **TP** | Метод `addUser()` не перевіряє права поточного суб’єкта та дозволяє створити користувача з `"admin": true` у таблиці `access_control_users` (CWE-862, CWE-269). |
| S-29 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/missingac/MissingFunctionACYourHash.java:34` (`POST /access-control/user-hash`) | ERROR | **FP** | Форма перевірки знайденого студентом SHA-256 хешу, не змінює стан БД. |
| S-30 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/missingac/MissingFunctionACYourHashAdmin.java:37` (`POST /access-control/user-hash-fix`) | ERROR | **TP** | У коді міститься коментар `// if not admin then return 403`, однак перевірка ролі повністю відсутня. |
| S-31 | Semgrep | `rgr-v22-java-missing-method-ac` (CWE-862) | `lessons/spoofcookie/SpoofCookieAssignment.java:40` (`POST /SpoofCookie/login`) | ERROR | **FP** | Маршрут первинної автентифікації; дефект полягає в оборотному шифруванні cookie у `EncDec.java`, а не у відсутності `@PreAuthorize`. |
| D-01 | Trivy SCA | `CVE-2026-89407` (CWE-400, CWE-1333) | `com.fasterxml.jackson.core:jackson-core` `2.21.5` | HIGH (7.5) | **TP** | Бібліотека Jackson 2 підключена у `pom.xml` (зокрема в `JWTVotesEndpoint`) і вразлива до ReDoS при розборі JSON. |
| D-02 | Trivy SCA | `CVE-2026-89425` (CWE-400, CWE-770) | `com.fasterxml.jackson.core:jackson-core` `2.21.5` | HIGH (7.5) | **TP** | Необмежене зростання буфера `StringBuilder` при обробці некоректних JSON-токенів (DoS); потребує оновлення до `2.21.7+`. |
| D-03 | Trivy SCA | `CVE-2026-68497` (CWE-400, CWE-1333) | `com.fasterxml.jackson.core:jackson-databind` `2.21.5` | HIGH (7.5) | **TP** | Необмежений розбір числових полів у Jackson 2 викликає навантаження на ЦП (DoS); виправлено в `2.21.6+`. |
| D-04 | Trivy SCA | `CVE-2026-91776` (CWE-400) | `com.fasterxml.jackson.core:jackson-databind` `2.21.5` | HIGH (7.5) | **TP** | Необмежене зростання кешу в `TypeDeserializerBase`; потребує оновлення до `2.21.7+`. |
| D-05 | Trivy SCA | `CVE-2026-91777` (CWE-400) | `com.fasterxml.jackson.core:jackson-databind` `2.21.5` | HIGH (7.5) | **TP** | Квадратична складність обробки forward-reference у Jackson 2 (DoS); виправлено в `2.21.7+`. |
| D-06 | Trivy SCA | `CVE-2026-19032` (CWE-470, CWE-610) | `com.fasterxml.jackson.core:jackson-databind` `2.21.5` | MEDIUM (5.3) | **TP** | Неконтрольоване розв’язання URI-схем при десеріалізації `Path`; потребує оновлення до `2.21.6+`. |
| D-07 | Trivy SCA | `CVE-2026-83557` (CWE-502, CWE-915) | `com.fasterxml.jackson.core:jackson-databind` `2.21.5` | MEDIUM (5.6) | **TP** | Обхід шляхів через неповну валідацію типів у десеріалізаторі Jackson 2; безпосередньо пов’язано з безпекою десеріалізації об’єктів. |
| D-08 | Trivy SCA | `CVE-2013-7285` (CWE-78) | `com.thoughtworks.xstream:xstream` `1.4.5` | CRITICAL (9.8) | **TP** | Навмисно застаріла версія `xstream 1.4.5` явно вказана в `pom.xml` і викликається у `VulnerableComponentsLesson.java:42` (`xstream.fromXML(payload)`), уможливлюючи RCE. |
| D-09..D-30 | Trivy SCA | 22 CVE рівня HIGH: `CVE-2016-3674`, `CVE-2017-7957`, `CVE-2020-26217`, `CVE-2021-21341`, `CVE-2021-29505`, `CVE-2021-39139`, `CVE-2021-39141`, `CVE-2021-39144`..`39154`, `CVE-2021-43859`, `CVE-2022-40151`, `CVE-2022-41966`, `CVE-2024-47072` (CWE-502, CWE-94, CWE-918) | `com.thoughtworks.xstream:xstream` `1.4.5` | HIGH (7.5–8.8) | **TP** | Усі 22 вразливості RCE/SSRF/XXE/DoS у `xstream 1.4.5` досяжні через `xstream.fromXML(payload)` без налаштованого білого списку дозволених класів (вимагає оновлення до `1.4.21+` або `setupDefaultSecurity`). |
| D-31..D-43 | Trivy SCA | 13 CVE рівня MEDIUM: `CVE-2020-26258`, `CVE-2020-26259`, `CVE-2021-21342`..`21351`, `CVE-2021-39140` (CWE-502, CWE-918, CWE-73) | `com.thoughtworks.xstream:xstream` `1.4.5` | MEDIUM (5.3–6.5) | **TP** | Додаткові гаджети небезпечної XML-десеріалізації (SSRF, видалення файлів, нескінченний цикл) у `xstream 1.4.5`, досяжні через відкритий десеріалізатор. |
| D-44 | Trivy SCA | `CVE-2025-48924` (CWE-674) | `org.apache.commons:commons-lang3` `3.14.0` | MEDIUM (6.5) | **TP** | Бібліотека підключена у `pom.xml`; неконтрольована рекурсія при передачі глибоких вкладених типів усувається оновленням до `3.18.0`. |
| D-45 | Trivy SCA | `CVE-2026-65182` (CWE-284, CWE-863) | `org.apache.tomcat.embed:tomcat-embed-core` `11.0.24` | CRITICAL (9.1) | **TP** | Вбудований сервер Tomcat 11.0.24 обробляє всі HTTP-запити; дефект некоректного контролю доступу (CWE-863) дозволяє обійти обмеження безпеки (фікс у `11.0.25`). |
| D-46 | Trivy SCA | `CVE-2026-65637` (CWE-20) | `org.apache.tomcat.embed:tomcat-embed-core` `11.0.24` | CRITICAL (9.8) | **FP** | Вразливість стосується обходу суворої перевірки SNI у HTTP/2 поверх TLS; у конфігурації WebGoat `server.ssl.enabled=false` (лише HTTP/1.1), тому вектор недосяжний. |
| D-47 | Trivy SCA | `CVE-2026-65905` (CWE-294) | `org.apache.tomcat.embed:tomcat-embed-core` `11.0.24` | CRITICAL (9.8) | **FP** | Повторна атака в аутентифікаторі HTTP DIGEST; у `WebSecurityConfig` використовується `formLogin` та `oauth2Login`, а DIGEST-автентифікацію не ввімкнено. |
| D-48 | Trivy SCA | `CVE-2026-68525` (CWE-863) | `org.apache.tomcat.embed:tomcat-embed-core` `11.0.24` | CRITICAL (9.1) | **TP** | Обхід FORM-автентифікації для несанкціонованого доступу (CWE-863) безпосередньо зачіпає активний механізм `formLogin()` у `WebSecurityConfig` (фікс у `11.0.25`). |
| D-49 | Trivy SCA | `CVE-2026-89407` (CWE-400, CWE-1333) | `tools.jackson.core:jackson-core` `3.1.5` | HIGH (7.5) | **TP** | Jackson 3 використовується Spring Boot 4 за замовчуванням для всього HTTP-шару JSON; вразливий до ReDoS (фікс у `3.1.7+`). |
| D-50 | Trivy SCA | `CVE-2026-89425` (CWE-400, CWE-770) | `tools.jackson.core:jackson-core` `3.1.5` | HIGH (7.5) | **TP** | Вразливість DoS через зростання `StringBuilder` на пошкоджених JSON-токенах у HTTP-парсері Spring Boot 4 (фікс у `3.1.7+`). |
| D-51 | Trivy SCA | `CVE-2026-68497` (CWE-400, CWE-1333) | `tools.jackson.core:jackson-databind` `3.1.5` | HIGH (7.5) | **TP** | Надмірне використання ЦП при розборі великих чисел у запитах `@RequestBody` (фікс у `3.1.6+`). |
| D-52 | Trivy SCA | `CVE-2026-91776` (CWE-400) | `tools.jackson.core:jackson-databind` `3.1.5` | HIGH (7.5) | **TP** | Необмежене зростання кешу `TypeDeserializerBase` при розборі поліморфних JSON-даних (фікс у `3.1.7+`). |
| D-53 | Trivy SCA | `CVE-2026-91777` (CWE-400) | `tools.jackson.core:jackson-databind` `3.1.5` | HIGH (7.5) | **TP** | Квадратична деградація продуктивності JSON-парсера при forward-reference (фікс у `3.1.7+`). |
| D-54 | Trivy SCA | `CVE-2026-19032` (CWE-470, CWE-610) | `tools.jackson.core:jackson-databind` `3.1.5` | MEDIUM (5.3) | **TP** | Неконтрольоване розв’язання URI при десеріалізації `Path` у Jackson 3 (фікс у `3.1.6+`). |
| D-55 | Trivy SCA | `CVE-2026-83557` (CWE-502, CWE-915) | `tools.jackson.core:jackson-databind` `3.1.5` | MEDIUM (5.6) | **TP** | Обхід обмежень шляху через неповну перевірку типів у `jackson-databind` 3.1.5 (фікс у `3.1.6+`). |
| G-01 | Gitleaks | `generic-api-key` (CWE-798) | `lessons/challenges/challenge7/Assignment7.java:36` | HIGH | **TP** | У Java-коді жорстко закодовано секрет скидання пароля адміністратора `ADMIN_PASSWORD_LINK = "375afe1104f4a487a73823c50a9292a2"`. |
| G-02 | Gitleaks | `private-key` (CWE-798) | `lessons/cryptography/CryptoUtil.java:49` | HIGH | **FP** | Рядок `"-----BEGIN PRIVATE KEY-----\n"` використовується лише як PEM-заголовок при форматуванні згенерованого в пам’яті `KeyPair`, а не як жорсткий ключ. |
| G-03 | Gitleaks | `private-key` (CWE-798) | `lessons/cryptography/CryptoUtil.java:137` | HIGH | **FP** | Метод `getPrivateKeyFromPEM` видаляє службовий заголовок `"-----BEGIN PRIVATE KEY-----"` з вхідного рядка; реального секрету немає. |
| G-04 | Gitleaks | `generic-api-key` (CWE-798) | `lessons/jwt/JWTRefreshEndpoint.java:45` | HIGH | **TP** | У коді класу жорстко задано обліковий пароль користувача `PASSWORD = "bm5nhSkxCXZkKRy4"`. |
| G-05 | Gitleaks | `generic-api-key` (CWE-798) | `lessons/jwt/JWTRefreshEndpoint.java:46` | HIGH | **TP** | Жорстко закодований симетричний ключ підпису JWT `JWT_PASSWORD = "bm5n3SkxCX4kKRy4"` у Java-класі (CWE-798, CWE-321). |
| G-06 | Gitleaks | `generic-api-key` (CWE-798) | `lessons/securitymisconfiguration/ActuatorExposureTask.java:28` | HIGH | **TP** | Жорстко закодований ключ `LEAKED_API_KEY = "INTERNAL-API-KEY-987"` у коді контролера, що повертається в JSON-відповіді. |
| G-07 | Gitleaks | `jwt` (CWE-798) | `resources/lessons/jwt/documentation/JWT_libraries_assignment.adoc:7` | INFO | **FP** | Статичний навчальний приклад непідписаного JWT (`alg: none`) у текстовій документації уроку. |
| G-08 | Gitleaks | `jwt` (CWE-798) | `resources/lessons/jwt/documentation/JWT_libraries.adoc:28` | INFO | **FP** | Відомий тестовий токен із публічної специфікації `jwt.io` (`John Doe`) у документації `.adoc`. |
| G-09 | Gitleaks | `jwt` (CWE-798) | `resources/lessons/jwt/documentation/JWT_libraries.adoc:40` | INFO | **FP** | Демонстраційний приклад непідписаного JWT (`alg: none`) у документації `.adoc`. |
| G-10 | Gitleaks | `jwt` (CWE-798) | `resources/lessons/jwt/documentation/JWT_libraries.adoc:56` | INFO | **FP** | Повторний ілюстративний фрагмент документації з прикладом вразливого заголовка JWT. |
| G-11 | Gitleaks | `generic-api-key` (CWE-798) | `resources/lessons/jwt/documentation/JWT_refresh.adoc:32` | INFO | **FP** | Демонстраційний JSON-приклад відповіді `refresh_token` у документації `.adoc`, не є робочим секретом. |
| G-12 | Gitleaks | `jwt` (CWE-798) | `resources/lessons/jwt/documentation/JWT_signing_solution.adoc:35` | INFO | **FP** | Приклад розв’язку з застарілим демонстраційним токеном (2020 р.) у документації уроку. |
| G-13 | Gitleaks | `jwt` (CWE-798) | `resources/lessons/jwt/images/logs.txt:2` | INFO | **FP** | Навчальний файл із прикладом старого логу (2018 р.) для вправи декодування JWT, не використовується для автентифікації. |
| G-14 | Gitleaks | `generic-api-key` (CWE-798) | `resources/lessons/jwt/js/jwt-refresh.js:10` | HIGH | **TP** | Жорстко закодований пароль `"bm5nhSkxCXZkKRy4"` у клієнтському JS-файлі, доступному будь-якому відвідувачу вебсторінки. |

## 2.3 Аналіз результатів автоматизованого аналізу та формування переліку вразливостей для ручної перевірки

Узагальнені кількісні показники тріажу за всіма трьома видами аналізу зведено в таблиці 2.3.

Таблиця 2.3 – Зведена статистика результатів автоматизованого аналізу та частка хибнопозитивних спрацювань

| Вид аналізу / інструмент | Усього знахідок | Істинні (TP) | Хибнопозитивні (FP) | Частка FP, % |
|---|---|---|---|---|
| SAST (Semgrep: власне правило + `p/java`, `p/jwt`) | 31 | 13 | 18 | 58,1 % |
| SCA (Trivy: бібліотеки `webgoat.jar`) | 55 | 53 | 2 | 3,6 % |
| Сканування секретів (Gitleaks) | 14 | 5 | 9 | 64,3 % |
| **Разом за етапом 2** | **100** | **71** | **29** | **29,0 %** |

Аналіз результатів дає змогу сформулювати такі ключові висновки:

1. **Ефективність та обмеження власного SAST-правила**: правило `rgr-v22-java-missing-method-ac` успішно виявило 12 реальних дефектів контролю доступу й перевірки підпису JWT (`S-02`, `S-06`, `S-13`, `S-15`, `S-17`, `S-19`, `S-20`, `S-21`, `S-23`, `S-26`, `S-28`, `S-30`), а вбудований набір `p/java` доповнив їх знахідкою SSRF/JKU (`S-24`). Водночас висока частка FP у SAST (58,1 %) є очікуваною, оскільки синтаксичний аналіз не розрізняє, які `@PostMapping`-маршрути є формами автентифікації чи тестами-вікторинами, а які — привілейованими операціями.
2. **«Сліпа зона» SAST щодо горизонтального IDOR та `@GetMapping` маршрутів**: статичний аналіз за шаблонами не виявив вразливостей читання чужих даних у `GET /IDOR/profile/{userId}` (`IDORViewOtherProfile.java`) та `GET /access-control/users` (`MissingFunctionACUsers.java:usersService()`), оскільки ці методи використовують безпечний за семантикою HTTP-метод `GET`, а перевірка права власності (`userId.equals(authUserId)`) залежить від бізнес-логіки сесії `LessonSession`, а не від небезпечної функції-sink. Це підтверджує необхідність ручного аудиту на етапі 3.
3. **Критичні знахідки SCA та SBOM**: специфікація `sbom.json` (CycloneDX 1.7, 228 компонентів) зафіксувала використання небезпечно застарілої залежності `xstream 1.4.5` (36 CVE, включно з `CVE-2013-7285`, CVSS 9.8) та вбудованого контейнера сервлетів `tomcat-embed-core 11.0.24`, де дві з чотирьох критичних уразливостей (`CVE-2026-65182` і `CVE-2026-68525`, CVSS 9.1, CWE-863) безпосередньо стосуються обходу контролю доступу й FORM-автентифікації. Оскільки загальна частка CVSS ≥ 7.0 серед істинних знахідок SCA суттєво перевищує поріг 7.0, критерій проходження CI/CD має блокувати реліз до оновлення `tomcat-embed-core` (`11.0.25+`), `jackson-core`/`jackson-databind` (`2.21.7+` / `3.1.7+`) та обмеження десеріалізації `xstream`.
4. **Секрети в коді vs. документації**: Gitleaks виявив 5 реальних жорстко закодованих секретів у коді Java/JS (`G-01`, `G-04`, `G-05`, `G-06`, `G-14`), які вимагають перенесення до захищеної конфігурації середовища, тоді як 9 спрацювань (64,3 %) виявилися прикладами в документації `.adoc` або технічними рядками парсингу PEM. Також зауважено, що слабкий словниковий секрет `JWT_PASSWORD = TextCodec.BASE64.encode("victory")` у `JWTVotesEndpoint.java:39` оминає стандартні правила ентропії Gitleaks, що було зафіксовано в моделі загроз (`T-08`) ще на етапі 1.

На основі синтезу результатів **Етапу 1** (модель загроз) та **Етапу 2** (автоматизований аналіз + аналіз «сліпих зон» SAST) сформовано перелік із **п’яти пріоритетних уразливостей контролю доступу** для ручного підтвердження експлуатованості на Етапі 3, виправлення та регресійного тестування на Етапі 4:
1. **V1 (T-01, `S-28`) — Відсутність функціонального контролю доступу під час створення адміністратора** (`POST /access-control/users` та `GET /access-control/users` у `MissingFunctionACUsers.java`, CWE-862 / CWE-269).
2. **V2 (T-02, `S-20`, `S-21`) — Обхід перевірки підпису JWT (`alg: none`) та несанкціоноване адміністративне скидання голосів** (`POST /JWT/votings` у `JWTVotesEndpoint.java`, CWE-347 / CWE-862).
3. **V3 (T-03, `S-06`) — Небезпечне пряме посилання на об’єкт (IDOR) та Mass Assignment при редагуванні чужого профілю** (`PUT /IDOR/profile/{userId}` у `IDOREditOtherProfile.java`, CWE-639 / CWE-915).
4. **V4 (T-04, «сліпа зона» SAST) — Горизонтальний IDOR під час перегляду профілю іншого користувача** (`GET /IDOR/profile/{userId}` у `IDORViewOtherProfile.java`, CWE-639).
5. **V5 (T-06 / T-08, прогалина контролю доступу на основі куків/токенів) — Підробка автентифікаційної cookie `spoof_auth` через оборотне кодування** (`POST /SpoofCookie/login` у `SpoofCookieAssignment.java` та `EncDec.java`, CWE-565 / CWE-327).
