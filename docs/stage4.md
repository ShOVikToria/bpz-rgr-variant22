# 4 УСУНЕННЯ ВРАЗЛИВОСТЕЙ ТА РЕГРЕСІЙНЕ ТЕСТУВАННЯ

На четвертому етапі роботи для кожної з п’яти підтверджених уразливостей контролю доступу (`V1`–`V5`) розроблено та інтегровано мінімально інвазивні, але системні виправлення у вихідному коді OWASP WebGoat `v2026.5` (пакети `missingac`, `jwt`, `idor`, `spoofcookie`), написано набір автоматизованих регресійних тестів на базі JUnit 5 та Spring `MockMvc`, виконано контрольне порівняння проходження тестів і повторного прогону інструментів аналізу у станах «до» та «після».

## 4.1 Усунення вразливості V1 – Авторизація та безпечний DTO у `MissingFunctionACUsers`

Першопричиною `V1` (CWE-862, CWE-269) була відсутність перевірки ролі адміністратора в методах `listUsers()`, `usersService()` та `addUser()`, а також пряме прив’язування доменної сутності `User` із відкритим полем `admin`. Для усунення дефекту реалізовано:
- окремий обмежений об’єкт передавання даних `CreateUserRequest` (`username`, `password`) без булевого поля `admin` (захист від Mass Assignment, CWE-915);
- допоміжний метод перевірки повноважень `isCurrentUserAdmin(String username)`, що звертається до `userRepository.findByUsername(username)`;
- обов’язкову серверу перевірку `isCurrentUserAdmin(username)` у `listUsers()` (викидає `ResponseStatusException(HttpStatus.FORBIDDEN)`), `usersService()` (повертає `403 Forbidden`) та `addUser()` (анотація `@PreAuthorize("isAuthenticated()")`, перевірка `isCurrentUserAdmin(username)` і примусове створення користувача з `admin = false` за принципом найменших привілеїв).

```java
// CreateUserRequest.java (DTO без поля admin)
@Data
public class CreateUserRequest {
  private String username;
  private String password;
}

// MissingFunctionACUsers.java (виправлені фрагменти)
@GetMapping(path = {"access-control/users"}, consumes = "application/json")
@ResponseBody
public ResponseEntity<List<DisplayUser>> usersService(@CurrentUsername String username) {
  if (!isCurrentUserAdmin(username)) {
    return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
  }
  return ResponseEntity.ok(
      userRepository.findAllUsers().stream()
          .map(user -> new DisplayUser(user, PASSWORD_SALT_ADMIN))
          .collect(Collectors.toList()));
}

@PostMapping(path = {"access-control/users", "access-control/users-admin-fix"},
    consumes = "application/json", produces = "application/json")
@PreAuthorize("isAuthenticated()")
@ResponseBody
public ResponseEntity<User> addUser(
    @CurrentUsername String username, @RequestBody CreateUserRequest request) {
  if (!isCurrentUserAdmin(username)) {
    return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
  }
  User created = new User(request.getUsername(), request.getPassword(), false);
  userRepository.save(created);
  return ResponseEntity.ok(created);
}
```

## 4.2 Усунення вразливості V2 – Обов’язкова перевірка JWS-підпису та стійкий ключ у `JWTVotesEndpoint`

Для усунення `V2` (CWE-347, CWE-798) у `JWTVotesEndpoint.java`:
- видалено жорстко закодований слабкий ключ `TextCodec.BASE64.encode("victory")` і впроваджено метод `loadOrGenerateSecret()`, який зчитує секрет зі змінної середовища `JWT_VOTING_SECRET` або генерує криптографічно стійкі 512 біт ентропії через `SecureRandom`;
- усі три виклики небезпечного парсера `.parse(accessToken)` у методах `getVotes()`, `vote()` і `resetVotes()` замінено на єдиний метод `parseVerifiedClaims(accessToken)`, що використовує `.parseClaimsJws(accessToken)` та явно перевіряє алгоритм `"HS512"`, відхиляючи непідписані токени (`"alg": "none"`) із винятком `JwtException`;
- для cookie `access_token` у `login()` встановлено прапорець `HttpOnly`.

```java
private static String loadOrGenerateSecret() {
  String envSecret = System.getenv("JWT_VOTING_SECRET");
  if (envSecret != null && !envSecret.isBlank()) {
    return envSecret;
  }
  byte[] randomBytes = new byte[64];
  new SecureRandom().nextBytes(randomBytes);
  return Base64.getEncoder().encodeToString(randomBytes);
}

private static Claims parseVerifiedClaims(String accessToken) {
  Jws<Claims> jws = Jwts.parser().setSigningKey(JWT_PASSWORD).parseClaimsJws(accessToken);
  if (!SignatureAlgorithm.HS512.getValue().equals(jws.getHeader().getAlgorithm())) {
    throw new JwtException("Unexpected JWT signing algorithm");
  }
  return jws.getBody();
}
```

## 4.3 Усунення вразливості V3 – Перевірка власника та DTO без поля `role` в `IDOREditOtherProfile`

Для нейтралізації горизонтального IDOR (CWE-639) і Mass Assignment (CWE-915) у модулі редагування профілів створено обмежений DTO `ProfileUpdateRequest` із єдиним полем `color` (без `userId`, `role` та `isAdmin`), а в `IDOREditOtherProfile.java` додано обов’язкову серверу перевірку відповідності `authUserId.equals(userId)`:

```java
// ProfileUpdateRequest.java
@Data
public class ProfileUpdateRequest {
  private String color;
}

// IDOREditOtherProfile.java
@PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
@ResponseBody
public ResponseEntity<AttackResult> completed(
    @PathVariable("userId") String userId, @RequestBody ProfileUpdateRequest updateRequest) {
  String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
  if (authUserId == null || !authUserId.equals(userId)) {
    return ResponseEntity.status(HttpStatus.FORBIDDEN)
        .body(failed(this).output("Access denied: cannot modify another user's profile").build());
  }
  UserProfile currentUserProfile = new UserProfile(authUserId);
  if (updateRequest != null && updateRequest.getColor() != null) {
    currentUserProfile.setColor(updateRequest.getColor());
  }
  userSessionData.setValue("idor-updated-own-profile", currentUserProfile);
  return ResponseEntity.ok(
      success(this)
          .feedback("idor.edit.profile.success2")
          .output(currentUserProfile.profileToMap().toString())
          .build());
}
```

Зауважимо, що анотації `@PreAuthorize` не застосовано до `AssignmentEndpoint`-класів (`IDOREditOtherProfile`, `JWTVotesEndpoint`, `SpoofCookieAssignment`), оскільки контейнерний клас `CourseConfiguration` при старті вимагає прямого класу без CGLIB-проксі; авторизацію забезпечено явною перевіркою на рівні контролера й глобальним фільтром `WebSecurityConfig` (модернізацію `CourseConfiguration` винесено в план пріоритету `P2` розділу 5).

## 4.4 Усунення вразливості V4 – Горизонтальний контроль доступу в `IDORViewOtherProfile`

У класі `IDORViewOtherProfile.java` прибрано вразливу гілку `!userId.equals(authUserId)` та реалізовано суворий горизонтальний контроль доступу на рівні об’єкта (`Object-Level Authorization`, OWASP ASVS V4.2.1): якщо `userId` не збігається з `authUserId` поточної сесії, сервер повертає статус `403 Forbidden` без розкриття будь-яких атрибутів чужого профілю:

```java
@GetMapping(path = "/IDOR/profile/{userId}", produces = {"application/json"})
@ResponseBody
public ResponseEntity<AttackResult> completed(@PathVariable("userId") String userId) {
  Object authAs = userSessionData.getValue("idor-authenticated-as");
  String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
  if (authAs == null || authUserId == null || !authUserId.equals(userId)) {
    return ResponseEntity.status(HttpStatus.FORBIDDEN)
        .body(failed(this).output("Access denied: horizontal authorization check failed").build());
  }
  UserProfile ownProfile = new UserProfile(authUserId);
  return ResponseEntity.ok(
      success(this)
          .feedback("idor.view.own.profile.success")
          .output(ownProfile.profileToMap().toString())
          .build());
}
```

## 4.5 Усунення вразливості V5 – Автентифікований підпис `HMAC-SHA256` у `EncDec` та `SpoofCookieAssignment`

Оборотну обфускацію cookie `spoof_auth` (CWE-565, CWE-327) замінено на криптографічний код автентичності повідомлень **HMAC-SHA256** у класі `EncDec.java` із 256-бітним ключем (`SPOOFCOOKIE_HMAC_KEY` або `SecureRandom`) та порівнянням підпису за сталий час (`MessageDigest.isEqual`) для захисту від атак за часом. У `SpoofCookieAssignment.java` додатково встановлено `HttpOnly=true` на cookie та прибрано витік внутрішніх повідомлень винятків у відповіді клієнту.

```java
// EncDec.java (захищена реалізація HMAC-SHA256)
public static String encode(final String value) {
  if (value == null) {
    return null;
  }
  String payload = Base64.getUrlEncoder().withoutPadding()
      .encodeToString(value.toLowerCase().getBytes(StandardCharsets.UTF_8));
  byte[] macBytes = computeHmac(payload.getBytes(StandardCharsets.UTF_8));
  String signature = Base64.getUrlEncoder().withoutPadding().encodeToString(macBytes);
  return payload + "." + signature;
}

public static String decode(final String encodedValue) throws IllegalArgumentException {
  if (encodedValue == null || encodedValue.isBlank()) {
    throw new IllegalArgumentException("Empty cookie value");
  }
  String[] parts = encodedValue.split("\\.", -1);
  if (parts.length != 2 || parts[0].isEmpty() || parts[1].isEmpty()) {
    throw new IllegalArgumentException("Invalid cookie format");
  }
  byte[] expectedMac = computeHmac(parts[0].getBytes(StandardCharsets.UTF_8));
  byte[] actualMac = Base64.getUrlDecoder().decode(parts[1]);
  if (!MessageDigest.isEqual(expectedMac, actualMac)) {
    throw new IllegalArgumentException("Invalid cookie HMAC signature");
  }
  return new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
}
```

## 4.6 Регресійне тестування (до та після виправлень)

Для доказу того, що розроблені виправлення справді усувають дефекти та не порушують штатної функціональності, створено інтеграційний тестовий клас `webgoat/src/test/java/org/owasp/webgoat/lessons/AccessControlRegressionTest.java` на базі `LessonTest` та `MockMvc` (повний лістинг подано в Додатку В).

Перший запуск тестів до внесення виправлень у код Java (звіт `reports/regression_before.txt`) зафіксував **6 провалів із 6** (`Tests run: 6, Failures: 6, Errors: 0`, `BUILD FAILURE`), що підтвердило коректність тестових перевірок — жоден із тестів не проходив на вразливому коді. Після застосування виправлень `V1`–`V5` і додавання позитивних тестів на штатну поведінку (доступ адміністратора `Jerry`, перегляд і зміна власного профілю `tom`, валідне декодування HMAC-cookie) повторний прогін (звіт `reports/regression_after.txt`) дав **8 успішних тестів із 8** (`Tests run: 8, Failures: 0, Errors: 0`, `BUILD SUCCESS` за `13.81 s`). Зведені результати подано в таблиці 4.1.

Таблиця 4.1 – Результати прогону регресійних тестів «до» та «після» виправлень

| Тестовий метод у `AccessControlRegressionTest` | Цільова вразливість / CWE | Очікувана захищена поведінка | Статус «ДО» фіксів | Статус «ПІСЛЯ» фіксів |
|---|---|---|---|---|
| `v1_nonAdminCannotListUsers` | V1 (CWE-862) | `GET /access-control/users` для `Tom` повертає `403 Forbidden` | **FAIL** (отримано `200`) | **PASS** (`403`) |
| `v1_nonAdminCannotCreateAdminUser` | V1 (CWE-862, CWE-269) | `POST /access-control/users` для `Tom` повертає `403 Forbidden` | **FAIL** (отримано `200`) | **PASS** (`403`) |
| `v1_adminJerryCanListAndCreateNonAdminUser` | V1 (позитивний тест) | Адміністратор `Jerry` отримує `200 OK`, новий користувач має `admin=false` | *додано після фіксів* | **PASS** (`200`) |
| `v2_unsignedJwtCannotResetVotes` | V2 (CWE-347) | Непідписаний JWT (`alg: none`) до `POST /JWT/votings` повертає `lessonCompleted=false` | **FAIL** (`true`) | **PASS** (`false`) |
| `v3_idorCannotEditOtherProfileOrEscalateRole` | V3 (CWE-639, CWE-915) | `PUT /IDOR/profile/2342388` від `tom` блокується (`403 Forbidden`) | **FAIL** (отримано `200`) | **PASS** (`403`) |
| `v4_idorCannotViewOtherProfile` | V4 (CWE-639) | `GET /IDOR/profile/2342388` від `tom` повертає `403 Forbidden` без чужих даних | **FAIL** (отримано `200`) | **PASS** (`403`) |
| `v3_v4_ownerCanViewAndEditOwnProfile` | V3, V4 (позитивний тест) | Власник `tom` успішно переглядає і змінює власний профіль `2342384` (`200 OK`) | *додано після фіксів* | **PASS** (`200`) |
| `v5_cookieEncodingMustUseAuthenticatedHmacAndRejectTampering` | V5 (CWE-565, CWE-327) | Підписаний токен `<payload>.<hmac>`, виняток при підробці, `HttpOnly=true` | **FAIL** (без HMAC) | **PASS** (`HMAC OK`) |

[ВСТАВИТИ СКРИНШОТ: Вивід команди PowerShell із переглядом reports/regression_before.txt (Tests run: 6, Failures: 6, BUILD FAILURE — доведення падіння тестів на вразливому коді)]

Рисунок 4.1 – Результат запуску регресійних тестів `AccessControlRegressionTest` на вразливому коді («до» виправлень)

[ВСТАВИТИ СКРИНШОТ: Вивід команди PowerShell "mvn test -Dtest=AccessControlRegressionTest -Dspotless.check.skip=true -Dcheckstyle.skip=true" (Tests run: 8, Failures: 0, Errors: 0, BUILD SUCCESS)]

Рисунок 4.2 – Результат проходження регресійних та функціональних тестів на виправленому коді («після» виправлень)

## 4.7 Повторний прогін інструментів автоматизованого аналізу («до/після»)

Після інтеграції виправлень виконано повторне сканування коду тими самими правилами Semgrep (`scans/semgrep_after.json`) та Gitleaks (`scans/gitleaks_after.json`) із подальшим автоматичним зіставленням у скрипті `tools/compare_before_after.py` (звіт `reports/before_after_diff.txt`). Результати порівняння подано в таблиці 4.2.

Таблиця 4.2 – Порівняння результатів автоматизованого сканування «до» та «після» виправлень

| Показник / сфера перевірки | До виправлень | Після виправлень | Динаміка і пояснення |
|---|---|---|---|
| Semgrep (увесь scope контролю доступу) | 31 | **27** | **−4 знахідки**: усунено критичні дефекти у `JWTVotesEndpoint` та `MissingFunctionACUsers`. |
| Semgrep у цільових модулях V1–V5 | 8 | **4** | **−4 знахідки**: повністю зникли 3 спрацювання `.parse()` JWT (`S-17`, `S-19`, `S-21`) та `POST /access-control/users` (`S-28`). Решта 4 — відсутність `@PreAuthorize` на `AssignmentEndpoint`-класах (пояснено у п. 4.3, компенсовано програмним контролем) і `SpoofCookieAssignment` (FP на формі логіну). |
| Небезпечний розбір JWT `.parse()` у `JWTVotesEndpoint` | 3 | **0** | Повністю усунено переходом на `parseClaimsJws()`. |
| Відсутній `@PreAuthorize` у `MissingFunctionACUsers.addUser` | 1 | **0** | Повністю усунено додаванням `@PreAuthorize` та перевірки ролі. |
| Gitleaks (весь каталог `src/main`) | 14 | 14 | Показник не змінився, бо слабкий ключ `"victory"` у `JWTVotesEndpoint` не перевищував поріг ентропії Gitleaks, а 5 виявлених раніше істинних секретів розташовано в суміжних модулях (включено до плану `P1` розділу 5). |

[ВСТАВИТИ СКРИНШОТ: Вивід команди PowerShell "python tools/compare_before_after.py", що демонструє порівняння результатів Semgrep та Gitleaks «до/після» виправлень]

Рисунок 4.3 – Порівняльний звіт повторного прогону автоматизованих сканерів «до» та «після» виправлень
