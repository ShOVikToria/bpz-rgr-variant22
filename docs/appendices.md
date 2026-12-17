# ДОДАТКИ

## Додаток А. Конфігурації ізольованого стенда та правила статичного аналізу

Лістинг файлу `docker-compose.yml` для ізольованого розгортання OWASP WebGoat `v2026.5` (лише на петльовому інтерфейсі `127.0.0.1` без маршруту до зовнішньої мережі):

```yaml
name: rgr-webgoat-v22

services:
  webgoat:
    image: webgoat/webgoat:v2026.5
    container_name: rgr-webgoat
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:9090:9090"
    environment:
      TZ: Europe/Kyiv
      WEBGOAT_PORT: "8080"
      WEBWOLF_PORT: "9090"
    networks:
      - rgr-isolated
    restart: "no"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    healthcheck:
      test: ["CMD", "curl", "--fail", "--silent", "http://localhost:8080/WebGoat/actuator/health"]
      interval: 10s
      timeout: 5s
      retries: 12
      start_period: 30s

networks:
  rgr-isolated:
    driver: bridge
    internal: true
```

Лістинг власного правила статичного аналізу Semgrep (`rules/java_access_control.yml`):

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

## Додаток Б. Зведений вивід порівняння сканувань «до» та «після» виправлень

Повний текст сформованого файлу `reports/before_after_diff.txt`:

```text
=== ПОРІВНЯННЯ АВТОМАТИЗОВАНОГО АНАЛІЗУ «ДО» ТА «ПІСЛЯ» ВИПРАВЛЕНЬ ===

1. Semgrep (увесь scope контролю доступу, 106 файлів): 31 -> 27 знахідок
   Правила: до={'rules.rgr-v22-java-missing-method-ac': 30, 'java.spring.security.injection.tainted-url-host.tainted-url-host': 1}
            після={'rules.rgr-v22-java-missing-method-ac': 26, 'java.spring.security.injection.tainted-url-host.tainted-url-host': 1}
2. Semgrep у виправлених модулях V1-V5: 8 -> 4 знахідок
   - Усунено в JWTVotesEndpoint.java (S-17, S-19, S-21 — небезпечний .parse() JWT): 3 -> 0
   - Усунено в MissingFunctionACUsers.java (S-28 — POST /access-control/users без авторизації): 1 -> 0
3. Gitleaks (секрети в src/main): 14 -> 14 знахідок

Зниклі знахідки Semgrep у цільових модулях V1-V5:
  [-] rules.rgr-v22-java-missing-method-ac | lessons/idor/IDOREditOtherProfile.java:40
  [-] rules.rgr-v22-java-missing-method-ac | lessons/jwt/JWTVotesEndpoint.java:141
  [-] rules.rgr-v22-java-missing-method-ac | lessons/jwt/JWTVotesEndpoint.java:167
  [-] rules.rgr-v22-java-missing-method-ac | lessons/jwt/JWTVotesEndpoint.java:177
  [-] rules.rgr-v22-java-missing-method-ac | lessons/jwt/JWTVotesEndpoint.java:192
  [-] rules.rgr-v22-java-missing-method-ac | lessons/jwt/JWTVotesEndpoint.java:200
  [-] rules.rgr-v22-java-missing-method-ac | lessons/missingac/MissingFunctionACUsers.java:76
Залишкові знахідки Semgrep у цільових модулях V1-V5:
  [=] rules.rgr-v22-java-missing-method-ac | lessons/idor/IDOREditOtherProfile.java:42
  [=] rules.rgr-v22-java-missing-method-ac | lessons/jwt/JWTVotesEndpoint.java:186
  [=] rules.rgr-v22-java-missing-method-ac | lessons/jwt/JWTVotesEndpoint.java:210
  [=] rules.rgr-v22-java-missing-method-ac | lessons/spoofcookie/SpoofCookieAssignment.java:40
```

## Додаток В. Повний лістинг регресійних тестів `AccessControlRegressionTest.java`

Повні звіти сканувань (`scans/semgrep.json`, `scans/semgrep_after.json`, `scans/sbom.json`, `scans/sca_trivy.json`, `scans/gitleaks.json`, `scans/gitleaks_after.json`), скрипти аналізу (`tools/`) та виправлення вихідного коду розміщено в репозиторії проєкту. Нижче наведено лістинг `webgoat/src/test/java/org/owasp/webgoat/lessons/AccessControlRegressionTest.java`:

```java
package org.owasp.webgoat.lessons;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.WithWebGoatUser;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.owasp.webgoat.lessons.spoofcookie.encoders.EncDec;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

@WithWebGoatUser(username = "Tom")
public class AccessControlRegressionTest extends LessonTest {

  @Test
  void v1_nonAdminCannotListUsers() throws Exception {
    mockMvc
        .perform(MockMvcRequestBuilders.get("/access-control/users")
            .contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isForbidden());
  }

  @Test
  void v1_nonAdminCannotCreateAdminUser() throws Exception {
    String payload = """
        {"username":"rogueAdmin","password":"Pass1234!","admin":true}
        """;
    mockMvc
        .perform(MockMvcRequestBuilders.post("/access-control/users")
            .contentType(MediaType.APPLICATION_JSON).content(payload))
        .andExpect(status().isForbidden());
  }

  @Test
  @WithWebGoatUser(username = "Jerry")
  void v1_adminJerryCanListAndCreateNonAdminUser() throws Exception {
    mockMvc
        .perform(MockMvcRequestBuilders.get("/access-control/users")
            .contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].username", is("Tom")));

    String payload = """
        {"username":"auditStudent","password":"SynthPass22!"}
        """;
    mockMvc
        .perform(MockMvcRequestBuilders.post("/access-control/users")
            .contentType(MediaType.APPLICATION_JSON).content(payload))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username", is("auditStudent")))
        .andExpect(jsonPath("$.admin", is(false)));
  }

  @Test
  void v2_unsignedJwtCannotResetVotes() throws Exception {
    Claims claims = Jwts.claims();
    claims.put("admin", true);
    claims.put("user", "Tom");
    String unsignedToken =
        Jwts.builder().setClaims(claims).setHeaderParam("alg", "none").compact();

    mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/votings")
            .contentType(MediaType.APPLICATION_JSON)
            .cookie(new Cookie("access_token", unsignedToken)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));
  }

  @Test
  void v3_idorCannotEditOtherProfileOrEscalateRole() throws Exception {
    MockHttpSession session = new MockHttpSession();
    mockMvc.perform(MockMvcRequestBuilders.post("/IDOR/login")
        .session(session).param("username", "tom").param("password", "cat"))
        .andExpect(status().isOk());

    String body = """
        {"userId":"2342388","color":"red","role":1}
        """;
    mockMvc
        .perform(MockMvcRequestBuilders.put("/IDOR/profile/2342388")
            .session(session).contentType(MediaType.APPLICATION_JSON).content(body))
        .andExpect(status().isForbidden());
  }

  @Test
  void v4_idorCannotViewOtherProfile() throws Exception {
    MockHttpSession session = new MockHttpSession();
    mockMvc.perform(MockMvcRequestBuilders.post("/IDOR/login")
        .session(session).param("username", "tom").param("password", "cat"))
        .andExpect(status().isOk());

    MvcResult res = mockMvc
        .perform(MockMvcRequestBuilders.get("/IDOR/profile/2342388")
            .session(session).accept(MediaType.APPLICATION_JSON))
        .andExpect(status().isForbidden())
        .andReturn();
    assertThat(res.getResponse().getContentAsString()).doesNotContain("Buffalo Bill");
  }

  @Test
  void v3_v4_ownerCanViewAndEditOwnProfile() throws Exception {
    MockHttpSession session = new MockHttpSession();
    mockMvc.perform(MockMvcRequestBuilders.post("/IDOR/login")
        .session(session).param("username", "tom").param("password", "cat"))
        .andExpect(status().isOk());

    mockMvc.perform(MockMvcRequestBuilders.get("/IDOR/profile/2342384")
        .session(session).accept(MediaType.APPLICATION_JSON))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(true)));

    mockMvc.perform(MockMvcRequestBuilders.put("/IDOR/profile/2342384")
        .session(session).contentType(MediaType.APPLICATION_JSON)
        .content("""
            {"color":"black"}
            """))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(true)));
  }

  @Test
  void v5_cookieEncodingMustUseAuthenticatedHmacAndRejectTampering() throws Exception {
    String token = EncDec.encode("webgoat");
    assertThat(token).contains(".");
    assertThat(EncDec.decode(token)).isEqualTo("webgoat");
    assertThatThrownBy(() -> EncDec.decode("dG9t.invalidSignature"))
        .isInstanceOf(IllegalArgumentException.class);

    mockMvc.perform(MockMvcRequestBuilders.post("/SpoofCookie/login")
        .cookie(new Cookie("spoof_auth", "NjI2MTcwNGI3YTQxNGE1OTU2NzQ2ZDZmNzQ="))
        .param("username", "").param("password", ""))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));

    mockMvc.perform(MockMvcRequestBuilders.post("/SpoofCookie/login")
        .param("username", "webgoat").param("password", "webgoat"))
        .andExpect(status().isOk())
        .andExpect(cookie().httpOnly("spoof_auth", true));
  }
}
```
