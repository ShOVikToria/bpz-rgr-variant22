/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat RGR Variant 22
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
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
  @DisplayName("V1a (CWE-862): звичайний користувач Tom не повинен отримувати список користувачів")
  void v1_nonAdminCannotListUsers() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.get("/access-control/users")
                .contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isForbidden());
  }

  @Test
  @DisplayName("V1b (CWE-862/269): звичайний користувач Tom не повинен створювати адміністратора")
  void v1_nonAdminCannotCreateAdminUser() throws Exception {
    String payload = """
        {"username":"rogueAdmin","password":"Pass1234!","admin":true}
        """;
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/access-control/users")
                .contentType(MediaType.APPLICATION_JSON)
                .content(payload))
        .andExpect(status().isForbidden());
  }

  @Test
  @WithWebGoatUser(username = "Jerry")
  @DisplayName("V1c (позитивний тест): адміністратор Jerry може переглядати та створювати користувача без ескалації")
  void v1_adminJerryCanListAndCreateNonAdminUser() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.get("/access-control/users")
                .contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].username", is("Tom")));

    String payload = """
        {"username":"auditStudent","password":"SynthPass22!"}
        """;
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/access-control/users")
                .contentType(MediaType.APPLICATION_JSON)
                .content(payload))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username", is("auditStudent")))
        .andExpect(jsonPath("$.admin", is(false)));
  }

  @Test
  @DisplayName("V2 (CWE-347): непідписаний JWT з alg=none не повинен скидати результати голосування")
  void v2_unsignedJwtCannotResetVotes() throws Exception {
    Claims claims = Jwts.claims();
    claims.put("admin", true);
    claims.put("user", "Tom");
    String unsignedToken =
        Jwts.builder().setClaims(claims).setHeaderParam("alg", "none").compact();

    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/JWT/votings")
                .contentType(MediaType.APPLICATION_JSON)
                .cookie(new Cookie("access_token", unsignedToken)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));
  }

  @Test
  @DisplayName("V3 (CWE-639/915): користувач tom не може змінювати чужий профіль і роль")
  void v3_idorCannotEditOtherProfileOrEscalateRole() throws Exception {
    MockHttpSession session = new MockHttpSession();
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/IDOR/login")
                .session(session)
                .param("username", "tom")
                .param("password", "cat"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(true)));

    String body = """
        {"userId":"2342388","color":"red","role":1}
        """;
    mockMvc
        .perform(
            MockMvcRequestBuilders.put("/IDOR/profile/2342388")
                .session(session)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
        .andExpect(status().isForbidden());
  }

  @Test
  @DisplayName("V4 (CWE-639): горизонтальний IDOR для GET /IDOR/profile/2342388 має блокуватися")
  void v4_idorCannotViewOtherProfile() throws Exception {
    MockHttpSession session = new MockHttpSession();
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/IDOR/login")
                .session(session)
                .param("username", "tom")
                .param("password", "cat"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(true)));

    MvcResult res =
        mockMvc
            .perform(
                MockMvcRequestBuilders.get("/IDOR/profile/2342388")
                    .session(session)
                    .accept(MediaType.APPLICATION_JSON))
            .andExpect(status().isForbidden())
            .andReturn();
    assertThat(res.getResponse().getContentAsString()).doesNotContain("Buffalo Bill");
  }

  @Test
  @DisplayName("V3/V4 (позитивний тест): власник tom може переглядати та оновлювати власний профіль 2342384")
  void v3_v4_ownerCanViewAndEditOwnProfile() throws Exception {
    MockHttpSession session = new MockHttpSession();
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/IDOR/login")
                .session(session)
                .param("username", "tom")
                .param("password", "cat"))
        .andExpect(status().isOk());

    mockMvc
        .perform(
            MockMvcRequestBuilders.get("/IDOR/profile/2342384")
                .session(session)
                .accept(MediaType.APPLICATION_JSON))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(true)));

    mockMvc
        .perform(
            MockMvcRequestBuilders.put("/IDOR/profile/2342384")
                .session(session)
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"color":"black"}
                    """))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(true)));
  }

  @Test
  @DisplayName("V5 (CWE-565/327): cookie spoof_auth має бути захищена HMAC-SHA256 та відхиляти підробку")
  void v5_cookieEncodingMustUseAuthenticatedHmacAndRejectTampering() throws Exception {
    String token = EncDec.encode("webgoat");
    assertThat(token).contains(".");
    assertThat(EncDec.decode(token)).isEqualTo("webgoat");

    String tampered = "dG9t.invalidSignature";
    assertThatThrownBy(() -> EncDec.decode(tampered))
        .isInstanceOf(IllegalArgumentException.class);

    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SpoofCookie/login")
                .cookie(new Cookie("spoof_auth", "NjI2MTcwNGI3YTQxNGE1OTU2NzQ2ZDZmNzQ="))
                .param("username", "")
                .param("password", ""))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));

    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SpoofCookie/login")
                .param("username", "webgoat")
                .param("password", "webgoat"))
        .andExpect(status().isOk())
        .andExpect(cookie().httpOnly("spoof_auth", true));
  }
}
