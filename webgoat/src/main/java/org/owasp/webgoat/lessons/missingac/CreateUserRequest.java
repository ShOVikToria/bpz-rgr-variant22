/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.missingac;

import lombok.Data;

/** Безпечний DTO для створення користувача без поля привілеїв admin (захист від Mass Assignment, CWE-915). */
@Data
public class CreateUserRequest {
  private String username;
  private String password;
}
