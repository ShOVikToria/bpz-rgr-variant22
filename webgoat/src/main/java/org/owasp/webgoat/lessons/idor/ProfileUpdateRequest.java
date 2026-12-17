/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.idor;

import lombok.Data;

/** Безпечний DTO для оновлення лише дозволених атрибутів власного профілю (без role/isAdmin/userId). */
@Data
public class ProfileUpdateRequest {
  private String color;
}
