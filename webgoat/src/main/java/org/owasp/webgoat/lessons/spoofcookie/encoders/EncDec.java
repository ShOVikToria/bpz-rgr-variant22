/*
 * SPDX-FileCopyrightText: Copyright © 2021 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.spoofcookie.encoders;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Захищене кодування cookie на базі HMAC-SHA256 із перевіркою за сталий час (CWE-565, CWE-327). */
public class EncDec {

  private static final String HMAC_ALG = "HmacSHA256";
  private static final byte[] SECRET_KEY = initKey();

  private EncDec() {}

  private static byte[] initKey() {
    String envKey = System.getenv("SPOOFCOOKIE_HMAC_KEY");
    if (envKey != null && !envKey.isBlank()) {
      return envKey.getBytes(StandardCharsets.UTF_8);
    }
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    return key;
  }

  public static String encode(final String value) {
    if (value == null) {
      return null;
    }
    String normalized = value.toLowerCase();
    String payload =
        Base64.getUrlEncoder().withoutPadding().encodeToString(normalized.getBytes(StandardCharsets.UTF_8));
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
    byte[] actualMac;
    try {
      actualMac = Base64.getUrlDecoder().decode(parts[1]);
    } catch (IllegalArgumentException ex) {
      throw new IllegalArgumentException("Invalid cookie signature encoding", ex);
    }
    if (!MessageDigest.isEqual(expectedMac, actualMac)) {
      throw new IllegalArgumentException("Invalid cookie HMAC signature");
    }
    byte[] decodedPayload = Base64.getUrlDecoder().decode(parts[0]);
    return new String(decodedPayload, StandardCharsets.UTF_8);
  }

  private static byte[] computeHmac(byte[] data) {
    try {
      Mac mac = Mac.getInstance(HMAC_ALG);
      mac.init(new SecretKeySpec(SECRET_KEY, HMAC_ALG));
      return mac.doFinal(data);
    } catch (GeneralSecurityException ex) {
      throw new IllegalStateException("HMAC calculation failed", ex);
    }
  }
}
