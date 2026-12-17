/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.idor;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.owasp.webgoat.container.session.LessonSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({
  "idor.hints.otherProfile1",
  "idor.hints.otherProfile2",
  "idor.hints.otherProfile3",
  "idor.hints.otherProfile4",
  "idor.hints.otherProfile5",
  "idor.hints.otherProfile6",
  "idor.hints.otherProfile7",
  "idor.hints.otherProfile8",
  "idor.hints.otherProfile9"
})
public class IDORViewOtherProfile implements AssignmentEndpoint {

  private final LessonSession userSessionData;

  public IDORViewOtherProfile(LessonSession userSessionData) {
    this.userSessionData = userSessionData;
  }

  @GetMapping(
      path = "/IDOR/profile/{userId}",
      produces = {"application/json"})
  @ResponseBody
  public ResponseEntity<AttackResult> completed(@PathVariable("userId") String userId) {
    Object authAs = userSessionData.getValue("idor-authenticated-as");
    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    // Горизонтальний контроль доступу на рівні об'єкта (CWE-639)
    if (authAs == null || authUserId == null || !authUserId.equals(userId)) {
      return ResponseEntity.status(HttpStatus.FORBIDDEN)
          .body(
              failed(this).output("Access denied: horizontal authorization check failed").build());
    }

    UserProfile ownProfile = new UserProfile(authUserId);
    return ResponseEntity.ok(
        success(this)
            .feedback("idor.view.own.profile.success")
            .output(ownProfile.profileToMap().toString())
            .build());
  }
}
