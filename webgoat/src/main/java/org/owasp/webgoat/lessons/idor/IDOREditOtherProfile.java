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
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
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
public class IDOREditOtherProfile implements AssignmentEndpoint {

  private final LessonSession userSessionData;

  public IDOREditOtherProfile(LessonSession lessonSession) {
    this.userSessionData = lessonSession;
  }

  @PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
  @ResponseBody
  public ResponseEntity<AttackResult> completed(
      @PathVariable("userId") String userId, @RequestBody ProfileUpdateRequest updateRequest) {

    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    // Принцип повного посередництва (CWE-639): дозволяємо редагування лише власного профілю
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
}
