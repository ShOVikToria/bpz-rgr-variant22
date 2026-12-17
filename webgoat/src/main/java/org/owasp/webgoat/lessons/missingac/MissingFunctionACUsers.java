/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.missingac;

import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_ADMIN;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import lombok.AllArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.owasp.webgoat.container.CurrentUsername;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.ModelAndView;

/** Created by jason on 1/5/17. Patched for RGR Variant 22 (CWE-862, CWE-269). */
@Controller
@AllArgsConstructor
@Slf4j
public class MissingFunctionACUsers {

  private final MissingAccessControlUserRepository userRepository;

  private boolean isCurrentUserAdmin(String username) {
    if (username == null || username.isBlank()) {
      return false;
    }
    var currentUser = userRepository.findByUsername(username);
    return currentUser != null && currentUser.isAdmin();
  }

  @GetMapping(path = {"access-control/users"})
  public ModelAndView listUsers(@CurrentUsername String username) {
    if (!isCurrentUserAdmin(username)) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Admin privileges required");
    }
    ModelAndView model = new ModelAndView();
    model.setViewName("list_users");
    List<User> allUsers = userRepository.findAllUsers();
    model.addObject("numUsers", allUsers.size());
    List<DisplayUser> displayUsers = new ArrayList<>();
    for (User user : allUsers) {
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_ADMIN));
    }
    model.addObject("allUsers", displayUsers);
    return model;
  }

  @GetMapping(
      path = {"access-control/users"},
      consumes = "application/json")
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

  @GetMapping(
      path = {"access-control/users-admin-fix"},
      consumes = "application/json")
  @ResponseBody
  public ResponseEntity<List<DisplayUser>> usersFixed(@CurrentUsername String username) {
    if (isCurrentUserAdmin(username)) {
      return ResponseEntity.ok(
          userRepository.findAllUsers().stream()
              .map(user -> new DisplayUser(user, PASSWORD_SALT_ADMIN))
              .collect(Collectors.toList()));
    }
    return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
  }

  @PostMapping(
      path = {"access-control/users", "access-control/users-admin-fix"},
      consumes = "application/json",
      produces = "application/json")
  @PreAuthorize("isAuthenticated()")
  @ResponseBody
  public ResponseEntity<User> addUser(
      @CurrentUsername String username, @RequestBody CreateUserRequest request) {
    if (!isCurrentUserAdmin(username)) {
      return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
    }
    if (request == null
        || request.getUsername() == null
        || request.getUsername().isBlank()
        || request.getPassword() == null
        || request.getPassword().isBlank()) {
      return ResponseEntity.badRequest().build();
    }
    try {
      // Примусово встановлюємо admin=false (принцип найменших привілеїв)
      User created = new User(request.getUsername(), request.getPassword(), false);
      userRepository.save(created);
      return ResponseEntity.ok(created);
    } catch (Exception ex) {
      log.error("Error creating new User", ex);
      return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
    }
  }
}
