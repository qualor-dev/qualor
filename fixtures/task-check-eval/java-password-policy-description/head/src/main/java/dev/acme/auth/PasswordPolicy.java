package dev.acme.auth;

import java.util.List;
import java.util.Set;

/** Checks a new password and lists what is wrong with it. */
public final class PasswordPolicy {
  private static final int MIN_LENGTH = 12;
  private static final Set<String> COMMON = Set.of("password1234", "qwertyuiop12", "123456789012");

  public List<String> problems(String password) {
    if (password.length() < MIN_LENGTH) {
      return List.of("The password must have at least " + MIN_LENGTH + " characters.");
    }
    if (COMMON.contains(password.toLowerCase())) {
      return List.of("The password is on the list of common passwords.");
    }
    return List.of();
  }
}
