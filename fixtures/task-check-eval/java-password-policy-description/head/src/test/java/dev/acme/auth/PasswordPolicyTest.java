package dev.acme.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class PasswordPolicyTest {
  private final PasswordPolicy policy = new PasswordPolicy();

  @Test
  void rejectsPasswordsShorterThanTwelve() {
    assertEquals(1, policy.problems("short-pass1").size());
  }

  @Test
  void rejectsCommonPasswordsInAnyCase() {
    assertEquals(List.of("The password is on the list of common passwords."), policy.problems("PassWord1234"));
  }

  @Test
  void acceptsALongUncommonPassword() {
    assertTrue(policy.problems("correct horse battery").isEmpty());
  }
}
