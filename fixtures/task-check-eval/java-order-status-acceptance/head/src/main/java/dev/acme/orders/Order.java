package dev.acme.orders;

import java.util.Map;
import java.util.Set;

public final class Order {
  private static final Map<String, Set<String>> MOVES =
      Map.of(
          "NEW", Set.of("PAID", "CANCELLED"),
          "PAID", Set.of("SHIPPED", "CANCELLED"),
          "SHIPPED", Set.of(),
          "CANCELLED", Set.of());

  private final AuditLog log;
  private String status = "NEW";

  public Order() {
    this(new AuditLog());
  }

  public Order(AuditLog log) {
    this.log = log;
  }

  public String status() {
    return status;
  }

  public void moveTo(String next) {
    if (!MOVES.get(status).contains(next)) {
      throw new IllegalStateException("Cannot move from " + status + " to " + next);
    }
    if (log != null) {
      log.write(status + " -> " + next);
    }
    status = next;
  }
}
