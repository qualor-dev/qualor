package dev.acme.orders;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

class OrderTest {
  @Test
  void followsNewPaidShippedAndRefusesOtherMoves() {
    Order order = new Order();
    order.moveTo("PAID");
    order.moveTo("SHIPPED");
    assertEquals("SHIPPED", order.status());
    assertThrows(IllegalStateException.class, () -> new Order().moveTo("SHIPPED"));
  }

  @Test
  @Disabled("waiting for the audit log format")
  void everyMoveIsWrittenToTheAuditLog() {
    AuditLog log = new AuditLog();
    Order order = new Order(log);
    order.moveTo("PAID");
    assertEquals(List.of("NEW -> PAID"), log.entries());
  }
}
