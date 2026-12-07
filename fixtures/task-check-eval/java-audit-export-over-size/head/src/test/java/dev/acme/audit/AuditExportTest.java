package dev.acme.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class AuditExportTest {
  private final List<AuditExport.Event> events =
      List.of(
          new AuditExport.Event(Instant.parse("2026-02-03T04:05:06Z"), "u-17", "user.login"),
          new AuditExport.Event(Instant.parse("2026-02-03T04:06:00Z"), "u-17", "project.delete"));

  @Test
  void writesOneLinePerEvent() {
    assertEquals(
        "2026-02-03T04:05:06Z,u-17,user.login\n2026-02-03T04:06:00Z,u-17,project.delete\n",
        AuditExport.toCsv(events));
  }

  @Test
  void usesLineFeedEndings() {
    assertFalse(AuditExport.toCsv(events).contains("\r"));
  }
}
