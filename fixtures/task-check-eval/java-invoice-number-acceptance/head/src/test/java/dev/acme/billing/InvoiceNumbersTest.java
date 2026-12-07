package dev.acme.billing;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class InvoiceNumbersTest {
  private static Clock at(String instant) {
    return Clock.fixed(Instant.parse(instant), ZoneOffset.UTC);
  }

  @Test
  void numbersCarryTheYearAndAFourDigitSequence() {
    InvoiceNumbers numbers = new InvoiceNumbers(at("2026-03-01T10:00:00Z"));
    assertEquals("INV-2026-0001", numbers.next());
    assertEquals("INV-2026-0002", numbers.next());
  }

  @Test
  void theSequenceRestartsInANewYear() {
    AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-31T23:59:00Z"));
    Clock moving =
        new Clock() {
          @Override
          public ZoneId getZone() {
            return ZoneOffset.UTC;
          }

          @Override
          public Clock withZone(ZoneId zone) {
            return this;
          }

          @Override
          public Instant instant() {
            return now.get();
          }
        };
    InvoiceNumbers numbers = new InvoiceNumbers(moving);
    assertEquals("INV-2026-0001", numbers.next());
    assertEquals("INV-2026-0002", numbers.next());
    now.set(Instant.parse("2027-01-01T00:01:00Z"));
    assertEquals("INV-2027-0001", numbers.next());
  }
}
