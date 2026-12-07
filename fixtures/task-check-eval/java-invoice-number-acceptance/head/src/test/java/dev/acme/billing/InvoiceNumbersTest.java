package dev.acme.billing;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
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
    InvoiceNumbers december = new InvoiceNumbers(at("2026-12-31T23:59:00Z"));
    assertEquals("INV-2026-0001", december.next());
    InvoiceNumbers january = new InvoiceNumbers(at("2027-01-01T00:01:00Z"));
    assertEquals("INV-2027-0001", january.next());
  }
}
