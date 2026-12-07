package dev.acme.billing;

import java.time.Clock;
import java.time.LocalDate;

/** Issues invoice numbers such as INV-2026-0007: the year of issue and a sequence of four digits. */
public final class InvoiceNumbers {
  private final Clock clock;
  private int year;
  private int sequence;

  public InvoiceNumbers(Clock clock) {
    this.clock = clock;
  }

  public synchronized String next() {
    int thisYear = LocalDate.now(clock).getYear();
    if (thisYear != year) {
      year = thisYear;
      sequence = 0;
    }
    sequence++;
    return String.format("INV-%d-%04d", year, sequence);
  }
}
