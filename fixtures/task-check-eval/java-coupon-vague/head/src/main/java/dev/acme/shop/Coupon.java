package dev.acme.shop;

import java.time.LocalDate;

public record Coupon(String code, int percentOff, LocalDate expires) {
  /** A coupon is valid on its last day and not after it. */
  public boolean isValidOn(LocalDate day) {
    return !day.isAfter(expires);
  }

  public int discountOf(int priceCents, LocalDate day) {
    if (!isValidOn(day)) {
      return 0;
    }
    return priceCents * percentOff / 100;
  }
}
