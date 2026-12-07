package dev.acme.shop;

import java.time.LocalDate;

public record Coupon(String code, int percentOff, LocalDate expires) {
  public int discountOf(int priceCents) {
    return priceCents * percentOff / 100;
  }
}
