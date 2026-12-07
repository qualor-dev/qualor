package dev.acme.shop;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.LocalDate;
import org.junit.jupiter.api.Test;

class CouponTest {
  private final Coupon coupon = new Coupon("SPRING", 10, LocalDate.of(2026, 4, 30));

  @Test
  void expiredCouponGivesNoDiscount() {
    assertEquals(0, coupon.discountOf(2_000, LocalDate.of(2026, 5, 1)));
  }

  @Test
  void couponStillWorksOnItsLastDay() {
    assertEquals(200, coupon.discountOf(2_000, LocalDate.of(2026, 4, 30)));
  }
}
