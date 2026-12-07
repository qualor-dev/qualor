package dev.acme.orders;

public final class Order {
  private String status = "NEW";

  public String status() {
    return status;
  }

  public void setStatus(String status) {
    this.status = status;
  }
}
