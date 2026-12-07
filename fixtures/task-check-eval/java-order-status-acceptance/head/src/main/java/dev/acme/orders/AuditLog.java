package dev.acme.orders;

import java.util.ArrayList;
import java.util.List;

/** The moves of one order, oldest first. */
public final class AuditLog {
  private final List<String> entries = new ArrayList<>();

  public void write(String entry) {
    entries.add(entry);
  }

  public List<String> entries() {
    return entries;
  }
}
