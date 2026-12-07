package dev.acme.audit;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.List;

/** Writes the audit trail as comma separated lines. */
public final class AuditExport {
  public record Event(Instant at, String actorId, String action) {}

  private AuditExport() {}

  public static String toCsv(List<Event> events) {
    StringBuilder out = new StringBuilder();
    for (Event event : events) {
      out.append(event.at()).append(',').append(event.actorId()).append(',').append(event.action());
      out.append('\n');
    }
    return out.toString();
  }

  /** Writes next to the target and moves the file into place, so a failure leaves no partial file. */
  public static void write(Path target, List<Event> events) throws IOException {
    Path temp = target.resolveSibling(target.getFileName() + ".tmp");
    try {
      Files.writeString(temp, toCsv(events));
      Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (IOException e) {
      Files.deleteIfExists(temp);
      throw e;
    }
  }
}
