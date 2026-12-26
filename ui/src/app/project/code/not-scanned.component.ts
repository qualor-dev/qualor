import { Component, computed, inject, input, LOCALE_ID } from '@angular/core';
import { RouterLink } from '@angular/router';
import type { ResponseBody } from '../../api/types';

export type NotScannedFiles = NonNullable<
  ResponseBody<'/api/v0/branches/{id}/not-scanned', 'get'>['notScanned']
>;

/**
 * `q-not-scanned`: the committed files the branch's last scan left out, each with the reason. A
 * directory stands for its files when they share one reason. A reason this UI does not know (a
 * newer scanner's) still gets a row.
 */
@Component({
  selector: 'q-not-scanned',
  imports: [RouterLink],
  templateUrl: './not-scanned.component.html',
  styleUrl: './not-scanned.component.css',
})
export class NotScannedList {
  private readonly locale = inject(LOCALE_ID);
  readonly data = input.required<NotScannedFiles>();

  /** Fewer than `files` when the report's bound on entries cut the list. */
  protected readonly covered = computed(() => this.data().entries.reduce((n, e) => n + e.files, 0));
  protected readonly cut = computed(() => this.covered() < this.data().files);

  protected count(value: number): string {
    return new Intl.NumberFormat(this.locale).format(value);
  }
}
