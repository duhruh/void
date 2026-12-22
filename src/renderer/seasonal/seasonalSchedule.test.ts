import { describe, it, expect } from 'vitest';
import {
  SEASONAL_EVENTS,
  formatEventRuntime,
  getActiveHolidayForDate,
  getEasterDate,
  getNthWeekdayDate,
  resolveSeasonalState,
  SEASONAL_EVENTS_BY_ID,
} from './seasonalSchedule';
import { SEASONAL_THEMES } from './seasonalThemes';
import type { AppConfig } from '../../main/config';

function makeLocalDate(year: number, month: number, day: number): Date {
  return new Date(year, month - 1, day, 12, 0, 0);
}

function makeConfig(overrides: {
  seasonal_effects?: 'full' | 'subtle' | 'off';
  devEnabled?: boolean;
  preview_holiday?: string;
}): AppConfig {
  return {
    version: '1.0.0',
    application: {
      start_at_login: false,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 30,
      global_hotkey: 'CommandOrControl+Shift+P',
      show_dashboard_on_startup: true,
      shortcut_copy_password: 'Control+C',
      shortcut_copy_username: 'Alt+U',
      shortcut_copy_totp: 'Alt+O',
      shortcut_edit_secret: 'Alt+E',
      global_pwgen_hotkey: 'CommandOrControl+Shift+G',
      pwgen_arguments: '20',
    },
    gopass_core: {
      executable_path: 'gopass',
      auto_sync_on_write: true,
      default_store: 'root',
    },
    theme: {
      mode: 'dark',
      profile: 'custom',
      allow_dynamic_system_accent: true,
      seasonal_effects: overrides.seasonal_effects ?? 'full',
      custom_profile_seed: {
        light: { seed_color: '#6750A4', tokens: {} },
        dark: { seed_color: '#D0BCFF', tokens: {} },
      },
    },
    developer: {
      enabled: overrides.devEnabled ?? false,
      preview_holiday: overrides.preview_holiday ?? 'auto',
    },
  };
}

describe('seasonalSchedule', () => {
  it('defines all 22 seasonal events with matching theme specs', () => {
    expect(SEASONAL_EVENTS.length).toBe(22);
    for (const event of SEASONAL_EVENTS) {
      expect(SEASONAL_THEMES[event.id]).toBeDefined();
      expect(SEASONAL_THEMES[event.id].id).toBe(event.id);
      expect(event.daysBefore).toBeGreaterThanOrEqual(0);
      expect(event.daysAfter).toBeGreaterThanOrEqual(0);
    }
  });

  it('wraps New Years cleanly across Dec 27 – Jan 2 right after Christmas', () => {
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 26))).toBe('christmas');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 27))).toBe('new-years');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 31))).toBe('new-years');
    expect(getActiveHolidayForDate(makeLocalDate(2027, 1, 1))).toBe('new-years');
    expect(getActiveHolidayForDate(makeLocalDate(2027, 1, 2))).toBe('new-years');
    expect(getActiveHolidayForDate(makeLocalDate(2027, 1, 3))).toBeNull();
    expect(formatEventRuntime(SEASONAL_EVENTS_BY_ID['new-years'], 2027)).toBe('Dec 27 – Jan 2');
  });

  it('handles Winter Solstice and Christmas boundaries', () => {
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 17))).toBeNull();
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 18))).toBe('winter-solstice');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 21))).toBe('winter-solstice');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 22))).toBe('christmas');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 25))).toBe('christmas');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 12, 26))).toBe('christmas');
  });

  it('computes Easter correctly via Gregorian Computus and prioritizes it over Spring Equinox', () => {
    expect(getEasterDate(2024)).toEqual({ year: 2024, month: 3, day: 31 });
    expect(getEasterDate(2025)).toEqual({ year: 2025, month: 4, day: 20 });
    expect(getEasterDate(2026)).toEqual({ year: 2026, month: 4, day: 5 });
    expect(getEasterDate(2027)).toEqual({ year: 2027, month: 3, day: 28 });

    // Good Friday 2027 is Mar 26, which overlaps Spring Equinox (Mar 20–26)
    expect(getActiveHolidayForDate(makeLocalDate(2027, 3, 25))).toBe('spring-equinox');
    expect(getActiveHolidayForDate(makeLocalDate(2027, 3, 26))).toBe('easter');
    expect(getActiveHolidayForDate(makeLocalDate(2027, 3, 28))).toBe('easter');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 4, 3))).toBe('easter');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 4, 5))).toBe('easter');
  });

  it('computes floating US holidays accurately across multiple years including leap year 2028', () => {
    // MLK Day: 3rd Monday of Jan
    expect(getNthWeekdayDate(2026, 1, 1, 3)).toEqual({ year: 2026, month: 1, day: 19 });
    expect(getActiveHolidayForDate(makeLocalDate(2026, 1, 19))).toBe('mlk-day');

    // Presidents' Day: 3rd Monday of Feb
    expect(getNthWeekdayDate(2028, 2, 1, 3)).toEqual({ year: 2028, month: 2, day: 21 });
    expect(getActiveHolidayForDate(makeLocalDate(2028, 2, 21))).toBe('presidents-day');

    // Memorial Day: Last Monday of May (Sat–Mon)
    expect(getActiveHolidayForDate(makeLocalDate(2026, 5, 23))).toBe('memorial-day');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 5, 25))).toBe('memorial-day');

    // Labor Day: 1st Monday of Sep (Sat–Mon)
    expect(getActiveHolidayForDate(makeLocalDate(2026, 9, 5))).toBe('labor-day');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 9, 7))).toBe('labor-day');

    // Indigenous Peoples' / Columbus Day: 2nd Monday of Oct
    expect(getActiveHolidayForDate(makeLocalDate(2026, 10, 12))).toBe('indigenous-peoples-day');

    // Thanksgiving 2026: 4th Thu = Nov 26 (runs Wed Nov 25 – Sun Nov 29)
    expect(getActiveHolidayForDate(makeLocalDate(2026, 11, 24))).toBeNull();
    expect(getActiveHolidayForDate(makeLocalDate(2026, 11, 25))).toBe('thanksgiving');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 11, 26))).toBe('thanksgiving');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 11, 29))).toBe('thanksgiving');
    expect(getActiveHolidayForDate(makeLocalDate(2026, 11, 30))).toBeNull();
  });

  it('resolves seasonal state for full, subtle, off, reduced motion, and dev overrides', () => {
    const christmasDate = makeLocalDate(2026, 12, 25);
    const plainDate = makeLocalDate(2026, 8, 10);

    expect(resolveSeasonalState(makeConfig({ seasonal_effects: 'full' }), christmasDate)).toEqual({
      holiday: 'christmas',
      effectiveMode: 'full',
      source: 'date',
    });

    expect(resolveSeasonalState(makeConfig({ seasonal_effects: 'subtle' }), christmasDate)).toEqual({
      holiday: 'christmas',
      effectiveMode: 'subtle',
      source: 'date',
    });

    expect(resolveSeasonalState(makeConfig({ seasonal_effects: 'full' }), christmasDate, true)).toEqual({
      holiday: 'christmas',
      effectiveMode: 'subtle',
      source: 'date',
    });

    expect(resolveSeasonalState(makeConfig({ seasonal_effects: 'off' }), christmasDate)).toEqual({
      holiday: null,
      effectiveMode: 'off',
      source: 'disabled',
    });

    // Dev preview override works even when effects are off or on a plain date
    expect(
      resolveSeasonalState(
        makeConfig({ seasonal_effects: 'off', devEnabled: true, preview_holiday: 'halloween' }),
        plainDate
      )
    ).toEqual({
      holiday: 'halloween',
      effectiveMode: 'full',
      source: 'preview',
    });

    // Dev preview override respects subtle mode and reduced motion
    expect(
      resolveSeasonalState(
        makeConfig({ seasonal_effects: 'subtle', devEnabled: true, preview_holiday: 'fall-equinox' }),
        plainDate
      )
    ).toEqual({
      holiday: 'fall-equinox',
      effectiveMode: 'subtle',
      source: 'preview',
    });

    // Dev forced off overrides active holiday date
    expect(
      resolveSeasonalState(
        makeConfig({ seasonal_effects: 'full', devEnabled: true, preview_holiday: 'none' }),
        christmasDate
      )
    ).toEqual({
      holiday: null,
      effectiveMode: 'off',
      source: 'forced-off',
    });

    // Preview setting is ignored if Developer Mode is disabled
    expect(
      resolveSeasonalState(
        makeConfig({ seasonal_effects: 'full', devEnabled: false, preview_holiday: 'halloween' }),
        plainDate
      )
    ).toEqual({
      holiday: null,
      effectiveMode: 'off',
      source: 'date',
    });
  });
});
