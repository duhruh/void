import type { AppConfig, SeasonalEffectsMode } from '../../main/config';

export type HolidayId =
  | 'new-years'
  | 'mlk-day'
  | 'groundhog-day'
  | 'valentines'
  | 'presidents-day'
  | 'st-patricks'
  | 'spring-equinox'
  | 'april-fools'
  | 'easter'
  | 'earth-day'
  | 'memorial-day'
  | 'juneteenth'
  | 'summer-solstice'
  | 'independence-day'
  | 'labor-day'
  | 'fall-equinox'
  | 'indigenous-peoples-day'
  | 'halloween'
  | 'veterans-day'
  | 'thanksgiving'
  | 'winter-solstice'
  | 'christmas';

export type SeasonGroup = 'winter' | 'spring' | 'summer' | 'fall';

export type EventAnchor =
  | { type: 'fixed'; month: number; day: number }
  /** weekday: 0=Sun..6=Sat; nth: 1..5 or -1 for last weekday of the month */
  | { type: 'nth-weekday'; month: number; weekday: number; nth: number }
  | { type: 'easter' };

export interface SeasonalEventDefinition {
  id: HolidayId;
  name: string;
  category: 'holiday' | 'season';
  seasonGroup: SeasonGroup;
  summary: string;
  anchor: EventAnchor;
  /** Number of days before the anchor date to activate (inclusive). */
  daysBefore: number;
  /** Number of days after the anchor date to stay active (inclusive). */
  daysAfter: number;
  /** Higher wins when two windows overlap (30 major holiday, 20 standard, 10 season). */
  priority: number;
  splashTip?: string;
}

/**
 * Declarative schedule for all Void seasonal and holiday easter eggs.
 * To adjust how long any event runs, edit its `daysBefore` and `daysAfter` values.
 * Example: `new-years` anchors on Jan 1 with `daysBefore: 5, daysAfter: 1` (Dec 27 – Jan 2).
 */
export const SEASONAL_EVENTS: readonly SeasonalEventDefinition[] = [
  // ── Winter ──────────────────────────────────────────────────────────────
  {
    id: 'new-years',
    name: "New Year's",
    category: 'holiday',
    seasonGroup: 'winter',
    summary: 'Champagne bubbles, gold confetti & corner starbursts',
    anchor: { type: 'fixed', month: 1, day: 1 },
    daysBefore: 5, // Dec 27
    daysAfter: 1, // Jan 2
    priority: 30,
    splashTip: 'Happy New Year — a good time to rotate old passwords',
  },
  {
    id: 'mlk-day',
    name: 'MLK Jr. Day',
    category: 'holiday',
    seasonGroup: 'winter',
    summary: 'Warm amber-gold candlelight glow & rising light motes',
    anchor: { type: 'nth-weekday', month: 1, weekday: 1, nth: 3 },
    daysBefore: 0,
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'groundhog-day',
    name: 'Groundhog Day',
    category: 'holiday',
    seasonGroup: 'winter',
    summary: 'Crisp pale-blue shadow accent & light late-winter flurries',
    anchor: { type: 'fixed', month: 2, day: 2 },
    daysBefore: 0,
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'valentines',
    name: "Valentine's Day",
    category: 'holiday',
    seasonGroup: 'winter',
    summary: 'Soft rose-quartz vignette & drifting translucent hearts',
    anchor: { type: 'fixed', month: 2, day: 14 },
    daysBefore: 1, // Feb 13
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'presidents-day',
    name: "Presidents' Day",
    category: 'holiday',
    seasonGroup: 'winter',
    summary: 'Antique-gold & slate filigree with subtle star flecks',
    anchor: { type: 'nth-weekday', month: 2, weekday: 1, nth: 3 },
    daysBefore: 0,
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'winter-solstice',
    name: 'Start of Winter',
    category: 'season',
    seasonGroup: 'winter',
    summary: 'Arctic aurora top shimmer, light corner frost & calm snowfall',
    anchor: { type: 'fixed', month: 12, day: 21 },
    daysBefore: 3, // Dec 18
    daysAfter: 0,
    priority: 10,
  },
  {
    id: 'christmas',
    name: 'Christmas',
    category: 'holiday',
    seasonGroup: 'winter',
    summary: 'Frozen crystalline edges, soft fairy lights & falling snow',
    anchor: { type: 'fixed', month: 12, day: 25 },
    daysBefore: 3, // Dec 22
    daysAfter: 1, // Dec 26
    priority: 30,
    splashTip: 'Warm wishes from Void — stay cozy and encrypted',
  },

  // ── Spring ──────────────────────────────────────────────────────────────
  {
    id: 'st-patricks',
    name: "St. Patrick's Day",
    category: 'holiday',
    seasonGroup: 'spring',
    summary: 'Emerald corner glow, prism glint & rare 4-leaf clovers',
    anchor: { type: 'fixed', month: 3, day: 17 },
    daysBefore: 1, // Mar 16
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'spring-equinox',
    name: 'Start of Spring',
    category: 'season',
    seasonGroup: 'spring',
    summary: 'Blossom & mint edge tint with drifting cherry blossoms',
    anchor: { type: 'fixed', month: 3, day: 20 },
    daysBefore: 0,
    daysAfter: 6, // Mar 26
    priority: 10,
  },
  {
    id: 'april-fools',
    name: "April Fools' Day",
    category: 'holiday',
    seasonGroup: 'spring',
    summary: 'Iridescent prism border shimmer & rising soap bubbles',
    anchor: { type: 'fixed', month: 4, day: 1 },
    daysBefore: 0,
    daysAfter: 0,
    priority: 20,
    splashTip: "Tip: 'password123' is still not a strong password",
  },
  {
    id: 'easter',
    name: 'Easter',
    category: 'holiday',
    seasonGroup: 'spring',
    summary: 'Pastel watercolor corners & sunlit spring petals',
    anchor: { type: 'easter' },
    daysBefore: 2, // Good Friday
    daysAfter: 0, // Easter Sunday
    priority: 30,
  },
  {
    id: 'earth-day',
    name: 'Earth Day',
    category: 'holiday',
    seasonGroup: 'spring',
    summary: 'Delicate botanical corner vines & forest dust motes',
    anchor: { type: 'fixed', month: 4, day: 22 },
    daysBefore: 0,
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'memorial-day',
    name: 'Memorial Day',
    category: 'holiday',
    seasonGroup: 'spring',
    summary: 'Muted navy & crimson-poppy vignette with drifting petals',
    anchor: { type: 'nth-weekday', month: 5, weekday: 1, nth: -1 },
    daysBefore: 2, // Saturday
    daysAfter: 0, // Monday
    priority: 20,
  },

  // ── Summer ──────────────────────────────────────────────────────────────
  {
    id: 'juneteenth',
    name: 'Juneteenth',
    category: 'holiday',
    seasonGroup: 'summer',
    summary: 'Crimson, gold & emerald corner glow with ascending sparks',
    anchor: { type: 'fixed', month: 6, day: 19 },
    daysBefore: 0,
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'summer-solstice',
    name: 'Start of Summer',
    category: 'season',
    seasonGroup: 'summer',
    summary: 'Warm golden-hour sunbeam vignette & blinking fireflies',
    anchor: { type: 'fixed', month: 6, day: 21 },
    daysBefore: 0,
    daysAfter: 6, // Jun 27
    priority: 10,
  },
  {
    id: 'independence-day',
    name: 'Independence Day',
    category: 'holiday',
    seasonGroup: 'summer',
    summary: 'Midnight-blue border shimmer & subtle miniature fireworks',
    anchor: { type: 'fixed', month: 7, day: 4 },
    daysBefore: 1, // Jul 3
    daysAfter: 1, // Jul 5
    priority: 30,
  },

  // ── Fall ────────────────────────────────────────────────────────────────
  {
    id: 'labor-day',
    name: 'Labor Day',
    category: 'holiday',
    seasonGroup: 'fall',
    summary: 'Copper-amber late-summer glow & golden wisps',
    anchor: { type: 'nth-weekday', month: 9, weekday: 1, nth: 1 },
    daysBefore: 2, // Saturday
    daysAfter: 0, // Monday
    priority: 20,
  },
  {
    id: 'fall-equinox',
    name: 'Start of Fall',
    category: 'season',
    seasonGroup: 'fall',
    summary: 'Burnt-sienna edge vignette & falling autumn leaves',
    anchor: { type: 'fixed', month: 9, day: 22 },
    daysBefore: 0,
    daysAfter: 7, // Sep 29
    priority: 10,
  },
  {
    id: 'indigenous-peoples-day',
    name: "Indigenous Peoples' / Columbus Day",
    category: 'holiday',
    seasonGroup: 'fall',
    summary: 'Terracotta & turquoise corner trim with warm dust motes',
    anchor: { type: 'nth-weekday', month: 10, weekday: 1, nth: 2 },
    daysBefore: 0,
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'halloween',
    name: 'Halloween',
    category: 'holiday',
    seasonGroup: 'fall',
    summary: 'Corner cobwebs, spectral mist, embers, bats & rappel spider',
    anchor: { type: 'fixed', month: 10, day: 31 },
    daysBefore: 6, // Oct 25
    daysAfter: 0, // Oct 31
    priority: 30,
    splashTip: 'Keep your secrets spooky-strong this Halloween',
  },
  {
    id: 'veterans-day',
    name: 'Veterans Day',
    category: 'holiday',
    seasonGroup: 'fall',
    summary: 'Muted gold & slate corner chevrons with quiet star motes',
    anchor: { type: 'fixed', month: 11, day: 11 },
    daysBefore: 0,
    daysAfter: 0,
    priority: 20,
  },
  {
    id: 'thanksgiving',
    name: 'Thanksgiving',
    category: 'holiday',
    seasonGroup: 'fall',
    summary: 'Cozy hearth-amber glow, golden leaves & rising embers',
    anchor: { type: 'nth-weekday', month: 11, weekday: 4, nth: 4 },
    daysBefore: 1, // Wednesday
    daysAfter: 3, // Sunday
    priority: 30,
    splashTip: 'Wishing you a warm & restful Thanksgiving',
  },
];

export const SEASONAL_EVENTS_BY_ID: Record<HolidayId, SeasonalEventDefinition> = SEASONAL_EVENTS.reduce(
  (acc, event) => {
    acc[event.id] = event;
    return acc;
  },
  {} as Record<HolidayId, SeasonalEventDefinition>
);

const MS_PER_DAY = 86_400_000;

export interface SimpleDate {
  year: number;
  month: number; // 1..12
  day: number; // 1..31
}

function toUtcDayIndex(year: number, month: number, day: number): number {
  return Math.floor(Date.UTC(year, month - 1, day) / MS_PER_DAY);
}

function fromUtcDayIndex(dayIndex: number): Date {
  return new Date(dayIndex * MS_PER_DAY);
}

export function isHolidayId(value: unknown): value is HolidayId {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(SEASONAL_EVENTS_BY_ID, value);
}

/**
 * Anonymous Gregorian algorithm (Computus) returning Easter Sunday for a given year.
 */
export function getEasterDate(year: number): SimpleDate {
  const a = year % 19;
  const b = Math.floor(year / 100);
  const c = year % 100;
  const d = Math.floor(b / 4);
  const e = b % 4;
  const f = Math.floor((b + 8) / 25);
  const g = Math.floor((b - f + 1) / 3);
  const h = (19 * a + b - d - g + 15) % 30;
  const i = Math.floor(c / 4);
  const k = c % 4;
  const l = (32 + 2 * e + 2 * i - h - k) % 7;
  const m = Math.floor((a + 11 * h + 22 * l) / 451);
  const month = Math.floor((h + l - 7 * m + 114) / 31);
  const day = ((h + l - 7 * m + 114) % 31) + 1;
  return { year, month, day };
}

/**
 * Resolves the Nth occurrence of a weekday in a given month (1..12).
 * Pass `nth: -1` for the last occurrence of that weekday in the month.
 */
export function getNthWeekdayDate(
  year: number,
  month: number,
  weekday: number,
  nth: number
): SimpleDate {
  if (nth === -1) {
    const lastDay = new Date(Date.UTC(year, month, 0));
    const diff = (lastDay.getUTCDay() - weekday + 7) % 7;
    return { year, month, day: lastDay.getUTCDate() - diff };
  }
  const firstDay = new Date(Date.UTC(year, month - 1, 1));
  const offset = (weekday - firstDay.getUTCDay() + 7) % 7;
  const day = 1 + offset + (nth - 1) * 7;
  return { year, month, day };
}

function resolveAnchorDate(event: SeasonalEventDefinition, year: number): SimpleDate {
  switch (event.anchor.type) {
    case 'fixed':
      return { year, month: event.anchor.month, day: event.anchor.day };
    case 'nth-weekday':
      return getNthWeekdayDate(year, event.anchor.month, event.anchor.weekday, event.anchor.nth);
    case 'easter':
      return getEasterDate(year);
  }
}

export function getEventDateRange(
  event: SeasonalEventDefinition,
  year: number
): { start: Date; end: Date } {
  const anchor = resolveAnchorDate(event, year);
  const anchorIndex = toUtcDayIndex(anchor.year, anchor.month, anchor.day);
  return {
    start: fromUtcDayIndex(anchorIndex - event.daysBefore),
    end: fromUtcDayIndex(anchorIndex + event.daysAfter),
  };
}

const SHORT_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function formatUtcShortDate(d: Date): string {
  return `${SHORT_MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}`;
}

export function formatEventRuntime(
  event: SeasonalEventDefinition,
  year: number = new Date().getFullYear()
): string {
  const { start, end } = getEventDateRange(event, year);
  const startLabel = formatUtcShortDate(start);
  const endLabel = formatUtcShortDate(end);
  if (startLabel === endLabel) {
    return startLabel;
  }
  return `${startLabel} – ${endLabel}`;
}

/**
 * Returns the highest-priority active holiday/season for the local calendar date.
 * Checks anchor years `year - 1`, `year`, and `year + 1` so year-wrapping windows
 * such as New Year's (Dec 27 – Jan 2) work identically on Dec 27–31 and Jan 1–2.
 */
export function getActiveHolidayForDate(date: Date = new Date()): HolidayId | null {
  const todayIndex = toUtcDayIndex(date.getFullYear(), date.getMonth() + 1, date.getDate());
  const localYear = date.getFullYear();

  let best: SeasonalEventDefinition | null = null;

  for (const event of SEASONAL_EVENTS) {
    for (const candidateYear of [localYear - 1, localYear, localYear + 1]) {
      const anchor = resolveAnchorDate(event, candidateYear);
      const anchorIndex = toUtcDayIndex(anchor.year, anchor.month, anchor.day);
      const startIndex = anchorIndex - event.daysBefore;
      const endIndex = anchorIndex + event.daysAfter;
      if (todayIndex >= startIndex && todayIndex <= endIndex) {
        if (!best || event.priority > best.priority) {
          best = event;
        }
        break;
      }
    }
  }

  return best ? best.id : null;
}

export interface ResolvedSeasonalState {
  holiday: HolidayId | null;
  effectiveMode: SeasonalEffectsMode;
  source: 'preview' | 'forced-off' | 'date' | 'disabled';
}

export function resolveSeasonalState(
  config?: AppConfig | null,
  date: Date = new Date(),
  reducedMotion = false
): ResolvedSeasonalState {
  const devEnabled = Boolean(config?.developer?.enabled);
  const preview = config?.developer?.preview_holiday;

  if (devEnabled && preview === 'none') {
    return { holiday: null, effectiveMode: 'off', source: 'forced-off' };
  }

  if (devEnabled && isHolidayId(preview)) {
    const mode: SeasonalEffectsMode = reducedMotion
      ? 'subtle'
      : config?.theme?.seasonal_effects === 'subtle'
        ? 'subtle'
        : 'full';
    return { holiday: preview, effectiveMode: mode, source: 'preview' };
  }

  const userMode: SeasonalEffectsMode = config?.theme?.seasonal_effects ?? 'full';
  if (userMode === 'off') {
    return { holiday: null, effectiveMode: 'off', source: 'disabled' };
  }

  const active = getActiveHolidayForDate(date);
  if (!active) {
    return { holiday: null, effectiveMode: 'off', source: 'date' };
  }

  return {
    holiday: active,
    effectiveMode: reducedMotion ? 'subtle' : userMode,
    source: 'date',
  };
}
