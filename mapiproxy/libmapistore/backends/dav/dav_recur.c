/*
   CalDAV mapistore backend: recurring series and exceptions

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   The RRULE ↔ RecurrencePattern mapping follows libexchange2ical
   (ical2exchange_property.c / exchange2ical_property.c), fixed: Saturday,
   weekly PatternType, UNTIL, n-th weekday and FirstDateTime per [MS-OXOCAL]
   2.2.1.44.1. The series is walked in DTSTART's wall clock (libical on naive
   times), so a 09:00 series stays 09:00 across DST; only values written in
   another zone than DTSTART's are converted (dav_tz). The walk stops at the
   last EXDATE/RECURRENCE-ID, or at COUNT/UNTIL for the end date.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <libical/ical.h>

#include "libmapi/libmapi.h"
#include "libmapi/oc_log.h"
#include "dav_tz.h"
#include "dav_recur.h"

#define FT_EPOCH	11644473600LL	/* seconds from 1601-01-01 to 1970-01-01 */
#define NEVER_END_DATE	0x5AE980DF	/* what Outlook writes for "no end" */
#define MAX_WALK	100000		/* occurrences walked at most for the end date */
/* shortcut: exceptions further than this many occurrences are stale (55 years of a daily series);
   raise it if a real series ever needs one later — each 10000 costs ~20 ms */
#define MAX_MATCH	20000
#define NONE		ICAL_RECURRENCE_ARRAY_MAX

static const char *const DAYS[] = { "SU", "MO", "TU", "WE", "TH", "FR", "SA" };

/* ---- times: minutes since 1601 of a wall-clock time ---- */

static uint32_t to_min(const struct icaltimetype *tt)
{
	struct tm tm = { .tm_year = tt->year - 1900, .tm_mon = tt->month - 1, .tm_mday = tt->day,
			 .tm_hour = tt->is_date ? 0 : tt->hour, .tm_min = tt->is_date ? 0 : tt->minute };
	return (uint32_t)((timegm(&tm) + FT_EPOCH) / 60);
}

static struct tm from_min(uint32_t m)
{
	time_t t = (time_t)m * 60 - FT_EPOCH;
	struct tm tm;
	gmtime_r(&t, &tm);
	return tm;
}

static uint32_t day_of(uint32_t m) { return m - m % 1440; }

/* "YYYYMMDD" / "YYYYMMDDTHHMMSS[Z]" (as dav_tz.c); false if malformed */
static bool parse_dt(const char *v, struct icaltimetype *tt, bool *utc)
{
	size_t n = v ? strlen(v) : 0, i;
	int y, mo, d, h = 0, mi = 0, s = 0;

	if (n != 8 && n != 15 && n != 16) return false;
	for (i = 0; i < n; i++)
		if (!(i == 8 ? v[i] == 'T' : i == 15 ? (v[i] == 'Z' || v[i] == 'z') : (v[i] >= '0' && v[i] <= '9'))) return false;
	if (sscanf(v, "%4d%2d%2d", &y, &mo, &d) != 3) return false;
	if (n > 8 && sscanf(v + 9, "%2d%2d%2d", &h, &mi, &s) != 3) return false;
	if (mo < 1 || mo > 12 || d < 1 || d > icaltime_days_in_month(mo, y) || h > 23 || mi > 59 || s > 60) return false;
	*tt = icaltime_null_time();
	tt->year = y; tt->month = mo; tt->day = d; tt->hour = h; tt->minute = mi; tt->second = s;
	tt->is_date = n == 8;
	*utc = n == 16;
	return true;
}

static char *param(TALLOC_CTX *mem, const struct dav_line *l, const char *name)
{
	size_t i, n = strlen(name);

	for (i = 0; i < l->nparams; i++) {
		const char *p = l->params[i];
		if (strncasecmp(p, name, n) == 0 && p[n] == '=') {
			p += n + 1;
			n = strlen(p);
			if (n >= 2 && p[0] == '"' && p[n - 1] == '"') return talloc_strndup(mem, p + 1, n - 2);
			return talloc_strdup(mem, p);
		}
	}
	return NULL;
}

/* DTSTART's form: the clock every blob value is in */
struct series {
	const struct dav_ical	*ic;
	char			*tzid;	/* NULL: UTC, floating or DATE */
	bool			utc, date;
	struct icaltimetype	start;
};

static bool series_of(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *m, struct series *s)
{
	struct dav_line *l = dav_icomp_find(m, "DTSTART", 0);

	memset(s, 0, sizeof *s);
	s->ic = ic;
	if (!l || !parse_dt(l->value, &s->start, &s->utc)) return false;
	s->date = s->start.is_date;
	if (!s->date && !s->utc) s->tzid = param(mem, l, "TZID");
	return true;
}

/* value (of line l) in the series' wall clock */
static bool local_of(TALLOC_CTX *mem, const struct series *s, const struct dav_line *l, const char *value,
		     struct icaltimetype *tt)
{
	struct dav_line one;
	char *tzid, *text;
	bool utc;

	if (!parse_dt(value, tt, &utc)) return false;
	tzid = utc || tt->is_date ? NULL : param(mem, l, "TZID");
	if (s->date ? tt->is_date : (!tt->is_date && utc == s->utc
				     && (tzid && s->tzid ? strcmp(tzid, s->tzid) == 0 : tzid == s->tzid))) return true;
	one = *l;
	one.value = discard_const_p(char, value);
	/* shortcut: a floating series reads values of other zones as UTC; upgrade if a client mixes them */
	text = dav_tz_local(mem, s->ic, s->date ? NULL : s->tzid, dav_tz_utc(s->ic, &one), s->date);
	return text && parse_dt(text, tt, &utc);
}

/* ---- the rule ---- */

static int count_of(const short *a, int max)
{
	int n = 0;
	while (n < max && a[n] != NONE) n++;
	return n;
}

static bool rule_of(const struct dav_icomp *m, struct icalrecurrencetype *r)
{
	struct dav_line *l = m ? dav_icomp_find(m, "RRULE", 0) : NULL;

	if (!l || dav_icomp_find(m, "RRULE", 1) || dav_icomp_find(m, "RDATE", 0)) return false;
	*r = icalrecurrencetype_from_string(l->value);
	return r->freq != ICAL_NO_RECURRENCE;
}

bool dav_recur_supported(const struct dav_icomp *m)
{
	struct icalrecurrencetype r;
	int nday, i, pos;

	if (!rule_of(m, &r) || r.freq < ICAL_DAILY_RECURRENCE || r.freq > ICAL_YEARLY_RECURRENCE) return false;
	if (r.by_hour[0] != NONE || r.by_minute[0] != NONE || r.by_second[0] != NONE
	    || r.by_year_day[0] != NONE || r.by_week_no[0] != NONE) return false;
	nday = count_of(r.by_day, ICAL_BY_DAY_SIZE);
	if (count_of(r.by_set_pos, ICAL_BY_SETPOS_SIZE) > 1 || count_of(r.by_month_day, ICAL_BY_MONTHDAY_SIZE) > 1
	    || count_of(r.by_month, ICAL_BY_MONTH_SIZE) > 1) return false;
	if (r.by_set_pos[0] != NONE && (nday == 0 || r.by_set_pos[0] < -1 || r.by_set_pos[0] == 0 || r.by_set_pos[0] > 4)) return false;
	if (r.by_month_day[0] != NONE && (nday || r.by_month_day[0] == 0 || r.by_month_day[0] < -1)) return false;
	if (r.by_month[0] != NONE && r.freq != ICAL_YEARLY_RECURRENCE) return false;
	/* Outlook's daily and weekly patterns hold no day of month nor position */
	if (r.freq <= ICAL_WEEKLY_RECURRENCE && (r.by_month_day[0] != NONE || r.by_set_pos[0] != NONE)) return false;
	/* Outlook's yearly month is DTSTART's */
	if (r.by_month[0] != NONE) {
		struct dav_line *ds = dav_icomp_find(m, "DTSTART", 0);
		struct icaltimetype st;
		bool utc;
		if (!ds || !parse_dt(ds->value, &st, &utc) || st.month != r.by_month[0]) return false;
	}
	for (i = 0; i < nday; i++) {
		pos = icalrecurrencetype_day_position(r.by_day[i]);
		/* weekly days carry no ordinal; monthly/yearly: one "n-th day" or plain days + BYSETPOS */
		if (r.freq <= ICAL_WEEKLY_RECURRENCE ? pos != 0
		    : r.by_set_pos[0] != NONE ? pos != 0 : (nday != 1 || pos == 0 || pos < -1 || pos > 4)) return false;
	}
	/* Outlook's "every weekday" is daily with days; only every week */
	if (r.freq == ICAL_DAILY_RECURRENCE && nday && r.interval > 1) return false;
	/* yearly BYDAY/BYMONTHDAY without BYMONTH means days of every month or of the year */
	if (r.freq == ICAL_YEARLY_RECURRENCE && r.by_month[0] == NONE && (nday || r.by_month_day[0] != NONE)) return false;
	return true;
}

/* minutes from 1601-01-01 to the first of the month `months` later */
static uint32_t months_min(uint32_t months)
{
	uint32_t i, days = 0;
	for (i = 0; i < months; i++) days += icaltime_days_in_month(i % 12 + 1, 1601 + i / 12);
	return days * 1440;
}

static void fill_pattern(struct RecurrencePattern *p, const struct icalrecurrencetype *r, const struct icaltimetype *start)
{
	uint32_t mask = 0, interval = r->interval > 0 ? r->interval : 1;
	int i, pos = r->by_set_pos[0] != NONE ? r->by_set_pos[0] : 0, dow = icaltime_day_of_week(*start) - 1;

	for (i = 0; i < ICAL_BY_DAY_SIZE && r->by_day[i] != NONE; i++) {
		mask |= 1u << (icalrecurrencetype_day_day_of_week(r->by_day[i]) - 1);
		if (!pos) pos = icalrecurrencetype_day_position(r->by_day[i]);
	}
	p->ReaderVersion = p->WriterVersion = 0x3004;
	p->CalendarType = CAL_DEFAULT;
	p->SlidingFlag = 0;
	p->FirstDOW = r->week_start != ICAL_NO_WEEKDAY ? r->week_start - 1 : FirstDOW_Monday;
	p->StartDate = to_min(start) - (start->is_date ? 0 : start->hour * 60 + start->minute);
	switch (r->freq) {
	case ICAL_DAILY_RECURRENCE:
		p->RecurFrequency = RecurFrequency_Daily;
		if (!mask) {
			p->PatternType = PatternType_Day;
			p->Period = 1440 * interval;
			p->FirstDateTime = p->StartDate % p->Period;
			return;
		}
		interval = 1;	/* every weekday: a weekly pattern, [MS-OXOCAL] 2.2.1.44.1 */
		/* fall through */
	case ICAL_WEEKLY_RECURRENCE:
		if (r->freq == ICAL_WEEKLY_RECURRENCE) p->RecurFrequency = RecurFrequency_Weekly;
		p->PatternType = PatternType_Week;
		p->Period = interval;
		p->PatternTypeSpecific.WeekRecurrencePattern = mask ? mask : 1u << dow;
		/* minutes to the first day of the week (FirstDOW) holding StartDate, modulo the period */
		p->FirstDateTime = (p->StartDate - ((dow - p->FirstDOW + 7) % 7) * 1440) % (interval * 10080);
		return;
	default:
		p->RecurFrequency = r->freq == ICAL_YEARLY_RECURRENCE ? RecurFrequency_Yearly : RecurFrequency_Monthly;
		p->Period = r->freq == ICAL_YEARLY_RECURRENCE ? 12 * interval : interval;
		if (mask) {
			p->PatternType = PatternType_MonthNth;
			p->PatternTypeSpecific.MonthRecurrencePattern.WeekRecurrencePattern = mask;
			p->PatternTypeSpecific.MonthRecurrencePattern.N = pos == -1 ? RecurrenceN_Last : pos;
		} else {
			p->PatternType = PatternType_Month;
			/* shortcut: Outlook's day 29-31 means "or the month's last day", iCal skips such months;
			   -1 is read as 31 (Outlook's "last day") */
			p->PatternTypeSpecific.Day = r->by_month_day[0] == NONE ? start->day
						   : r->by_month_day[0] == -1 ? 31 : r->by_month_day[0];
		}
		p->FirstDateTime = months_min(((start->year - 1601) * 12 + start->month - 1) % p->Period);
	}
}

/* ---- occurrences ---- */

struct target {
	uint32_t		min;	/* original start, series wall clock */
	struct dav_icomp	*ovr;	/* NULL: an EXDATE */
	bool			hit;
};

static int cmp_target(const void *a, const void *b)
{
	const struct target *x = a, *y = b;
	return x->min < y->min ? -1 : x->min > y->min;
}

/* Walks the rule up to stop (0: its end); marks targets that are occurrences.
   0: done; 1: stopped after cap occurrences; -1: libical refused the rule. */
static int walk(const struct icalrecurrencetype *r, const struct icaltimetype *start, uint32_t stop, uint32_t cap,
		 struct target *t, size_t nt, uint32_t *count, uint32_t *last)
{
	icalrecur_iterator *it = icalrecur_iterator_new(*r, *start);
	struct icaltimetype occ;
	uint32_t c = 0, m;
	size_t i = 0;

	if (!it) return -1;
	for (occ = icalrecur_iterator_next(it); !icaltime_is_null_time(occ); occ = icalrecur_iterator_next(it)) {
		m = to_min(&occ);
		if (stop && m > stop) break;
		if (++c > cap) {
			icalrecur_iterator_free(it);
			return 1;
		}
		while (i < nt && t[i].min < m) i++;
		for (; i < nt && t[i].min == m; i++) t[i].hit = true;
		*last = m;
	}
	icalrecur_iterator_free(it);
	if (count) *count = c;
	return 0;
}

/* The UNTIL in the series' wall clock (iCal writes it in UTC for zoned series). */
static bool until_local(TALLOC_CTX *mem, const struct series *s, struct icaltimetype *u)
{
	if (icaltime_is_null_time(*u)) return true;
	if (u->is_date && !s->date) {
		u->hour = 23; u->minute = 59; u->second = 59; u->is_date = 0;
	} else if (!u->is_date && icaltime_is_utc(*u) && !s->utc) {
		struct tm tm = { .tm_year = u->year - 1900, .tm_mon = u->month - 1, .tm_mday = u->day,
				 .tm_hour = u->hour, .tm_min = u->minute, .tm_sec = u->second };
		char *text = dav_tz_local(mem, s->ic, s->date ? NULL : s->tzid, ((int64_t)timegm(&tm) + FT_EPOCH) * 10000000LL, s->date);
		bool utc;
		if (!text || !parse_dt(text, u, &utc)) return false;
	} else if (!u->is_date && s->date) {
		u->is_date = 1;
	}
	u->zone = NULL;
	return true;
}

/* ---- exceptions ---- */

static char *text_of(TALLOC_CTX *mem, const struct dav_icomp *c, const char *name)
{
	struct dav_line *l = dav_icomp_find(c, name, 0);
	return l ? dav_text_unescape(mem, l->value) : NULL;
}

static bool differs(const char *a, const char *b) { return (a == NULL) != (b == NULL) || (a && strcmp(a, b)); }

/* minutes before start of the display VALARM, -1 if none */
static int reminder_of(const struct dav_icomp *c)
{
	struct dav_icomp *a;
	unsigned i;

	for (i = 0; (a = dav_ical_child(c, "VALARM", i)); i++) {
		struct dav_line *act = dav_icomp_find(a, "ACTION", 0), *trig = dav_icomp_find(a, "TRIGGER", 0);
		struct icaldurationtype d;
		if (!act || strcasecmp(act->value, "DISPLAY") || !trig) continue;
		/* shortcut: absolute and RELATED=END triggers read as no reminder; upgrade when a client writes them */
		d = icaldurationtype_from_string(trig->value);
		if (icaldurationtype_is_bad_duration(d)) continue;
		return -icaldurationtype_as_int(d) / 60;
	}
	return -1;
}

/* ANSI copy of the text; shortcut: Latin-1 only (others '?'), Outlook reads the Unicode copy in ExtendedException */
static void msg_of(TALLOC_CTX *mem, struct Exception_Msg *m, const char *utf8)
{
	size_t n = 0, i;
	uint8_t *out = talloc_array(mem, uint8_t, strlen(utf8) + 1);
	const uint8_t *s = (const uint8_t *)utf8;

	for (i = 0; out && s[i]; i++) {
		if (s[i] < 0x80) out[n++] = s[i];
		else if ((s[i] & 0xE0) == 0xC0 && (s[i + 1] & 0xC0) == 0x80) {
			unsigned cp = ((s[i] & 0x1F) << 6) | (s[i + 1] & 0x3F);
			out[n++] = cp <= 0xFF ? cp : '?';
			i++;
		} else if ((s[i] & 0xC0) != 0x80) out[n++] = '?';
	}
	m->msgLength2 = n;
	m->msgLength = n + 1;
	m->msg = out;
}

/* ExceptionInfo times are the series' local wall clock in minutes since 1601, as the pattern's dates */
static bool exception_of(TALLOC_CTX *mem, const struct series *s, const struct dav_icomp *master, const struct target *t,
			 struct ExceptionInfo *e, struct ExtendedException *x)
{
	struct dav_icomp *o = t->ovr;
	struct dav_line *ds = dav_icomp_find(o, "DTSTART", 0), *de = dav_icomp_find(o, "DTEND", 0), *du;
	struct icaltimetype st, en;
	char *ms = text_of(mem, master, "SUMMARY"), *os = text_of(mem, o, "SUMMARY");
	char *ml = text_of(mem, master, "LOCATION"), *ol = text_of(mem, o, "LOCATION");
	struct dav_line *mt = dav_icomp_find(master, "TRANSP", 0), *ot = dav_icomp_find(o, "TRANSP", 0);
	bool mfree = mt && strcasecmp(mt->value, "TRANSPARENT") == 0, ofree = ot && strcasecmp(ot->value, "TRANSPARENT") == 0;
	int mr = reminder_of(master), orr = reminder_of(o);

	if (!ds || !local_of(mem, s, ds, ds->value, &st)) return false;
	e->StartDateTime = to_min(&st);
	if (de && local_of(mem, s, de, de->value, &en)) {
		e->EndDateTime = to_min(&en);
	} else if ((du = dav_icomp_find(o, "DURATION", 0)) && !icaldurationtype_is_bad_duration(icaldurationtype_from_string(du->value))) {
		e->EndDateTime = e->StartDateTime + icaldurationtype_as_int(icaldurationtype_from_string(du->value)) / 60;
	} else {
		e->EndDateTime = e->StartDateTime + (st.is_date ? 1440 : 0);
	}
	e->OriginalStartDate = t->min;
	if (differs(ms, os)) {
		e->OverrideFlags |= ARO_SUBJECT;
		msg_of(mem, &e->Subject.subjectMsg, os ? os : "");
		x->Subject = os ? os : "";
	}
	if (differs(ml, ol)) {
		e->OverrideFlags |= ARO_LOCATION;
		msg_of(mem, &e->Location.locationMsg, ol ? ol : "");
		x->Location = ol ? ol : "";
	}
	if (mfree != ofree) {
		e->OverrideFlags |= ARO_BUSYSTATUS;
		e->BusyStatus.bStatus = ofree ? olFree : olBusy;
	}
	if ((mr < 0) != (orr < 0)) {
		e->OverrideFlags |= ARO_REMINDER;
		e->ReminderSet.rSet = orr >= 0;
	}
	if (orr >= 0 && orr != mr) {
		e->OverrideFlags |= ARO_REMINDERDELTA;
		e->ReminderDelta.rDelta = orr;
	}
	if (differs(text_of(mem, master, "DESCRIPTION"), text_of(mem, o, "DESCRIPTION"))) e->OverrideFlags |= ARO_EXCEPTIONAL_BODY;
	x->ChangeHighlight.Size = 4;
	x->StartDateTime = e->StartDateTime;
	x->EndDateTime = e->EndDateTime;
	x->OriginalStartDate = e->OriginalStartDate;
	return true;
}

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
	return x < y ? -1 : x > y;
}

struct exc {
	struct ExceptionInfo		e;
	struct ExtendedException	x;
	struct dav_icomp		*ovr;
};

static int cmp_exc(const void *a, const void *b)
{
	const struct exc *x = a, *y = b;
	return x->e.StartDateTime < y->e.StartDateTime ? -1 : x->e.StartDateTime > y->e.StartDateTime;
}

/* EXDATEs and overrides of the object, in the series' clock, sorted */
static struct target *targets_of(TALLOC_CTX *mem, const struct series *s, const struct dav_icomp *m, size_t *n)
{
	struct target *t = NULL;
	struct dav_icomp **ovr;
	struct dav_line *l;
	struct icaltimetype tt;
	size_t i, novr;
	unsigned k;

	*n = 0;
	for (k = 0; (l = dav_icomp_find(m, "EXDATE", k)); k++) {
		char *list = talloc_strdup(mem, l->value), *save = NULL, *v;
		for (v = list ? strtok_r(list, ",", &save) : NULL; v; v = strtok_r(NULL, ",", &save)) {
			if (!local_of(mem, s, l, v, &tt)) {
				OC_DEBUG(3, "DAV backend: EXDATE %s unreadable, skipped\n", v);
				continue;
			}
			if (!(t = talloc_realloc(mem, t, struct target, *n + 1))) return NULL;
			t[(*n)++] = (struct target){ to_min(&tt), NULL, false };
		}
	}
	ovr = dav_ical_overrides(mem, s->ic, &novr);
	for (i = 0; i < novr; i++) {
		l = dav_icomp_find(ovr[i], "RECURRENCE-ID", 0);
		if (!local_of(mem, s, l, l->value, &tt)) {
			OC_DEBUG(3, "DAV backend: RECURRENCE-ID %s unreadable, override left out of Outlook\n", l->value);
			continue;
		}
		if (!(t = talloc_realloc(mem, t, struct target, *n + 1))) return NULL;
		t[(*n)++] = (struct target){ to_min(&tt), ovr[i], false };
	}
	if (*n) qsort(t, *n, sizeof *t, cmp_target);
	return t ? t : talloc_zero(mem, struct target);
}

enum mapistore_error dav_recur_to_mapi(TALLOC_CTX *mem, const struct dav_ical *ic, struct AppointmentRecurrencePattern **out)
{
	return dav_recur_exceptions(mem, ic, out, NULL);
}

enum mapistore_error dav_recur_exceptions(TALLOC_CTX *mem, const struct dav_ical *ic, struct AppointmentRecurrencePattern **out,
					  struct dav_icomp ***ovr)
{
	struct dav_icomp *m = ic ? dav_ical_master(ic) : NULL;
	struct AppointmentRecurrencePattern *a = NULL;
	struct RecurrencePattern *p;
	struct icalrecurrencetype r;
	struct series s;
	struct target *t;
	struct exc *ex;
	struct dav_line *de;
	TALLOC_CTX *tmp;
	uint32_t last = 0, count = 0, dur = 0;
	int w;
	size_t nt, i, nd = 0;

	if (!m || !dav_icomp_find(m, "RRULE", 0)) return MAPISTORE_ERR_NOT_FOUND;
	if (!dav_recur_supported(m)) return MAPISTORE_ERR_INVALID_DATA;
	tmp = talloc_new(NULL);
	if (!tmp) return MAPISTORE_ERR_NO_MEMORY;
	rule_of(m, &r);
	if (!series_of(tmp, ic, m, &s) || !until_local(tmp, &s, &r.until)) goto invalid;
	a = talloc_zero(mem, struct AppointmentRecurrencePattern);
	if (!a) goto nomem;
	p = &a->RecurrencePattern;
	fill_pattern(p, &r, &s.start);
	if (r.count || !icaltime_is_null_time(r.until)) {
		if ((w = walk(&r, &s.start, 0, MAX_WALK, NULL, 0, &count, &last)) || !count) {
			if (w < 0) OC_DEBUG(3, "DAV backend: libical cannot iterate the rule; not shown as a series\n");
			else if (w) OC_DEBUG(3, "DAV backend: series with more than %d occurrences not shown as a series\n", MAX_WALK);
			else OC_DEBUG(3, "DAV backend: series without occurrences not shown as a series\n");
			goto invalid;
		}
		p->EndType = r.count ? END_AFTER_N_OCCURRENCES : END_AFTER_DATE;
		p->OccurrenceCount = count;
		p->EndDate = day_of(last);
	} else {
		p->EndType = END_NEVER_END;
		p->OccurrenceCount = 0x0A;
		p->EndDate = NEVER_END_DATE;
	}

	a->ReaderVersion2 = 0x3006;
	a->WriterVersion2 = 0x3009;
	a->StartTimeOffset = s.date ? 0 : s.start.hour * 60 + s.start.minute;
	/* wall-clock length, as Outlook's offsets: an all-day event is 1440 even on a DST day */
	if ((de = dav_icomp_find(m, "DTEND", 0))) {
		struct icaltimetype en;
		if (local_of(tmp, &s, de, de->value, &en) && to_min(&en) > to_min(&s.start)) dur = to_min(&en) - to_min(&s.start);
	} else if ((de = dav_icomp_find(m, "DURATION", 0)) && !icaldurationtype_is_bad_duration(icaldurationtype_from_string(de->value))) {
		dur = icaldurationtype_as_int(icaldurationtype_from_string(de->value)) / 60;
	} else if (s.date) {
		dur = 1440;
	}
	a->EndTimeOffset = a->StartTimeOffset + dur;

	if (!(t = targets_of(tmp, &s, m, &nt))) goto nomem;
	/* targets past the bound are stale: never hit, logged below (Review Focus 4) */
	if (nt && walk(&r, &s.start, t[nt - 1].min, MAX_MATCH, t, nt, NULL, &last) < 0) {
		OC_DEBUG(3, "DAV backend: libical cannot iterate the rule; not shown as a series\n");
		goto invalid;
	}
	p->DeletedInstanceDates = talloc_array(a, uint32_t, nt + 1);
	p->ModifiedInstanceDates = talloc_array(a, uint32_t, nt + 1);
	ex = talloc_zero_array(tmp, struct exc, nt + 1);
	if (!p->DeletedInstanceDates || !p->ModifiedInstanceDates || !ex) goto nomem;
	for (i = 0; i < nt; i++) {
		if (!t[i].hit) {
			OC_DEBUG(3, "DAV backend: %s at minute %u is not an occurrence of the series (within %d); left out of Outlook\n",
				 t[i].ovr ? "override" : "EXDATE", t[i].min, MAX_MATCH);
			continue;
		}
		if (t[i].ovr && !exception_of(a, &s, m, &t[i], &ex[a->ExceptionCount].e, &ex[a->ExceptionCount].x)) {
			OC_DEBUG(3, "DAV backend: override at minute %u has no readable DTSTART; left out of Outlook\n", t[i].min);
			continue;
		}
		if (t[i].ovr) ex[a->ExceptionCount++].ovr = t[i].ovr;
		if (!nd || p->DeletedInstanceDates[nd - 1] != day_of(t[i].min)) p->DeletedInstanceDates[nd++] = day_of(t[i].min);
	}
	p->DeletedInstanceCount = nd;
	/* ExceptionInfo, ExtendedException and ModifiedInstanceDates share one order: by new start */
	qsort(ex, a->ExceptionCount, sizeof *ex, cmp_exc);
	a->ExceptionInfo = talloc_array(a, struct ExceptionInfo, a->ExceptionCount + 1);
	a->ExtendedException = talloc_array(a, struct ExtendedException, a->ExceptionCount + 1);
	if (!a->ExceptionInfo || !a->ExtendedException) goto nomem;
	if (ovr && !(*ovr = talloc_array(a, struct dav_icomp *, a->ExceptionCount + 1))) goto nomem;
	for (i = 0; i < a->ExceptionCount; i++) {
		if (ovr) (*ovr)[i] = ex[i].ovr;
		a->ExceptionInfo[i] = ex[i].e;
		a->ExtendedException[i] = ex[i].x;
		p->ModifiedInstanceDates[i] = day_of(ex[i].e.StartDateTime);
	}
	p->ModifiedInstanceCount = a->ExceptionCount;
	talloc_free(tmp);
	*out = a;
	return MAPISTORE_SUCCESS;
invalid:
	talloc_free(tmp);
	talloc_free(a);
	return MAPISTORE_ERR_INVALID_DATA;
nomem:
	talloc_free(tmp);
	talloc_free(a);
	return MAPISTORE_ERR_NO_MEMORY;
}

/* ---- Outlook → iCal ---- */

/* the blob value of local minute m, as DTSTART writes it; *params: TZID / VALUE=DATE */
static char *value_of(TALLOC_CTX *mem, uint32_t m, bool date, const char *tzid, bool utc, const char **params)
{
	struct tm tm = from_min(m);

	params[0] = date ? "VALUE=DATE" : tzid ? talloc_asprintf(mem, "TZID=%s", tzid) : NULL;
	params[1] = NULL;
	if (date) return talloc_asprintf(mem, "%04d%02d%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
	return talloc_asprintf(mem, "%04d%02d%02dT%02d%02d%02d%s", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
			       tm.tm_hour, tm.tm_min, tm.tm_sec, utc ? "Z" : "");
}

/* UTC FILETIME of local minute m */
static int64_t utc_of(TALLOC_CTX *mem, const struct dav_ical *ic, uint32_t m, bool date, const char *tzid, bool utc)
{
	const char *params[2];
	struct dav_line l = { .name = discard_const_p(char, "DTSTART") };

	l.value = value_of(mem, m, date, tzid, utc, params);
	l.params = discard_const_p(char *, params);
	l.nparams = params[0] ? 1 : 0;
	return l.value ? dav_tz_utc(ic, &l) : 0;
}

static bool valid_pattern(const struct RecurrencePattern *p)
{
	uint32_t days = p->PatternType == PatternType_MonthNth ? p->PatternTypeSpecific.MonthRecurrencePattern.WeekRecurrencePattern
						       : p->PatternTypeSpecific.WeekRecurrencePattern;

	if (p->RecurFrequency < RecurFrequency_Daily || p->RecurFrequency > RecurFrequency_Yearly || p->Period == 0
	    || p->FirstDOW > FirstDOW_Saturday) return false;
	if (p->RecurFrequency == RecurFrequency_Yearly && p->Period % 12) return false;
	switch (p->PatternType) {
	case PatternType_Day: return p->RecurFrequency == RecurFrequency_Daily && p->Period % 1440 == 0;
	case PatternType_Week: return days && days < 0x80 && p->RecurFrequency <= RecurFrequency_Weekly;
	case PatternType_Month: return p->PatternTypeSpecific.Day >= 1 && p->PatternTypeSpecific.Day <= 31;
	case PatternType_MonthEnd: return true;
	case PatternType_MonthNth: return days && days < 0x80 && p->PatternTypeSpecific.MonthRecurrencePattern.N >= 1
					  && p->PatternTypeSpecific.MonthRecurrencePattern.N <= 5;
	default: return false;	/* Hijri calendars */
	}
}

static char *days_text(char *out, uint32_t mask)
{
	int i;
	bool first = true;

	for (i = 1; out && i <= 7; i++) {	/* MO..SA, then SU */
		if (!(mask & (1u << (i % 7)))) continue;
		out = talloc_asprintf_append_buffer(out, "%s%s", first ? "" : ",", DAYS[i % 7]);
		first = false;
	}
	return out;
}

static char *rule_text(TALLOC_CTX *mem, const struct dav_ical *ic, const struct AppointmentRecurrencePattern *a,
		       bool date, const char *tzid, bool utc)
{
	static const char *const freq[] = { "DAILY", "WEEKLY", "MONTHLY", "YEARLY" };
	const struct RecurrencePattern *p = &a->RecurrencePattern;
	uint32_t interval = p->PatternType == PatternType_Day ? p->Period / 1440
			  : p->RecurFrequency == RecurFrequency_Yearly ? p->Period / 12
			  : p->RecurFrequency == RecurFrequency_Daily ? 1 : p->Period;
	uint32_t mask = p->PatternTypeSpecific.MonthRecurrencePattern.WeekRecurrencePattern;
	struct tm start = from_min(p->StartDate);
	char *out = talloc_asprintf(mem, "FREQ=%s", freq[p->RecurFrequency - RecurFrequency_Daily]);

	if (out && interval != 1) out = talloc_asprintf_append_buffer(out, ";INTERVAL=%u", interval);
	if (out && p->RecurFrequency == RecurFrequency_Yearly) out = talloc_asprintf_append_buffer(out, ";BYMONTH=%d", start.tm_mon + 1);
	switch (p->PatternType) {
	case PatternType_Week:
		/* a weekly series on DTSTART's weekday alone needs no BYDAY */
		if (out && (p->RecurFrequency == RecurFrequency_Daily || p->PatternTypeSpecific.WeekRecurrencePattern != 1u << start.tm_wday))
			out = days_text(talloc_asprintf_append_buffer(out, ";BYDAY="), p->PatternTypeSpecific.WeekRecurrencePattern);
		break;
	case PatternType_Month:
	case PatternType_MonthEnd:
		if (out) out = talloc_asprintf_append_buffer(out, ";BYMONTHDAY=%d", p->PatternType == PatternType_MonthEnd
							     || p->PatternTypeSpecific.Day == 31 ? -1 : (int)p->PatternTypeSpecific.Day);
		break;
	case PatternType_MonthNth: {
		int n = p->PatternTypeSpecific.MonthRecurrencePattern.N == RecurrenceN_Last ? -1
		      : (int)p->PatternTypeSpecific.MonthRecurrencePattern.N;
		if (out && (mask & (mask - 1)) == 0)
			out = talloc_asprintf_append_buffer(out, ";BYDAY=%d%s", n, DAYS[__builtin_ctz(mask)]);
		else if (out && (out = days_text(talloc_asprintf_append_buffer(out, ";BYDAY="), mask)))
			out = talloc_asprintf_append_buffer(out, ";BYSETPOS=%d", n);
		break;
	}
	default:
		break;
	}
	if (out && p->FirstDOW != FirstDOW_Monday) out = talloc_asprintf_append_buffer(out, ";WKST=%s", DAYS[p->FirstDOW]);
	if (out && p->EndType == END_AFTER_N_OCCURRENCES) out = talloc_asprintf_append_buffer(out, ";COUNT=%u", p->OccurrenceCount);
	if (out && p->EndType == END_AFTER_DATE) {
		/* UNTIL = the last occurrence's start; UTC for a zoned series (RFC 5545 3.3.10) */
		uint32_t last = p->EndDate + (date ? 0 : a->StartTimeOffset);
		const char *params[2];
		char *v;

		if (tzid) {
			int64_t ft = utc_of(out, ic, last, false, tzid, false);
			time_t t = (time_t)(ft / 10000000LL - FT_EPOCH);
			struct tm tm;
			if (!ft || !gmtime_r(&t, &tm)) return NULL;
			v = talloc_asprintf(out, "%04d%02d%02dT%02d%02d%02dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
					    tm.tm_hour, tm.tm_min, tm.tm_sec);
		} else {
			v = value_of(out, last, date, NULL, utc, params);
		}
		out = v ? talloc_asprintf_append_buffer(out, ";UNTIL=%s", v) : NULL;
	}
	return out;
}

/* deleted dates that are not an exception's original date: the EXDATEs; n sorted */
static uint32_t *exdates_of(TALLOC_CTX *mem, const struct AppointmentRecurrencePattern *a, size_t *n)
{
	const struct RecurrencePattern *p = &a->RecurrencePattern;
	uint32_t *out = talloc_array(mem, uint32_t, p->DeletedInstanceCount + 1);
	uint32_t i;
	uint16_t k;

	*n = 0;
	for (i = 0; out && i < p->DeletedInstanceCount; i++) {
		for (k = 0; k < a->ExceptionCount && day_of(a->ExceptionInfo[k].OriginalStartDate) != p->DeletedInstanceDates[i]; k++);
		if (k == a->ExceptionCount) out[(*n)++] = day_of(p->DeletedInstanceDates[i]);
	}
	if (out) qsort(out, *n, sizeof *out, cmp_u32);
	return out;
}

static bool same_rule(const struct AppointmentRecurrencePattern *x, const struct AppointmentRecurrencePattern *y)
{
	const struct RecurrencePattern *a = &x->RecurrencePattern, *b = &y->RecurrencePattern;

	if (a->RecurFrequency != b->RecurFrequency || a->PatternType != b->PatternType || a->Period != b->Period
	    || a->FirstDOW != b->FirstDOW || a->StartDate != b->StartDate || a->EndType != b->EndType) return false;
	if (a->PatternType == PatternType_MonthNth
	    ? memcmp(&a->PatternTypeSpecific.MonthRecurrencePattern, &b->PatternTypeSpecific.MonthRecurrencePattern,
		     sizeof a->PatternTypeSpecific.MonthRecurrencePattern)
	    : a->PatternType != PatternType_Day && a->PatternTypeSpecific.Day != b->PatternTypeSpecific.Day) return false;
	if (a->EndType == END_AFTER_N_OCCURRENCES) return a->OccurrenceCount == b->OccurrenceCount;
	/* UNTIL holds the last occurrence's time of day */
	if (a->EndType == END_AFTER_DATE) return a->EndDate == b->EndDate && x->StartTimeOffset == y->StartTimeOffset;
	return true;
}

/* Is v (of line l) the occurrence on one of days[]? */
static bool on_days(TALLOC_CTX *mem, const struct series *s, const struct dav_line *l, const char *v,
		    const uint32_t *days, size_t n, uint32_t offset, uint32_t *day)
{
	struct icaltimetype tt;
	uint32_t at;

	if (!local_of(mem, s, l, v, &tt)) return false;
	at = to_min(&tt);
	*day = day_of(at);
	return n && (s->date || at - *day == offset) && bsearch(day, days, n, sizeof *days, cmp_u32);
}

/* EXDATE lines → want: removes the occurrences Outlook no longer deletes (have \ want),
   adds want's missing dates; values Outlook cannot see (not occurrences) and untouched
   lines stay as written. */
static enum mapistore_error patch_exdates(TALLOC_CTX *tmp, const struct dav_ical *ic, struct dav_icomp *m,
					  const uint32_t *have, size_t nhave, const uint32_t *want, size_t nwant,
					  uint32_t offset, bool date, const char *tzid, bool utc)
{
	bool *seen = talloc_zero_array(tmp, bool, nwant + 1);
	struct dav_line *l;
	struct series s;
	unsigned k = 0;
	size_t i;

	if (!seen) return MAPISTORE_ERR_NO_MEMORY;
	if (!series_of(tmp, ic, m, &s)) return MAPISTORE_ERR_INVALID_DATA;
	while ((l = dav_icomp_find(m, "EXDATE", k))) {
		char *list = talloc_strdup(tmp, l->value), *keep = talloc_strdup(tmp, ""), *save = NULL, *v;
		bool changed = false;

		for (v = list ? strtok_r(list, ",", &save) : NULL; keep && v; v = strtok_r(NULL, ",", &save)) {
			uint32_t day;
			if (on_days(tmp, &s, l, v, want, nwant, offset, &day)) {
				seen[(const uint32_t *)bsearch(&day, want, nwant, sizeof *want, cmp_u32) - want] = true;
			} else if (on_days(tmp, &s, l, v, have, nhave, offset, &day)) {
				changed = true;	/* Outlook restored this occurrence */
				continue;
			}
			keep = talloc_asprintf_append_buffer(keep, "%s%s", *keep ? "," : "", v);
		}
		if (!list || !keep) return MAPISTORE_ERR_NO_MEMORY;
		if (!changed) k++;
		else if (*keep) dav_icomp_set(m, "EXDATE", k++, keep, NULL);
		else dav_icomp_remove(m, "EXDATE", k);
	}
	for (i = 0; i < nwant; i++) {
		const char *params[2];
		char *v;
		if (seen[i] || (i && want[i] == want[i - 1])) continue;
		if (!(v = value_of(tmp, want[i] + (date ? 0 : offset), date, tzid, utc, params))) return MAPISTORE_ERR_NO_MEMORY;
		dav_icomp_set(m, "EXDATE", k++, v, params);
	}
	return MAPISTORE_SUCCESS;
}

enum mapistore_error dav_recur_from_mapi(TALLOC_CTX *mem, struct dav_ical *ic, const struct AppointmentRecurrencePattern *a,
					 const char *tzid, int64_t **starts, size_t *n)
{
	struct dav_icomp *m = ic ? dav_ical_master(ic) : NULL;
	struct dav_line *ds = m ? dav_icomp_find(m, "DTSTART", 0) : NULL;
	struct AppointmentRecurrencePattern *cur = NULL;
	struct icaltimetype st;
	TALLOC_CTX *tmp;
	uint32_t *want, *have = NULL;
	size_t nwant, nhave = 0, i;
	bool date, utc;
	char *rule;
	enum mapistore_error rc;

	if (!ds || !a || !starts || !n || !parse_dt(ds->value, &st, &utc) || (a->ExceptionCount && !a->ExceptionInfo))
		return MAPISTORE_ERR_INVALID_PARAMETER;
	if (!valid_pattern(&a->RecurrencePattern)) return MAPISTORE_ERR_INVALID_DATA;
	date = st.is_date;
	if (date) tzid = NULL;
	utc = !date && !tzid && utc;	/* NULL tzid: UTC, unless DTSTART is floating */
	tmp = talloc_new(NULL);
	if (!tmp) return MAPISTORE_ERR_NO_MEMORY;
	want = exdates_of(tmp, a, &nwant);
	rc = dav_recur_to_mapi(tmp, ic, &cur);
	if (rc == MAPISTORE_SUCCESS) have = exdates_of(tmp, cur, &nhave);
	else if (rc != MAPISTORE_ERR_NOT_FOUND || dav_icomp_find(m, "RDATE", 0)) {
		/* a rule Outlook could not read is not Outlook's to rewrite */
		talloc_free(tmp);
		return rc == MAPISTORE_ERR_INVALID_DATA ? MAPISTORE_ERR_DENIED : rc;
	}
	if (!want) goto nomem;

	/* what the object already says stays byte-for-byte */
	if (!cur || !same_rule(cur, a)) {
		if (!(rule = rule_text(tmp, ic, a, date, tzid, utc))) {
			talloc_free(tmp);
			return MAPISTORE_ERR_INVALID_DATA;
		}
		dav_icomp_set(m, "RRULE", 0, rule, NULL);
	}
	if ((!have || nhave != nwant || memcmp(have, want, nwant * sizeof *want))
	    && (rc = patch_exdates(tmp, ic, m, have, nhave, want, nwant, a->StartTimeOffset, date, tzid, utc)) != MAPISTORE_SUCCESS) {
		talloc_free(tmp);
		return rc;
	}
	*n = a->ExceptionCount;
	*starts = talloc_array(mem, int64_t, a->ExceptionCount + 1);
	if (!*starts) goto nomem;
	for (i = 0; i < a->ExceptionCount; i++)
		(*starts)[i] = utc_of(tmp, ic, a->ExceptionInfo[i].OriginalStartDate, date, tzid, utc);
	talloc_free(tmp);
	return MAPISTORE_SUCCESS;
nomem:
	talloc_free(tmp);
	return MAPISTORE_ERR_NO_MEMORY;
}

/* ---- reminders ---- */

bool dav_recur_next(const struct dav_ical *ic, int64_t after, int64_t lead, int64_t *start)
{
	struct dav_icomp	*m = ic ? dav_ical_master(ic) : NULL;
	struct icalrecurrencetype r;
	icalrecur_iterator	*it = NULL;
	struct icaltimetype	occ;
	struct series		s;
	struct target		*t;
	TALLOC_CTX		*tmp = talloc_new(NULL);
	size_t			nt, i = 0;
	uint32_t		c = 0, min;
	int64_t			u;
	bool			found = false;

	if (!tmp || !rule_of(m, &r) || !series_of(tmp, ic, m, &s) || !until_local(tmp, &s, &r.until) ||
	    !(t = targets_of(tmp, &s, m, &nt)) || !(it = icalrecur_iterator_new(r, s.start))) {
		talloc_free(tmp);
		return false;
	}
	for (occ = icalrecur_iterator_next(it); !found && !icaltime_is_null_time(occ) && c++ < MAX_WALK; occ = icalrecur_iterator_next(it)) {
		min = to_min(&occ);
		while (i < nt && t[i].min < min) i++;
		if (i < nt && t[i].min == min && !t[i].ovr) continue;	/* an EXDATE */
		/* a day before `after` whatever the zone: no zone lookup for the walk through the past */
		if ((int64_t)min * 600000000LL + 864000000000LL - lead <= after) continue;
		u = utc_of(tmp, ic, min, s.date, s.tzid, s.utc);
		if (u - lead > after) {
			*start = u;
			found = true;
		}
	}
	icalrecur_iterator_free(it);
	talloc_free(tmp);
	return found;
}
