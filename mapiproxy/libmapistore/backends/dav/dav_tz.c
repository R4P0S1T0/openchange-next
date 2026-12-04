/*
   CalDAV mapistore backend: time zones between iCalendar and Outlook

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   iCal → Outlook: a VTIMEZONE's transitions are expanded per year (libical
   expands RRULEs) and each year becomes Outlook's rule shape (standard and
   daylight transition as n-th weekday of a month); equal consecutive years
   merge into one TZRule ([MS-OXOCAL] 2.2.1.41/2.2.1.42). Outlook → iCal: each
   TZRule becomes STANDARD/DAYLIGHT observances limited to its years.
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

#define FT_EPOCH 11644473600LL	/* seconds from 1601-01-01 to 1970-01-01 */
#define MIN_YEAR 1601
#define MAX_YEAR 2100
#define MAX_TRANSITIONS 4096

static const char *find_in(const struct dav_tzmap *m, const char *key, bool by_windows)
{
	if (!key) return NULL;
	for (; m->windows; m++)
		if (strcasecmp(by_windows ? m->windows : m->iana, key) == 0) return by_windows ? m->iana : m->windows;
	return NULL;
}

const char *dav_tz_iana(const char *windows_name) { return find_in(dav_tzmap_win2iana, windows_name, true); }
const char *dav_tz_windows(const char *iana) { return find_in(dav_tzmap_iana2win, iana, false); }

/* ---- iCal value text ---- */

/* "YYYYMMDD" / "YYYYMMDDTHHMMSS[Z]"; false if malformed */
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

/* the parameter's value without quotes, or NULL */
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

static const char *line_value(const struct dav_icomp *c, const char *name)
{
	struct dav_line *l = dav_icomp_find(c, name, 0);
	return l ? l->value : NULL;
}

/* ---- zones ---- */

/* The object's VTIMEZONE for tzid (built from that component), else libical's
   built-in zone for tzid or its CLDR IANA name; NULL if none. *owned: free it. */
static icaltimezone *zone_for(const struct dav_ical *ic, const char *tzid, bool *owned)
{
	size_t i;

	*owned = false;
	if (!tzid) return NULL;
	for (i = 0; ic && i < ic->root->nchildren; i++) {
		struct dav_icomp *c = ic->root->children[i];
		const char *id = strcmp(c->name, "VTIMEZONE") == 0 ? line_value(c, "TZID") : NULL;
		struct dav_ical one = { c };
		char *text;
		icalcomponent *comp;
		icaltimezone *z;

		if (!id || strcmp(id, tzid) != 0) continue;
		text = dav_ical_render(NULL, &one);
		comp = text ? icalcomponent_new_from_string(text) : NULL;
		talloc_free(text);
		if (!comp) break;
		z = icaltimezone_new();
		if (z && icaltimezone_set_component(z, comp)) { *owned = true; return z; }
		icalcomponent_free(comp);
		if (z) icaltimezone_free(z, 0);
		break;
	}
	/* objects without a VTIMEZONE for tzid fall back to the system zone data */
	{
		icaltimezone *z = icaltimezone_get_builtin_timezone(tzid);
		return z ? z : (dav_tz_iana(tzid) ? icaltimezone_get_builtin_timezone(dav_tz_iana(tzid)) : NULL);
	}
}

static void zone_free(icaltimezone *z, bool owned)
{
	if (z && owned) icaltimezone_free(z, 1);
}

/* The zone of an all-day event: the object's first VTIMEZONE; NULL = server local. */
static const char *event_tzid(const struct dav_ical *ic)
{
	struct dav_icomp *vtz = ic ? dav_ical_child(ic->root, "VTIMEZONE", 0) : NULL;
	return vtz ? line_value(vtz, "TZID") : NULL;
}

static int64_t to_ft(time_t t) { return ((int64_t)t + FT_EPOCH) * 10000000LL; }

static time_t local_mktime(const struct icaltimetype *tt)
{
	/* floating time: the server's local zone (TZ environment / /etc/localtime) */
	struct tm tm = { .tm_year = tt->year - 1900, .tm_mon = tt->month - 1, .tm_mday = tt->day,
			 .tm_hour = tt->hour, .tm_min = tt->minute, .tm_sec = tt->second, .tm_isdst = -1 };
	return mktime(&tm);
}

int64_t dav_tz_utc(const struct dav_ical *ic, const struct dav_line *l)
{
	TALLOC_CTX *mem = talloc_new(NULL);
	struct icaltimetype tt;
	bool utc, owned;
	const char *tzid;
	icaltimezone *z;
	int64_t ft = 0;

	if (!l || !parse_dt(l->value, &tt, &utc)) {
		talloc_free(mem);
		return 0;
	}
	if (utc) {
		struct tm tm = { .tm_year = tt.year - 1900, .tm_mon = tt.month - 1, .tm_mday = tt.day,
				 .tm_hour = tt.hour, .tm_min = tt.minute, .tm_sec = tt.second };
		ft = to_ft(timegm(&tm));
	} else {
		tzid = tt.is_date ? event_tzid(ic) : param(mem, l, "TZID");
		z = zone_for(ic, tzid, &owned);
		if (tzid && !z) OC_DEBUG(3, "DAV backend: unknown TZID %s, using the server's zone\n", tzid);
		if (z) {
			tt.is_date = 0;	/* a DATE starts at midnight of the zone */
			ft = to_ft(icaltime_as_timet_with_zone(tt, z));
		} else {
			ft = to_ft(local_mktime(&tt));
		}
		zone_free(z, owned);
	}
	talloc_free(mem);
	return ft;
}

int64_t dav_tz_wall_utc(const struct dav_ical *ic, const char *tzid, int64_t wall)
{
	time_t		t = (time_t)(wall / 10000000LL - FT_EPOCH);
	struct tm	tm;
	struct icaltimetype tt = icaltime_null_time();
	icaltimezone	*z;
	bool		owned = false;
	int64_t		ft;

	if (!gmtime_r(&t, &tm)) return 0;
	tt.year = tm.tm_year + 1900; tt.month = tm.tm_mon + 1; tt.day = tm.tm_mday;
	tt.hour = tm.tm_hour; tt.minute = tm.tm_min; tt.second = tm.tm_sec;
	z = tzid && tzid[0] ? zone_for(ic, tzid, &owned) : NULL;
	ft = to_ft(z ? icaltime_as_timet_with_zone(tt, z) : local_mktime(&tt));
	zone_free(z, owned);
	return ft;
}

char *dav_tz_local(TALLOC_CTX *mem, const struct dav_ical *ic, const char *tzid, int64_t filetime, bool date_only)
{
	time_t t = (time_t)(filetime / 10000000LL - FT_EPOCH);
	struct icaltimetype tt;
	struct tm tm;
	bool owned;
	icaltimezone *z;

	if (!tzid && !date_only) {
		if (!gmtime_r(&t, &tm)) return NULL;
		return talloc_asprintf(mem, "%04d%02d%02dT%02d%02d%02dZ", tm.tm_year + 1900, tm.tm_mon + 1,
				       tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
	}
	if (!tzid) tzid = event_tzid(ic);
	z = zone_for(ic, tzid, &owned);
	if (z) {
		tt = icaltime_from_timet_with_zone(t, 0, z);
		zone_free(z, owned);
	} else if (tzid && !date_only) {
		return NULL;	/* the caller named a zone nobody knows */
	} else {
		if (!localtime_r(&t, &tm)) return NULL;
		tt = icaltime_null_time();
		tt.year = tm.tm_year + 1900; tt.month = tm.tm_mon + 1; tt.day = tm.tm_mday;
		tt.hour = tm.tm_hour; tt.minute = tm.tm_min; tt.second = tm.tm_sec;
	}
	if (date_only) return talloc_asprintf(mem, "%04d%02d%02d", tt.year, tt.month, tt.day);
	return talloc_asprintf(mem, "%04d%02d%02dT%02d%02d%02d", tt.year, tt.month, tt.day, tt.hour, tt.minute, tt.second);
}

/* ---- VTIMEZONE → Outlook ---- */

struct transition {
	int		year, month, day, hour, minute;
	int		dow;		/* 0 = Sunday */
	int		week;		/* 1..5, 5 = last */
	bool		dst;
	int		from, to;	/* UTC offsets, minutes east */
};

/* "+0100", "-0300", "+053000" → minutes east */
static bool parse_offset(const char *v, int *min)
{
	int h, m;

	if (!v || (v[0] != '+' && v[0] != '-') || (strlen(v) != 5 && strlen(v) != 7) || sscanf(v + 1, "%2d%2d", &h, &m) != 2) return false;
	*min = (v[0] == '-' ? -1 : 1) * (h * 60 + m);
	return true;
}

static int add_transition(TALLOC_CTX *mem, struct transition **t, size_t *n, const struct icaltimetype *tt,
			  int week, bool dst, int from, int to)
{
	struct transition *a;

	if (tt->year < MIN_YEAR || tt->year > MAX_YEAR) return 0;
	if (*n >= MAX_TRANSITIONS) return -1;
	a = talloc_realloc(mem, *t, struct transition, *n + 1);
	if (!a) return -1;
	*t = a;
	a[*n] = (struct transition){ tt->year, tt->month, tt->day, tt->hour, tt->minute,
				    icaltime_day_of_week(*tt) - 1, week ? week : (tt->day - 1) / 7 + 1, dst, from, to };
	(*n)++;
	return 0;
}

/* Every transition of one STANDARD/DAYLIGHT observance up to last_year. */
static int expand_observance(TALLOC_CTX *mem, const struct dav_icomp *o, int last_year, struct transition **t, size_t *n)
{
	bool dst = strcmp(o->name, "DAYLIGHT") == 0, utc;
	struct icaltimetype start, tt;
	struct dav_line *l;
	int from, to, week = 0;
	unsigned i;

	if (!parse_offset(line_value(o, "TZOFFSETFROM"), &from) || !parse_offset(line_value(o, "TZOFFSETTO"), &to)
	    || !parse_dt(line_value(o, "DTSTART"), &start, &utc) || start.is_date) {
		OC_DEBUG(3, "DAV backend: VTIMEZONE observance without usable offsets/DTSTART skipped\n");
		return 0;
	}
	if ((l = dav_icomp_find(o, "RRULE", 0))) {
		struct icalrecurrencetype r = icalrecurrencetype_from_string(l->value);
		icalrecur_iterator *it;
		int count = 0;

		if (r.freq == ICAL_NO_RECURRENCE) {
			OC_DEBUG(3, "DAV backend: VTIMEZONE RRULE %s unreadable, DTSTART only\n", l->value);
			return add_transition(mem, t, n, &start, 0, dst, from, to);
		}
		/* BYMONTH + BYDAY=nSU: keep n (-1 = last) so the rule holds every year */
		if (r.by_day[0] != ICAL_RECURRENCE_ARRAY_MAX && r.by_day[1] == ICAL_RECURRENCE_ARRAY_MAX
		    && r.by_month_day[0] == ICAL_RECURRENCE_ARRAY_MAX) {
			int pos = icalrecurrencetype_day_position(r.by_day[0]);
			week = pos < 0 ? 5 : pos > 5 ? 0 : pos;
			if (pos < -1) week = 0;
		}
		it = icalrecur_iterator_new(r, start);
		if (!it) return -1;
		for (tt = icalrecur_iterator_next(it); !icaltime_is_null_time(tt) && tt.year <= last_year; tt = icalrecur_iterator_next(it)) {
			if (++count > MAX_TRANSITIONS || add_transition(mem, t, n, &tt, week, dst, from, to)) {
				icalrecur_iterator_free(it);
				return -1;
			}
		}
		icalrecur_iterator_free(it);
	} else if (add_transition(mem, t, n, &start, 0, dst, from, to)) {
		return -1;
	}
	for (i = 0; (l = dav_icomp_find(o, "RDATE", i)); i++) {
		char *list = talloc_strdup(mem, l->value), *save = NULL, *v;
		for (v = list ? strtok_r(list, ",", &save) : NULL; v; v = strtok_r(NULL, ",", &save)) {
			if (!parse_dt(v, &tt, &utc) || tt.is_date || utc) {
				/* shortcut: RDATE as DATE, UTC or PERIOD is not read; upgrade when a server sends one */
				OC_DEBUG(3, "DAV backend: VTIMEZONE RDATE %s skipped\n", v);
				continue;
			}
			if (add_transition(mem, t, n, &tt, 0, dst, from, to)) return -1;
		}
	}
	return 0;
}

static int cmp_transition(const void *a, const void *b)
{
	const struct transition *x = a, *y = b;
	int d = x->year != y->year ? x->year - y->year : x->month != y->month ? x->month - y->month : x->day - y->day;
	return d ? d : x->hour * 60 + x->minute - (y->hour * 60 + y->minute);
}

static struct SYSTEMTIME systime(const struct transition *t)
{
	return (struct SYSTEMTIME){ .wMonth = t->month, .wDayOfWeek = t->dow, .wDay = t->week,
				    .wHour = t->hour, .wMinute = t->minute };
}

/* January 1st 00:00 of year: Windows' way to say "the year starts in this state" */
static struct SYSTEMTIME jan1(int year)
{
	struct icaltimetype tt = icaltime_null_time();
	tt.year = year; tt.month = 1; tt.day = 1;
	return (struct SYSTEMTIME){ .wMonth = 1, .wDayOfWeek = icaltime_day_of_week(tt) - 1, .wDay = 1 };
}

/* Outlook's rule for one year, from that year's transitions (sorted) */
static void year_rule(const struct transition *t, size_t n, int year, struct TZRule *r)
{
	const struct transition *d = NULL, *s = NULL;
	int prev = n ? t[0].from : 0, std, dst;
	size_t i;

	for (i = 0; i < n && t[i].year < year; i++) prev = t[i].to;
	for (; i < n && t[i].year == year; i++) {
		const struct transition **slot = t[i].dst ? &d : &s;
		if (*slot) {
			/* shortcut: Outlook holds one standard and one daylight change per year; extra
			   ones (Ramadan pauses) are dropped from the blob — UTC instants stay right */
			OC_DEBUG(3, "DAV backend: %d has more than one %s change; extra dropped from Outlook's rule\n",
				 year, t[i].dst ? "daylight" : "standard");
			continue;
		}
		*slot = &t[i];
	}
	memset(r, 0, sizeof *r);
	r->major = 2;
	r->minor = 1;
	r->reserved = 0x003E;
	r->wYear = year;
	if (s && d) {
		std = s->to; dst = d->to;
		r->stStandardDate = systime(s);
		r->stDaylightDate = systime(d);
	} else if (s && s->to != prev) {
		/* against the running offset, not s->from: a STANDARD RRULE that outlives its DAYLIGHT keeps
		   saying TZOFFSETFROM:-0200 every year */
		std = s->to; dst = prev;	/* the year starts in daylight time */
		r->stStandardDate = systime(s);
		r->stDaylightDate = jan1(year);
	} else if (d && d->to != prev) {
		std = prev; dst = d->to;	/* daylight time starts and lasts into next year */
		r->stStandardDate = jan1(year);
		r->stDaylightDate = systime(d);
	} else {
		std = dst = s ? s->to : d ? d->to : prev;
	}
	r->lBias = (uint32_t)-std;
	r->lStandardBias = 0;
	r->lDaylightBias = (uint32_t)-(dst - std);
}

static bool same_rule(const struct TZRule *a, const struct TZRule *b)
{
	return a->lBias == b->lBias && a->lDaylightBias == b->lDaylightBias
	    && memcmp(&a->stStandardDate, &b->stStandardDate, sizeof a->stStandardDate) == 0
	    && memcmp(&a->stDaylightDate, &b->stDaylightDate, sizeof a->stDaylightDate) == 0;
}

enum mapistore_error dav_tz_from_vtimezone(TALLOC_CTX *mem, const struct dav_icomp *vtz,
					   struct TimeZoneDefinition **def_out, struct TimeZoneStruct **ts_out)
{
	TALLOC_CTX *tmp;
	struct TimeZoneDefinition *def;
	struct TimeZoneStruct *ts;
	struct transition *t = NULL;
	const char *tzid = vtz ? line_value(vtz, "TZID") : NULL, *key;
	size_t n = 0, i;
	int last_year = MIN_YEAR, year, eff = 0, now;
	time_t clock = time(NULL);
	struct tm tm;

	if (!tzid || !*tzid) return MAPISTORE_ERR_INVALID_PARAMETER;
	tmp = talloc_new(NULL);
	if (!tmp) return MAPISTORE_ERR_NO_MEMORY;
	/* last year anything changes; the rules of that year then hold for ever */
	for (i = 0; i < vtz->nchildren; i++) {
		const struct dav_icomp *o = vtz->children[i];
		struct dav_line *l;
		unsigned k;

		if (strcmp(o->name, "STANDARD") && strcmp(o->name, "DAYLIGHT")) continue;
		if ((l = dav_icomp_find(o, "DTSTART", 0)) && atoi(l->value) / 10000 > last_year) last_year = atoi(l->value) / 10000;
		for (k = 0; (l = dav_icomp_find(o, "RDATE", k)); k++) {
			const char *p;
			for (p = l->value; p; p = strchr(p, ',') ? strchr(p, ',') + 1 : NULL)
				if (atoi(p) / 10000 > last_year) last_year = atoi(p) / 10000;
		}
		if ((l = dav_icomp_find(o, "RRULE", 0))) {
			struct icalrecurrencetype r = icalrecurrencetype_from_string(l->value);
			struct icaltimetype start, tt;
			bool utc;

			if (!icaltime_is_null_time(r.until) && r.until.year > last_year) last_year = r.until.year;
			/* COUNT ends the rule too: its last occurrence's year (bounded walk) */
			if (r.count > 0 && parse_dt(line_value(o, "DTSTART"), &start, &utc) && !start.is_date) {
				icalrecur_iterator *it = icalrecur_iterator_new(r, start);
				int c = 0;

				for (tt = it ? icalrecur_iterator_next(it) : icaltime_null_time();
				     !icaltime_is_null_time(tt) && tt.year <= MAX_YEAR && ++c <= MAX_TRANSITIONS;
				     tt = icalrecur_iterator_next(it))
					if (tt.year > last_year) last_year = tt.year;
				if (it) icalrecur_iterator_free(it);
			}
		}
	}
	/* + 2: a daylight period begun in the last year ends in the next; the year after it is the settled one */
	last_year = (last_year > MAX_YEAR - 2 ? MAX_YEAR - 2 : last_year) + 2;
	for (i = 0; i < vtz->nchildren; i++) {
		const struct dav_icomp *o = vtz->children[i];
		if ((strcmp(o->name, "STANDARD") == 0 || strcmp(o->name, "DAYLIGHT") == 0)
		    && expand_observance(tmp, o, last_year, &t, &n)) {
			talloc_free(tmp);
			return MAPISTORE_ERR_NO_MEMORY;
		}
	}
	if (n == 0) {
		talloc_free(tmp);
		return MAPISTORE_ERR_INVALID_DATA;
	}
	qsort(t, n, sizeof *t, cmp_transition);

	def = talloc_zero(mem, struct TimeZoneDefinition);
	ts = talloc_zero(mem, struct TimeZoneStruct);
	key = dav_tz_windows(tzid) ? dav_tz_windows(tzid) : tzid;
	if (!def || !ts || !(def->keyName = talloc_strdup(def, key))) goto nomem;
	def->major = 2;
	def->minor = 1;
	def->reserved = 0x0002;
	/* [MS-OXOCAL] 2.2.1.41: cbHeader = wReserved + cchKeyName + KeyName (UTF-16) + cRules */
	def->cbHeader = 6 + 2 * strlen(key);
	for (year = t[0].year; year <= last_year; year++) {
		struct TZRule r, *a;
		year_rule(t, n, year, &r);
		if (def->cRules && same_rule(&def->TZRules[def->cRules - 1], &r)) continue;
		a = talloc_realloc(def, def->TZRules, struct TZRule, def->cRules + 1);
		if (!a) goto nomem;
		def->TZRules = a;
		a[def->cRules++] = r;
	}
	now = gmtime_r(&clock, &tm) ? tm.tm_year + 1900 : 0;
	for (i = 0; i < def->cRules; i++) if (def->TZRules[i].wYear <= now) eff = i;
	def->TZRules[eff].flags = TZRULE_FLAG_EFFECTIVE_TZREG;
	ts->lBias = def->TZRules[eff].lBias;
	ts->lStandardBias = def->TZRules[eff].lStandardBias;
	ts->lDaylightBias = def->TZRules[eff].lDaylightBias;
	ts->stStandardDate = def->TZRules[eff].stStandardDate;
	ts->stDaylightDate = def->TZRules[eff].stDaylightDate;
	talloc_free(tmp);
	*def_out = def;
	*ts_out = ts;
	return MAPISTORE_SUCCESS;
nomem:
	talloc_free(tmp);
	talloc_free(def);
	talloc_free(ts);
	return MAPISTORE_ERR_NO_MEMORY;
}

/* ---- Outlook → VTIMEZONE ---- */

static bool valid_systime(const struct SYSTEMTIME *s)
{
	/* shortcut: only the relative form (wYear 0, n-th weekday) Outlook writes; absolute dates are refused */
	return s->wYear == 0 && s->wMonth >= 1 && s->wMonth <= 12 && s->wDay >= 1 && s->wDay <= 5
	    && s->wDayOfWeek <= 6 && s->wHour <= 23 && s->wMinute <= 59;
}

/* the day of month of s's n-th weekday in year */
static int nth_day(int year, const struct SYSTEMTIME *s)
{
	struct icaltimetype first = icaltime_null_time();
	int dim = icaltime_days_in_month(s->wMonth, year), d;

	first.year = year; first.month = s->wMonth; first.day = 1;
	d = 1 + (s->wDayOfWeek - (icaltime_day_of_week(first) - 1) + 7) % 7 + 7 * (s->wDay - 1);
	while (d > dim) d -= 7;
	return d;
}

static char *offset_text(TALLOC_CTX *mem, int min)
{
	int a = min < 0 ? -min : min;
	return talloc_asprintf(mem, "%c%02d%02d", min < 0 ? '-' : '+', a / 60, a % 60);
}

static char *observance(char *out, bool dst, int from, int to, const struct SYSTEMTIME *s, int first, int last)
{
	static const char *const days[] = { "SU", "MO", "TU", "WE", "TH", "FR", "SA" };
	const char *kind = dst ? "DAYLIGHT" : "STANDARD";

	out = talloc_asprintf_append_buffer(out, "BEGIN:%s\r\nTZOFFSETFROM:%s\r\nTZOFFSETTO:%s\r\nDTSTART:%04d%02d%02dT%02d%02d00\r\n",
					    kind, offset_text(out, from), offset_text(out, to), first, s->wMonth,
					    nth_day(first, s), s->wHour, s->wMinute);
	if (out && first != last) {
		out = talloc_asprintf_append_buffer(out, "RRULE:FREQ=YEARLY;BYMONTH=%d;BYDAY=%d%s", s->wMonth,
						    s->wDay == 5 ? -1 : s->wDay, days[s->wDayOfWeek]);
		if (out && last) {
			/* UNTIL is UTC: the local wall time of the last change, before it */
			struct tm tm = { .tm_year = last - 1900, .tm_mon = s->wMonth - 1, .tm_mday = nth_day(last, s),
					 .tm_hour = s->wHour, .tm_min = s->wMinute - from };
			time_t u = timegm(&tm);
			gmtime_r(&u, &tm);
			out = talloc_asprintf_append_buffer(out, ";UNTIL=%04d%02d%02dT%02d%02d00Z", tm.tm_year + 1900,
							    tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min);
		}
		if (out) out = talloc_asprintf_append_buffer(out, "\r\n");
	}
	return out ? talloc_asprintf_append_buffer(out, "END:%s\r\n", kind) : NULL;
}

char *dav_tz_to_vtimezone(TALLOC_CTX *mem, const struct TimeZoneDefinition *def, const char **tzid)
{
	char *out, *id;
	int prev_end = 0;
	uint16_t i;

	if (!def || !def->keyName || !*def->keyName || def->cRules == 0 || !def->TZRules) return NULL;
	if (dav_tz_iana(def->keyName)) {
		id = talloc_strdup(mem, dav_tz_iana(def->keyName));
	} else {
		/* the key name becomes a TZID parameter value: no characters iCalendar would read as syntax */
		char *p;
		id = talloc_strdup(mem, def->keyName);
		for (p = id; p && *p; p++) if ((unsigned char)*p < 0x20 || *p == 0x7f || strchr(";:,\"\\", *p)) *p = '_';
	}
	out = id ? talloc_asprintf(mem, "BEGIN:VTIMEZONE\r\nTZID:%s\r\n", id) : NULL;
	for (i = 0; out && i < def->cRules; i++) {
		const struct TZRule *r = &def->TZRules[i];
		int first = r->wYear < MIN_YEAR ? MIN_YEAR : r->wYear;
		int last = i + 1 < def->cRules ? def->TZRules[i + 1].wYear - 1 : 0;	/* 0 = open */
		int std = -(int32_t)(r->lBias + r->lStandardBias), dst = -(int32_t)(r->lBias + r->lDaylightBias);

		if (i + 1 < def->cRules && last < first) continue;	/* out of order or empty range: skip */
		if (r->stStandardDate.wMonth && r->stDaylightDate.wMonth) {
			if (!valid_systime(&r->stStandardDate) || !valid_systime(&r->stDaylightDate)) {
				talloc_free(out);
				return NULL;
			}
			bool dst_first = r->stDaylightDate.wMonth < r->stStandardDate.wMonth;
			int dfrom = std, sfrom = dst;

			/* a one-year rule (Windows' "January 1st" years) starts from the state the
			   previous rule ended in; shortcut: a multi-year rule assumes its own
			   alternation, upgrade if a blob ever starts one mid-daylight */
			if (i && first == last) *(dst_first ? &dfrom : &sfrom) = prev_end;
			out = observance(out, true, dfrom, dst, &r->stDaylightDate, first, last);
			if (out) out = observance(out, false, sfrom, std, &r->stStandardDate, first, last);
			prev_end = dst_first ? std : dst;
		} else {
			out = talloc_asprintf_append_buffer(out, "BEGIN:STANDARD\r\nTZOFFSETFROM:%s\r\nTZOFFSETTO:%s\r\nDTSTART:%04d0101T000000\r\nEND:STANDARD\r\n",
							    offset_text(out, i ? prev_end : std), offset_text(out, std), first);
			prev_end = std;
		}
	}
	out = out ? talloc_asprintf_append_buffer(out, "END:VTIMEZONE\r\n") : NULL;
	if (!out) return NULL;
	(void)talloc_steal(out, id);
	if (tzid) *tzid = id;
	return out;
}
