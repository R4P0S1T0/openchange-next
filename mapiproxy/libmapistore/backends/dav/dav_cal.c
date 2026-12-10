/*
   CalDAV mapistore backend: iCalendar appointment <-> merge fields <-> MAPI appointment

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   Reads the master VEVENT only (overrides are Task 5). Times: DATE values and floating times are the server's
   local time (dav_tz_utc) unless the object has a VTIMEZONE for them, and the zone blobs describe that same
   zone, so Outlook shows the same days. A value Outlook sends back is compared as text (dav_cfield_*), so an
   unchanged appointment gives the very text it was read as.
   shortcut: the server's zone is described as the fixed offset it has at the event's date (its IANA name when
   TZ or /etc/localtime gives one); upgrade if a client needs the zone's DST history for such events.
 */
#include <unistd.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <ctype.h>
#include <libical/ical.h>

#include "libmapi/libmapi.h"
#include "libmapi/libmapi_private.h"
#include "libmapi/oc_log.h"
#include "gen_ndr/ndr_property.h"
#include "dav_tz.h"
#include "dav_recur.h"
#include "dav_cal.h"

_Static_assert((int)DAV_C_COUNT <= (int)DAV_F_COUNT, "the fingerprint store's arrays are shared with contacts");

#define FT_EPOCH	11644473600LL
#define FT_SEC		10000000LL
#define FT_DAY		(86400 * FT_SEC)
#define GOID_HEAD	40
#define VCAL_UID	"vCal-Uid\x01\x00\x00\x00"	/* 12 bytes */
#define GOID_PREFIX	"040000008200E00074C5B7101A82E008"
#define UNSUP_PREFIX	"[s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook:"
#define BUSY_X		"X-MICROSOFT-CDO-BUSYSTATUS"
#define FIXED_ZONE	"BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:%s\r\nBEGIN:STANDARD\r\nTZOFFSETFROM:%s\r\n" \
			"TZOFFSETTO:%s\r\nDTSTART:19700101T000000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n"

/* ---- named properties ---- */

static enum mapistore_error map_id(struct namedprops_context *np, const char *guid, uint32_t lid, uint16_t type, uint32_t *tag)
{
	struct MAPINAMEID nameid;

	memset(&nameid, 0, sizeof nameid);
	nameid.ulKind = MNID_ID;
	GUID_from_string(guid, &nameid.lpguid);
	nameid.kind.lid = lid;
	return dav_map_nameid(np, nameid, type, tag);
}

_PUBLIC_ enum mapistore_error dav_cal_tags_resolve(struct namedprops_context *np, struct dav_cal_tags *t)
{
	const struct { const char *guid; uint32_t lid; uint16_t type; uint32_t *tag; } lids[] = {
		{ PSETID_Appointment, 0x820D, PT_SYSTIME, &t->start_whole }, { PSETID_Appointment, 0x820E, PT_SYSTIME, &t->end_whole },
		{ PSETID_Appointment, 0x8213, PT_LONG, &t->duration }, { PSETID_Appointment, 0x8215, PT_BOOLEAN, &t->sub_type },
		{ PSETID_Appointment, 0x8216, PT_BINARY, &t->recur }, { PSETID_Appointment, 0x8217, PT_LONG, &t->state_flags },
		{ PSETID_Appointment, 0x8223, PT_BOOLEAN, &t->recurring }, { PSETID_Appointment, 0x8231, PT_LONG, &t->recurrence_type },
		{ PSETID_Appointment, 0x8232, PT_UNICODE, &t->recurrence_pattern }, { PSETID_Appointment, 0x8235, PT_SYSTIME, &t->clip_start },
		{ PSETID_Appointment, 0x8236, PT_SYSTIME, &t->clip_end }, { PSETID_Appointment, 0x8233, PT_BINARY, &t->tz_struct },
		{ PSETID_Appointment, 0x8234, PT_UNICODE, &t->tz_description }, { PSETID_Appointment, 0x825E, PT_BINARY, &t->tz_start_display },
		{ PSETID_Appointment, 0x825F, PT_BINARY, &t->tz_end_display }, { PSETID_Appointment, 0x8260, PT_BINARY, &t->tz_recur },
		{ PSETID_Appointment, 0x8205, PT_LONG, &t->busy_status }, { PSETID_Appointment, 0x8208, PT_UNICODE, &t->location },
		{ PSETID_Appointment, 0x8201, PT_LONG, &t->sequence }, { PSETID_Appointment, 0x8228, PT_SYSTIME, &t->exception_replace_time },
		{ PSETID_Appointment, 0x8218, PT_LONG, &t->response_status },
		{ PSETID_Appointment, 0x8229, PT_BOOLEAN, &t->f_invited }, { PSETID_Appointment, 0x8214, PT_LONG, &t->appointment_color },
		{ PSETID_Appointment, 0x8207, PT_LONG, &t->auxiliary_flags }, { PSETID_Appointment, 0x825A, PT_BOOLEAN, &t->not_allow_propose },
		{ PSETID_Common, 0x8503, PT_BOOLEAN, &t->reminder_set }, { PSETID_Common, 0x8501, PT_LONG, &t->reminder_delta },
		{ PSETID_Common, 0x8502, PT_SYSTIME, &t->reminder_time }, { PSETID_Common, 0x8560, PT_SYSTIME, &t->reminder_signal_time },
		{ PSETID_Common, 0x8516, PT_SYSTIME, &t->common_start }, { PSETID_Common, 0x8517, PT_SYSTIME, &t->common_end },
		{ PSETID_Meeting, 0x0003, PT_BINARY, &t->global_object_id }, { PSETID_Meeting, 0x0023, PT_BINARY, &t->clean_global_object_id },
		{ PSETID_Task, 0x8101, PT_LONG, &t->task_status }, { PSETID_Task, 0x8102, PT_DOUBLE, &t->percent_complete },
		{ PSETID_Task, 0x8104, PT_SYSTIME, &t->task_start }, { PSETID_Task, 0x8105, PT_SYSTIME, &t->task_due },
		{ PSETID_Task, 0x810F, PT_SYSTIME, &t->task_date_completed }, { PSETID_Task, 0x811C, PT_BOOLEAN, &t->task_complete },
		{ PSETID_Task, 0x8126, PT_BOOLEAN, &t->task_recurring }, { PSETID_Task, 0x8129, PT_LONG, &t->task_ownership },
		{ PSETID_Task, 0x8113, PT_LONG, &t->task_state }, { PSETID_Task, 0x812A, PT_LONG, &t->task_acceptance },
		{ PSETID_Common, 0x8518, PT_LONG, &t->task_mode },
	};
	struct MAPINAMEID nameid;
	enum mapistore_error ret;
	size_t i;

	for (i = 0; i < sizeof lids / sizeof lids[0]; i++) {
		ret = map_id(np, lids[i].guid, lids[i].lid, lids[i].type, lids[i].tag);
		if (ret != MAPISTORE_SUCCESS) return ret;
	}
	memset(&nameid, 0, sizeof nameid);	/* Keywords: a public string */
	nameid.ulKind = MNID_STRING;
	GUID_from_string(PS_PUBLIC_STRINGS, &nameid.lpguid);
	nameid.kind.lpwstr.Name = "Keywords";
	nameid.kind.lpwstr.NameSize = (strlen("Keywords") + 1) * 2;
	return dav_map_nameid(np, nameid, PT_MV_UNICODE, &t->keywords);
}

/* ---- small helpers ---- */

static char *ltext(TALLOC_CTX *mem, const struct dav_icomp *m, const char *name)
{
	struct dav_line *l = dav_icomp_find(m, name, 0);
	char *u = l ? dav_text_unescape(mem, l->value) : NULL;

	return u ? dav_text_clean(mem, u) : NULL;
}

static const char *strip_mailto(const char *s)
{
	return strncasecmp(s, "mailto:", 7) == 0 ? s + 7 : s;
}

static bool is_date(const struct dav_line *l)
{
	return l && strlen(l->value) == 8;
}

static bool ends_z(const struct dav_line *l)
{
	size_t n = strlen(l->value);

	return n && (l->value[n - 1] == 'Z' || l->value[n - 1] == 'z');
}

static struct dav_icomp *vtz_find(const struct dav_ical *ic, const char *tzid)
{
	unsigned i;
	struct dav_icomp *z;

	for (i = 0; (z = dav_ical_child(ic->root, "VTIMEZONE", i)); i++) {
		struct dav_line *l = dav_icomp_find(z, "TZID", 0);
		if (!tzid || (l && strcmp(l->value, tzid) == 0)) return z;
	}
	return NULL;
}

static int64_t gm_ft(int y, int mo, int d, int h, int mi, int s)
{
	struct tm tm = { .tm_year = y - 1900, .tm_mon = mo - 1, .tm_mday = d, .tm_hour = h, .tm_min = mi, .tm_sec = s };

	return ((int64_t)timegm(&tm) + FT_EPOCH) * FT_SEC;
}

/* "YYYYMMDDTHHMMSSZ" → FILETIME, 0 when malformed */
static int64_t str_ft(const char *s)
{
	int y, mo, d, h, mi, sec;

	if (!s || strlen(s) != 16 || sscanf(s, "%4d%2d%2dT%2d%2d%2dZ", &y, &mo, &d, &h, &mi, &sec) != 6) return 0;
	return gm_ft(y, mo, d, h, mi, sec);
}

static int64_t date_ft_utc(const char *s)
{
	int y, mo, d;

	if (!s || strlen(s) != 8 || sscanf(s, "%4d%2d%2d", &y, &mo, &d) != 3) return 0;
	return gm_ft(y, mo, d, 0, 0, 0);
}

static char *date_add(TALLOC_CTX *mem, const char *d, int days)
{
	struct tm tm = { 0 };
	int y, mo, dd;
	time_t t;

	if (sscanf(d, "%4d%2d%2d", &y, &mo, &dd) != 3) return NULL;
	tm.tm_year = y - 1900; tm.tm_mon = mo - 1; tm.tm_mday = dd + days;
	t = timegm(&tm);
	if (!gmtime_r(&t, &tm)) return NULL;
	return talloc_asprintf(mem, "%04d%02d%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
}

static struct FILETIME *ft_new(TALLOC_CTX *mem, int64_t v)
{
	struct FILETIME *f = talloc(mem, struct FILETIME);

	if (f) {
		f->dwLowDateTime = (uint32_t)v;
		f->dwHighDateTime = (uint32_t)(v >> 32);
	}
	return f;
}

static int64_t ft_of(const struct FILETIME *f)
{
	return ((int64_t)f->dwHighDateTime << 32) | f->dwLowDateTime;
}

static void *ulong_new(TALLOC_CTX *mem, uint32_t v)
{
	uint32_t *p = talloc(mem, uint32_t);

	if (p) *p = v;
	return p;
}

static void *bool_new(TALLOC_CTX *mem, bool v)
{
	uint8_t *p = talloc(mem, uint8_t);

	if (p) *p = v ? 1 : 0;
	return p;
}

/* ---- when: start, end, zone ---- */

struct when {
	int64_t		start, end;
	char		*tzid;	/* "" for DATE, UTC and floating */
	bool		date, floating;
	int		days;	/* DATE: wall-clock days, whatever the DST changes between the instants */
};

/* an instant of a DTSTART-like line (Task 2's rules: DATE and floating are the object's or the server's zone) */
static int64_t line_ft(const struct dav_ical *ic, const struct dav_line *l)
{
	return dav_tz_utc(ic, l);
}

/* The server's zone as a VTIMEZONE of the offset it has at t (see the file comment). NULL name: the IANA name,
   when TZ or /etc/localtime gives one. */
static char *local_tzid(TALLOC_CTX *mem, int64_t t_ft)
{
	const char *tz = getenv("TZ");
	char link[256], *z;
	time_t t = (time_t)(t_ft / FT_SEC - FT_EPOCH);
	struct tm tm;
	long off;
	ssize_t n;

	if (tz && *tz == ':') tz++;
	if (tz && *tz) {
		if (strchr(tz, '/') && !strchr(tz, ' ') && !strchr(tz, '<')) return talloc_strdup(mem, tz);
	} else if ((n = readlink("/etc/localtime", link, sizeof link - 1)) > 0) {
		link[n] = '\0';
		if ((z = strstr(link, "zoneinfo/"))) return talloc_strdup(mem, z + 9);
	}
	if (!localtime_r(&t, &tm)) return talloc_strdup(mem, "UTC");
	off = tm.tm_gmtoff;
	if (off == 0) return talloc_strdup(mem, "UTC");
	if (off % 3600 == 0) return talloc_asprintf(mem, "Etc/GMT%+ld", -off / 3600);
	return talloc_asprintf(mem, "UTC%+03ld:%02ld", off / 3600, labs(off % 3600) / 60);
}

static char *local_day(TALLOC_CTX *mem, int64_t t_ft)
{
	time_t t = (time_t)(t_ft / FT_SEC - FT_EPOCH);
	struct tm tm;

	if (!localtime_r(&t, &tm)) return NULL;
	return talloc_asprintf(mem, "%04d%02d%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
}

static char *local_zone_text(TALLOC_CTX *mem, int64_t t_ft)
{
	time_t t = (time_t)(t_ft / FT_SEC - FT_EPOCH);
	struct tm tm;
	long off = localtime_r(&t, &tm) ? tm.tm_gmtoff : 0;
	char o[32];

	snprintf(o, sizeof o, "%c%02ld%02ld", off < 0 ? '-' : '+', labs(off) / 3600, labs(off % 3600) / 60);
	return talloc_asprintf(mem, FIXED_ZONE, local_tzid(mem, t_ft), o, o);
}

static bool when_of(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *m, struct when *w)
{
	struct dav_line *s = dav_icomp_find(m, "DTSTART", 0), *e = dav_icomp_find(m, "DTEND", 0), *d;
	char *tz;

	memset(w, 0, sizeof *w);
	if (!s || !(w->start = line_ft(ic, s))) return false;
	w->date = is_date(s);
	tz = w->date || ends_z(s) ? NULL : dav_line_param(mem, s, "TZID");
	w->floating = !w->date && !ends_z(s) && !tz;
	w->tzid = tz ? tz : talloc_strdup(mem, "");
	if (e && (w->end = line_ft(ic, e))) {
		if (w->date && is_date(e)) w->days = (int)((date_ft_utc(e->value) - date_ft_utc(s->value)) / FT_DAY);
	} else if ((d = dav_icomp_find(m, "DURATION", 0)) && !icaldurationtype_is_bad_duration(icaldurationtype_from_string(d->value))) {
		int secs = icaldurationtype_as_int(icaldurationtype_from_string(d->value));
		w->end = w->start + (int64_t)secs * FT_SEC;
		if (w->date) w->days = secs / 86400;
	} else {
		w->end = w->date ? w->start + FT_DAY : w->start;
		if (w->date) w->days = 1;
	}
	if (w->date && w->days < 1) w->days = 1;
	if (w->end < w->start) w->end = w->start;
	return w->tzid != NULL;
}

/* The zone Outlook shows the event in: its TZID's VTIMEZONE; for a DATE the object's first one; a DATE or
   floating time without one is the server's zone; else UTC. */
static struct dav_icomp *zone_of(TALLOC_CTX *mem, const struct dav_ical *ic, const struct when *w)
{
	struct dav_icomp *z = w->tzid[0] ? vtz_find(ic, w->tzid) : w->date ? vtz_find(ic, NULL) : NULL;
	struct dav_ical *fz;
	char *text;

	if (z) return z;
	text = (w->date || w->floating) ? local_zone_text(mem, w->start)
		: talloc_asprintf(mem, FIXED_ZONE, "UTC", "+0000", "+0000");
	fz = text ? dav_ical_parse(mem, text, strlen(text)) : NULL;
	return fz ? dav_ical_child(fz->root, "VTIMEZONE", 0) : NULL;
}

static struct TimeZoneDefinition *pull_tzdef(TALLOC_CTX *mem, const struct Binary_r *b)
{
	struct TimeZoneDefinition *d;
	DATA_BLOB blob;

	if (!b || !b->cb) return NULL;
	d = talloc_zero(mem, struct TimeZoneDefinition);
	blob.data = b->lpb;
	blob.length = b->cb;
	if (d && ndr_pull_struct_blob(&blob, d, d, (ndr_pull_flags_fn_t)ndr_pull_TimeZoneDefinition) != NDR_ERR_SUCCESS) {
		talloc_free(d);
		return NULL;
	}
	return d;
}

/* ---- series and the unsupported-series line ---- */

enum series { SER_NONE, SER_OK, SER_UNSUPPORTED };

/* An RDATE or a second RRULE is a series Outlook cannot show (spec: RDATE lists), whatever the first RRULE says. */
static enum series series_of(const struct dav_icomp *m)
{
	if (dav_icomp_find(m, "RDATE", 0) || dav_icomp_find(m, "RRULE", 1)) return SER_UNSUPPORTED;
	if (!dav_icomp_find(m, "RRULE", 0)) return SER_NONE;
	return dav_recur_supported(m) ? SER_OK : SER_UNSUPPORTED;
}

/* series_of, and a supported rule that cannot be expanded (too many or no occurrences) is unsupported too:
   never Recurring without a pattern */
static enum series series_shown(const struct dav_ical *ic, const struct dav_icomp *m)
{
	struct AppointmentRecurrencePattern *arp;
	enum series s = series_of(m);
	TALLOC_CTX *tmp;

	if (s != SER_OK || !(tmp = talloc_new(NULL))) return s;
	if (dav_recur_to_mapi(tmp, ic, &arp) == MAPISTORE_ERR_INVALID_DATA) s = SER_UNSUPPORTED;
	talloc_free(tmp);
	return s;
}

/* body without the first line when it is ours */
static const char *strip_series_line(const char *body)
{
	const char *e;

	if (strncmp(body, UNSUP_PREFIX, strlen(UNSUP_PREFIX)) != 0) return body;
	e = body + strcspn(body, "\n");
	return *e ? e + 1 : e;
}

/* ---- busy, alarm ---- */

static const char *const busy_x[] = { "FREE", "TENTATIVE", "BUSY", "OOF", "WORKINGELSEWHERE" };

static int busy_of(const struct dav_icomp *m)
{
	struct dav_line *t = dav_icomp_find(m, "TRANSP", 0), *x = dav_icomp_find(m, BUSY_X, 0);
	int i;

	if (t && strcasecmp(t->value, "TRANSPARENT") == 0) return 0;
	for (i = 0; x && i < 5; i++) if (strcasecmp(x->value, busy_x[i]) == 0) return i;
	return 2;
}

/* The first display alarm that is a plain "before start" trigger: Outlook's reminder. */
static struct dav_icomp *display_alarm(const struct dav_icomp *m, long *minutes)
{
	struct dav_icomp *a;
	unsigned i;

	for (i = 0; (a = dav_ical_child(m, "VALARM", i)); i++) {
		struct dav_line *act = dav_icomp_find(a, "ACTION", 0), *trg = dav_icomp_find(a, "TRIGGER", 0);
		struct icaldurationtype d;
		size_t k;
		bool odd = false;

		if (!act || strcasecmp(act->value, "DISPLAY") != 0 || !trg) continue;
		for (k = 0; k < trg->nparams; k++)
			if (strcasecmp(trg->params[k], "VALUE=DATE-TIME") == 0 || strcasecmp(trg->params[k], "RELATED=END") == 0) odd = true;
		d = icaldurationtype_from_string(trg->value);
		if (odd || icaldurationtype_is_bad_duration(d) || icaldurationtype_as_int(d) > 0) continue;
		if (minutes) *minutes = -(long)(icaldurationtype_as_int(d) / 60);
		return a;
	}
	return NULL;
}

/* A UTC date-time line (ACKNOWLEDGED, LAST-MODIFIED) as a FILETIME; 0: none. */
static int64_t utc_line(const struct dav_icomp *c, const char *name)
{
	struct dav_line *l = c ? dav_icomp_find(c, name, 0) : NULL;
	int y, mo, d, h, mi, s;

	return l && sscanf(l->value, "%4d%2d%2dT%2d%2d%2dZ", &y, &mo, &d, &h, &mi, &s) == 6 ? gm_ft(y, mo, d, h, mi, s) : 0;
}

/* The alarm's ACKNOWLEDGED (RFC 9074): when the user last dismissed it, UTC FILETIME; 0: never. */
static int64_t acked_of(const struct dav_icomp *a)
{
	return utc_line(a, "ACKNOWLEDGED");
}

/* The start of the occurrence Outlook's reminder is for: a series' first one whose reminder comes after the last
   dismiss, else the event's own. false: no reminder, or it was dismissed. */
static bool reminder_of(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *m, bool series, long *min, int64_t *start)
{
	struct dav_icomp *a = display_alarm(m, min);
	struct when w;

	if (!a || !when_of(mem, ic, m, &w)) return false;
	if (series) {
		/* occurrences due before the series was last written are not reminded (as SOGo and Thunderbird do): a
		   series made or changed elsewhere does not come with an overdue reminder Outlook may never dismiss
		   (it did not upload the dismiss of a series with a moved occurrence, lab) */
		int64_t after = acked_of(a), written = utc_line(m, "LAST-MODIFIED");
		return dav_recur_next(ic, written > after ? written : after, *min * 60 * FT_SEC, start);
	}
	*start = w.start;
	return w.start - *min * 60 * FT_SEC > acked_of(a);
}

_PUBLIC_ bool dav_cal_acknowledge(struct dav_ical *ic, time_t now)
{
	struct dav_icomp *a = ic ? display_alarm(dav_ical_master(ic), NULL) : NULL;
	char v[17];
	struct tm tm;

	if (!a) return false;
	strftime(v, sizeof v, "%Y%m%dT%H%M%SZ", gmtime_r(&now, &tm));
	dav_icomp_set(a, "ACKNOWLEDGED", 0, v, NULL);
	return true;
}

/* ---- tasks (VTODO) ---- */

static bool is_todo(const struct dav_icomp *m)
{
	return m && strcasecmp(m->name, "VTODO") == 0;
}

static bool has_param(const struct dav_line *l, const char *p)
{
	size_t k;

	for (k = 0; l && k < l->nparams; k++)
		if (strcasecmp(l->params[k], p) == 0) return true;
	return false;
}

/* "YYYYMMDD" of a DTSTART/DUE/COMPLETED line: its own wall date */
static char *line_date(TALLOC_CTX *mem, const struct dav_icomp *m, const char *name)
{
	struct dav_line *l = dav_icomp_find(m, name, 0);

	return l && strlen(l->value) >= 8 && isdigit((unsigned char)l->value[0]) ? talloc_strndup(mem, l->value, 8) : NULL;
}

/* The task's display alarm and when it goes off (UTC FILETIME): an absolute trigger, or one relative to DTSTART
   (RELATED=END: DUE; a task without DTSTART: DUE). */
static struct dav_icomp *task_alarm(const struct dav_ical *ic, const struct dav_icomp *m, int64_t *at)
{
	struct dav_icomp *a;
	unsigned i;

	for (i = 0; (a = dav_ical_child(m, "VALARM", i)); i++) {
		struct dav_line *act = dav_icomp_find(a, "ACTION", 0), *trg = dav_icomp_find(a, "TRIGGER", 0), *anchor;
		struct icaldurationtype d;
		int64_t t;

		if (!act || strcasecmp(act->value, "DISPLAY") != 0 || !trg) continue;
		if (has_param(trg, "VALUE=DATE-TIME")) {
			t = str_ft(trg->value);
		} else {
			d = icaldurationtype_from_string(trg->value);
			if (icaldurationtype_is_bad_duration(d)) continue;
			anchor = has_param(trg, "RELATED=END") ? dav_icomp_find(m, "DUE", 0) : dav_icomp_find(m, "DTSTART", 0);
			if (!anchor) anchor = dav_icomp_find(m, "DUE", 0);
			t = anchor ? dav_tz_utc(ic, anchor) : 0;
			if (t) t += (int64_t)icaldurationtype_as_int(d) * FT_SEC;
		}
		if (!t) continue;
		if (at) *at = t;
		return a;
	}
	return NULL;
}

static const char *const task_states[] = { "NEEDS-ACTION", "IN-PROCESS", "COMPLETED", "CANCELLED" };

/* DAV_C_STATUS, normalized: a known STATUS, a completed task at 100% */
static char *task_status_get(TALLOC_CTX *mem, const struct dav_icomp *m)
{
	struct dav_line *l = dav_icomp_find(m, "STATUS", 0), *p = dav_icomp_find(m, "PERCENT-COMPLETE", 0);
	const char *st = task_states[0];
	char *done = line_date(mem, m, "COMPLETED");
	int pct = p ? atoi(p->value) : 0;
	size_t k;

	for (k = 0; l && k < 4; k++)
		if (strcasecmp(l->value, task_states[k]) == 0) st = task_states[k];
	if (pct < 0) pct = 0;
	if (pct > 100 || st == task_states[2]) pct = 100;
	return talloc_asprintf(mem, "%s/%d/%s", st, pct, st == task_states[2] && done ? done : "");
}

static void task_status_set(struct dav_icomp *m, const char *value)
{
	TALLOC_CTX *tmp = talloc_new(NULL);
	char *st = tmp ? talloc_strdup(tmp, value) : NULL, *pc = st ? strchr(st, '/') : NULL, *done = pc ? strchr(pc + 1, '/') : NULL;
	char *cur;

	if (!done) { talloc_free(tmp); return; }
	*pc++ = '\0';
	*done++ = '\0';
	dav_icomp_set(m, "STATUS", 0, st, NULL);
	if (atoi(pc) > 0) dav_icomp_set(m, "PERCENT-COMPLETE", 0, pc, NULL);
	else dav_icomp_remove(m, "PERCENT-COMPLETE", 0);
	cur = line_date(tmp, m, "COMPLETED");
	if (!*done) dav_icomp_remove(m, "COMPLETED", 0);
	else if (!cur || strcmp(cur, done) != 0) dav_icomp_set(m, "COMPLETED", 0, talloc_asprintf(tmp, "%sT000000Z", done), NULL);
	talloc_free(tmp);
}

/* DTSTART or DUE as a date. RFC 5545 wants both of one type: the other one becomes its date too. */
static void task_date_set(struct dav_icomp *m, const char *name, const char *value)
{
	static const char *const date_p[] = { "VALUE=DATE", NULL };
	const char *other = strcmp(name, "DUE") == 0 ? "DTSTART" : "DUE";
	struct dav_line *o;
	char d[9];

	if (!value) {
		dav_icomp_remove(m, name, 0);
		return;
	}
	dav_icomp_set(m, name, 0, value, date_p);
	if ((o = dav_icomp_find(m, other, 0)) && strlen(o->value) > 8) {
		snprintf(d, sizeof d, "%.8s", o->value);
		dav_icomp_set(m, other, 0, d, date_p);
	}
}

static void task_remind_set(const struct dav_ical *ic, struct dav_icomp *m, const char *value)
{
	static const char *const dt_p[] = { "VALUE=DATE-TIME", NULL };
	struct dav_icomp *a = task_alarm(ic, m, NULL);

	if (!value) {
		if (a) dav_icomp_remove_child(m, a);
		return;
	}
	if (!a && (a = dav_icomp_add_child(m, "VALARM"))) {
		dav_icomp_set(a, "ACTION", 0, "DISPLAY", NULL);
		dav_icomp_set(a, "DESCRIPTION", 0, "Reminder", NULL);
	}
	if (a) dav_icomp_set(a, "TRIGGER", 0, value, dt_p);
}

static char *ft_text(TALLOC_CTX *mem, int64_t ft, bool date)
{
	time_t t = (time_t)(ft / FT_SEC - FT_EPOCH);
	struct tm tm;
	char out[17];

	if (!gmtime_r(&t, &tm) || !strftime(out, sizeof out, date ? "%Y%m%d" : "%Y%m%dT%H%M%SZ", &tm)) return NULL;
	return talloc_strdup(mem, out);
}

/* ---- identity ---- */

_PUBLIC_ bool dav_cal_organized_by_other(const struct dav_ical *ic, const char *const *user_addrs)
{
	struct dav_icomp *m = ic ? dav_ical_master(ic) : NULL;
	struct dav_line *org = m ? dav_icomp_find(m, "ORGANIZER", 0) : NULL;

	return org && !dav_cal_is_user(org->value, NULL, user_addrs);
}

_PUBLIC_ bool dav_cal_is_user(const char *mailto, const char *username, const char *const *user_addrs)
{
	size_t i;

	if (!mailto || !*mailto) return true;
	mailto = strip_mailto(mailto);
	if (username && strcasecmp(mailto, strip_mailto(username)) == 0) return true;
	for (i = 0; user_addrs && user_addrs[i]; i++)
		if (strcasecmp(mailto, strip_mailto(user_addrs[i])) == 0) return true;
	return false;
}

static int hexval(int c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

_PUBLIC_ struct Binary_r *dav_cal_goid(TALLOC_CTX *mem, const char *uid)
{
	struct Binary_r *g = uid ? talloc_zero(mem, struct Binary_r) : NULL;
	size_t n = uid ? strlen(uid) : 0, i;
	bool hex = n >= 2 * GOID_HEAD && n % 2 == 0 && strncasecmp(uid, GOID_PREFIX, 32) == 0;

	for (i = 0; hex && i < n; i++) hex = hexval(uid[i]) >= 0;
	if (!g) return NULL;	/* no UID, or no memory */
	if (hex) {
		g->cb = n / 2;
		g->lpb = talloc_array(g, uint8_t, g->cb);
		for (i = 0; g->lpb && i < g->cb; i++) g->lpb[i] = hexval(uid[2 * i]) << 4 | hexval(uid[2 * i + 1]);
	} else {
		static const uint8_t array_id[16] = { 0x04, 0x00, 0x00, 0x00, 0x82, 0x00, 0xE0, 0x00, 0x74, 0xC5, 0xB7, 0x10, 0x1A, 0x82, 0xE0, 0x08 };
		uint32_t size = 12 + n + 1;

		g->cb = GOID_HEAD + size;
		g->lpb = talloc_zero_array(g, uint8_t, g->cb);
		if (g->lpb) {
			memcpy(g->lpb, array_id, 16);
			for (i = 0; i < 4; i++) g->lpb[36 + i] = size >> (8 * i);
			memcpy(g->lpb + GOID_HEAD, VCAL_UID, 12);
			memcpy(g->lpb + GOID_HEAD + 12, uid, n);
		}
	}
	if (!g->lpb) { talloc_free(g); return NULL; }
	return g;
}

_PUBLIC_ char *dav_cal_uid(TALLOC_CTX *mem, const struct Binary_r *g)
{
	char *out;
	uint32_t i;

	if (!g || !g->lpb) return NULL;
	if (g->cb >= GOID_HEAD + 12 && memcmp(g->lpb + GOID_HEAD, VCAL_UID, 12) == 0) {
		/* sender-controlled bytes: a control character would inject lines into the UID; NULL = a new UID */
		out = talloc_strndup(mem, (const char *)g->lpb + GOID_HEAD + 12, strnlen((const char *)g->lpb + GOID_HEAD + 12, g->cb - GOID_HEAD - 12));
		for (i = 0; out && out[i]; i++)
			if ((unsigned char)out[i] < 0x20 || out[i] == 0x7f) { talloc_free(out); return NULL; }
		return out;
	}
	out = talloc_array(mem, char, 2 * g->cb + 1);
	for (i = 0; out && i < g->cb; i++) sprintf(out + 2 * i, "%02X", g->lpb[i]);
	return out;
}

/* [MS-OXOCAL]: the clean one has the year/month/day bytes zeroed */
static struct Binary_r *clean_goid(TALLOC_CTX *mem, const char *uid)
{
	struct Binary_r *g = dav_cal_goid(mem, uid);

	if (g && g->cb >= GOID_HEAD) memset(g->lpb + 16, 0, 4);
	return g;
}

_PUBLIC_ struct dav_cal_attendee *dav_cal_attendees(TALLOC_CTX *mem, const struct dav_ical *ic, size_t *n)
{
	struct dav_icomp *m = dav_ical_master(ic);
	struct dav_cal_attendee *a = NULL;
	struct dav_line *l;
	unsigned i;

	*n = 0;
	for (i = 0; m && (l = dav_icomp_find(m, "ATTENDEE", i)); i++) {
		char *role = dav_line_param(mem, l, "ROLE"), *cn = dav_line_param(mem, l, "CN"), *ps;
		a = talloc_realloc(mem, a, struct dav_cal_attendee, i + 1);
		if (!a) { *n = 0; return NULL; }
		a[i].email = talloc_strdup(a, strip_mailto(l->value));
		a[i].name = cn ? talloc_strdup(a, cn) : a[i].email;
		a[i].type = role && strcasecmp(role, "OPT-PARTICIPANT") == 0 ? MAPI_CC : MAPI_TO;
		ps = dav_line_param(mem, l, "PARTSTAT");
		a[i].track = !ps ? 0 : !strcasecmp(ps, "ACCEPTED") ? 3 : !strcasecmp(ps, "TENTATIVE") ? 2 : !strcasecmp(ps, "DECLINED") ? 4 : 0;
		*n = i + 1;
	}
	return a;
}

/* The user's ATTENDEE line of m, or NULL. */
static struct dav_line *user_attendee(const struct dav_icomp *m, const char *const *user_addrs)
{
	struct dav_line *l;
	unsigned i;

	for (i = 0; (l = dav_icomp_find(m, "ATTENDEE", i)); i++)
		if (*l->value && dav_cal_is_user(l->value, NULL, user_addrs)) return l;
	return NULL;
}

/* PidLidResponseStatus ([MS-OXOCAL] 2.2.1.11): 0 none, 1 organized, 2 tentative, 3 accepted, 4 declined, 5 not responded */
static uint32_t response_of(TALLOC_CTX *mem, const struct dav_icomp *m, const char *const *user_addrs)
{
	struct dav_line *org = dav_icomp_find(m, "ORGANIZER", 0), *l;
	char *ps;

	if (!org || dav_cal_is_user(org->value, NULL, user_addrs)) return dav_icomp_find(m, "ATTENDEE", 0) ? 1 : 0;
	if (!(l = user_attendee(m, user_addrs)) || !(ps = dav_line_param(mem, l, "PARTSTAT"))) return 5;
	return !strcasecmp(ps, "ACCEPTED") ? 3 : !strcasecmp(ps, "TENTATIVE") ? 2 : !strcasecmp(ps, "DECLINED") ? 4 : 5;
}

_PUBLIC_ bool dav_cal_set_response(TALLOC_CTX *mem, struct dav_ical *ic, const char *const *user_addrs, uint32_t response)
{
	static const char *const partstat[] = { "PARTSTAT=TENTATIVE", "PARTSTAT=ACCEPTED", "PARTSTAT=DECLINED" };
	struct dav_icomp *c;
	struct dav_line *l;
	bool changed = false;
	size_t i, j, n;

	if (response < 2 || response > 4 || !ic || !ic->root) return false;
	for (i = 0; i < ic->root->nchildren; i++) {
		const char **p;

		c = ic->root->children[i];
		if (strcasecmp(c->name, "VEVENT") != 0 || response_of(mem, c, user_addrs) == response ||
		    !(l = user_attendee(c, user_addrs)) || !(p = talloc_zero_array(mem, const char *, l->nparams + 2))) continue;
		/* RSVP asked for the answer: it is given now */
		for (j = n = 0; j < l->nparams; j++)
			if (strncasecmp(l->params[j], "PARTSTAT=", 9) && strncasecmp(l->params[j], "RSVP=", 5)) p[n++] = l->params[j];
		p[n] = partstat[response - 2];
		for (j = 0; dav_icomp_find(c, "ATTENDEE", j) != l; j++);
		dav_icomp_set(c, "ATTENDEE", j, l->value, p);
		changed = true;
	}
	return changed;
}

/* CN=name, quoted when it holds ':', ';' or ',' (RFC 5545 3.2; a '"' cannot be quoted and goes) */
static const char *cn_param(TALLOC_CTX *mem, const char *name)
{
	char *v = talloc_strdup(mem, name), *s, *d;

	if (!v) return NULL;
	for (s = d = v; *s; s++) if (*s != '"') *d++ = *s;
	*d = '\0';
	return talloc_asprintf(mem, strpbrk(v, ":;,") ? "CN=\"%s\"" : "CN=%s", v);
}

_PUBLIC_ bool dav_cal_set_attendees(TALLOC_CTX *mem, struct dav_ical *ic, const struct dav_cal_attendee *a, size_t n,
				    const char *user, const char *user_name, const char *const *user_addrs)
{
	struct dav_icomp	*m = dav_ical_master(ic);
	struct dav_line		*l;
	struct old_attendee { char *value; const char **params; } *old;
	size_t			nold, i, j, k, w;
	char			*org;

	if (!m || !user || !*user || dav_cal_organized_by_other(ic, user_addrs)) return false;
	/* copied: the lines move as they change */
	for (nold = 0; dav_icomp_find(m, "ATTENDEE", nold); nold++);
	if (!(old = talloc_zero_array(mem, struct old_attendee, nold + 1))) return false;
	for (i = 0; i < nold; i++) {
		l = dav_icomp_find(m, "ATTENDEE", i);
		old[i].value = talloc_strdup(old, l->value);
		if (!old[i].value || !(old[i].params = talloc_zero_array(old, const char *, l->nparams + 1))) return false;
		for (j = 0; j < l->nparams; j++) old[i].params[j] = talloc_strdup(old, l->params[j]);
	}
	while (dav_icomp_find(m, "ATTENDEE", 0)) dav_icomp_remove(m, "ATTENDEE", 0);
	for (i = w = 0; i < n; i++) {
		const char **p;

		if (!a[i].email || !*a[i].email || dav_cal_is_user(a[i].email, user, user_addrs)) continue;	/* Outlook lists the organizer too */
		for (k = 0; k < nold && strcasecmp(strip_mailto(old[k].value), a[i].email); k++);
		p = talloc_zero_array(mem, const char *, (k < nold ? talloc_array_length(old[k].params) : 0) + 5);	/* CN ROLE PARTSTAT RSVP NULL */
		if (!p) return false;
		j = 0;
		if (a[i].name && *a[i].name && strcasecmp(a[i].name, a[i].email)) p[j++] = cn_param(p, a[i].name);
		p[j++] = a[i].type == MAPI_CC ? "ROLE=OPT-PARTICIPANT" : "ROLE=REQ-PARTICIPANT";
		if (k < nold) {	/* SOGo's line keeps its answer; name and role are Outlook's now */
			size_t q;

			for (q = 0; old[k].params[q]; q++)
				if (strncasecmp(old[k].params[q], "ROLE=", 5) && strncasecmp(old[k].params[q], "CN=", 3)) p[j++] = old[k].params[q];
		} else {
			p[j++] = "PARTSTAT=NEEDS-ACTION";
			p[j++] = "RSVP=TRUE";
		}
		dav_icomp_set(m, "ATTENDEE", w++, talloc_asprintf(mem, "mailto:%s", a[i].email), p);
	}
	if (!w) {	/* no one invited: an appointment again */
		while (dav_icomp_find(m, "ORGANIZER", 0)) dav_icomp_remove(m, "ORGANIZER", 0);
		return nold > 0;
	}
	if (!dav_icomp_find(m, "ORGANIZER", 0)) {
		const char *p[] = { user_name && *user_name ? cn_param(mem, user_name) : NULL, NULL };

		if (!(org = talloc_asprintf(mem, "mailto:%s", user))) return false;
		dav_icomp_set(m, "ORGANIZER", 0, org, p[0] ? p : NULL);
	}
	return true;
}

/* ---- fields ---- */

static char *categories_get(TALLOC_CTX *mem, const struct dav_icomp *m)
{
	char *out = NULL;
	struct dav_line *l;
	unsigned i;

	for (i = 0; (l = dav_icomp_find(m, "CATEGORIES", i)); i++)
		if (*l->value) out = out ? talloc_asprintf(mem, "%s,%s", out, l->value) : talloc_strdup(mem, l->value);
	return out;
}

static const char *const rule_names[] = { "RRULE", "EXDATE", "RDATE" };

/* "NAME[;params]:value" */
static char *line_text(TALLOC_CTX *mem, const char *name, const struct dav_line *l)
{
	char *line = talloc_strdup(mem, name);
	size_t p;

	for (p = 0; p < l->nparams; p++) line = talloc_asprintf_append(line, ";%s", l->params[p]);
	return talloc_asprintf_append(line, ":%s", l->value);
}

static char *rule_get(TALLOC_CTX *mem, const struct dav_icomp *m)
{
	char *out = NULL;
	struct dav_line *l;
	unsigned i, k;

	for (k = 0; k < 3; k++) {
		for (i = 0; (l = dav_icomp_find(m, rule_names[k], i)); i++) {
			char *line = line_text(mem, rule_names[k], l);
			out = out ? talloc_asprintf(mem, "%s\n%s", out, line) : line;
		}
	}
	return out;
}

_PUBLIC_ char *dav_cfield_get(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *m, enum dav_cfield f)
{
	struct dav_line *l;
	struct when w;
	long min;

	if (f >= DAV_C_DUE && !is_todo(m)) return NULL;
	switch (f) {
	case DAV_C_DUE: return line_date(mem, m, "DUE");
	case DAV_C_START: return line_date(mem, m, "DTSTART");
	case DAV_C_STATUS: return task_status_get(mem, m);
	case DAV_C_PRIORITY:
		l = dav_icomp_find(m, "PRIORITY", 0);
		min = l ? atol(l->value) : 0;
		return min >= 1 && min <= 4 ? talloc_strdup(mem, "high") : min >= 6 && min <= 9 ? talloc_strdup(mem, "low") : NULL;
	case DAV_C_REMIND: {
		int64_t at;
		return task_alarm(ic, m, &at) ? ft_text(mem, at, false) : NULL;
	}
	case DAV_C_SUMMARY: return ltext(mem, m, "SUMMARY");
	case DAV_C_LOCATION: return ltext(mem, m, "LOCATION");
	case DAV_C_DESCRIPTION: return ltext(mem, m, "DESCRIPTION");
	case DAV_C_CLASS:
		l = dav_icomp_find(m, "CLASS", 0);
		if (l && strcasecmp(l->value, "PRIVATE") == 0) return talloc_strdup(mem, "PRIVATE");
		if (l && strcasecmp(l->value, "CONFIDENTIAL") == 0) return talloc_strdup(mem, "CONFIDENTIAL");
		return NULL;
	case DAV_C_BUSY: return talloc_asprintf(mem, "%d", busy_of(m));
	case DAV_C_CATEGORIES: return categories_get(mem, m);
	case DAV_C_ALARM: return display_alarm(m, &min) ? talloc_asprintf(mem, "%ld", min) : NULL;
	case DAV_C_RULE: return rule_get(mem, m);
	case DAV_C_WHEN:
		if (!when_of(mem, ic, m, &w)) return NULL;
		if (w.date) {
			struct dav_line *e = dav_icomp_find(m, "DTEND", 0), *s = dav_icomp_find(m, "DTSTART", 0);
			char *end;
			if (e && is_date(e)) end = talloc_strdup(mem, e->value);
			else end = date_add(mem, s->value, w.days);
			return end ? talloc_asprintf(mem, "%s/%s//date", s->value, end) : NULL;
		}
		return talloc_asprintf(mem, "%s/%s/%s/time", dav_tz_local(mem, NULL, NULL, w.start, false),
				       dav_tz_local(mem, NULL, NULL, w.end, false), w.tzid);
	default: return NULL;
	}
}

static void set_text(struct dav_icomp *m, const char *name, const char *value)
{
	TALLOC_CTX *tmp = talloc_new(NULL);

	if (!value) dav_icomp_remove(m, name, 0);
	else if (tmp) dav_icomp_set(m, name, 0, dav_text_escape(tmp, value), NULL);
	talloc_free(tmp);
}

static void set_when(struct dav_ical *ic, struct dav_icomp *m, const char *text)
{
	static const char *const none[] = { NULL };
	static const char *const date_p[] = { "VALUE=DATE", NULL };
	const char *s = text, *e = strchr(s, '/'), *tz = e ? strchr(e + 1, '/') : NULL, *kind = strrchr(text, '/');
	TALLOC_CTX *tmp = talloc_new(NULL);
	char *sv, *ev, *tzid;
	bool date;

	if (!tmp || !tz || kind <= tz) { talloc_free(tmp); return; }
	sv = talloc_strndup(tmp, s, e - s);
	ev = talloc_strndup(tmp, e + 1, tz - e - 1);
	tzid = talloc_strndup(tmp, tz + 1, kind - tz - 1);
	kind++;
	date = strcmp(kind, "date") == 0;
	if (date) {
		dav_icomp_set(m, "DTSTART", 0, sv, date_p);
		dav_icomp_set(m, "DTEND", 0, ev, date_p);
	} else if (*tzid) {
		const char *params[] = { talloc_asprintf(tmp, "TZID=%s", tzid), NULL };
		char *ls = dav_tz_local(tmp, ic, tzid, str_ft(sv), false), *le = dav_tz_local(tmp, ic, tzid, str_ft(ev), false);
		if (!ls || !le) { talloc_free(tmp); return; }
		dav_icomp_set(m, "DTSTART", 0, ls, params);
		dav_icomp_set(m, "DTEND", 0, le, params);
	} else {
		dav_icomp_set(m, "DTSTART", 0, sv, none);
		dav_icomp_set(m, "DTEND", 0, ev, none);
	}
	dav_icomp_remove(m, "DURATION", 0);
	talloc_free(tmp);
}

static void set_busy(struct dav_icomp *m, int n)
{
	struct dav_line *t = dav_icomp_find(m, "TRANSP", 0), *x = dav_icomp_find(m, BUSY_X, 0);

	if (n == 0) {
		if (!t || strcasecmp(t->value, "TRANSPARENT") != 0) dav_icomp_set(m, "TRANSP", 0, "TRANSPARENT", NULL);
		return;
	}
	if (!t || strcasecmp(t->value, "OPAQUE") != 0) dav_icomp_set(m, "TRANSP", 0, "OPAQUE", NULL);
	if (n == 2) {
		if (x && strcasecmp(x->value, "BUSY") != 0) dav_icomp_remove(m, BUSY_X, 0);
	} else if (!x || strcasecmp(x->value, busy_x[n]) != 0) {
		dav_icomp_set(m, BUSY_X, 0, busy_x[n], NULL);
	}
}

static void set_alarm(struct dav_icomp *m, const char *value)
{
	struct dav_icomp *a = display_alarm(m, NULL);
	long min = value ? atol(value) : 0;
	char trig[32];

	if (!value) {
		if (a) dav_icomp_remove_child(m, a);
		return;
	}
	snprintf(trig, sizeof trig, min ? "-PT%ldM" : "PT0M", min);
	if (a) {
		dav_icomp_set(a, "TRIGGER", 0, trig, NULL);
	} else if ((a = dav_icomp_add_child(m, "VALARM"))) {
		dav_icomp_set(a, "TRIGGER", 0, trig, NULL);
		dav_icomp_set(a, "ACTION", 0, "DISPLAY", NULL);
		dav_icomp_set(a, "DESCRIPTION", 0, "Reminder", NULL);
	}
}

/* Patches the lines: those the text keeps stay as they are (folding, position); a changed one is rewritten in
   place, a missing one removed, a new one appended. */
static void set_rule(struct dav_icomp *m, const char *value)
{
	TALLOC_CTX *tmp = talloc_new(NULL);
	char *copy = value ? talloc_strdup(tmp, value) : NULL, *save = NULL, *line;
	struct dav_line **want[3] = { NULL, NULL, NULL };
	unsigned k, i, nwant[3] = { 0, 0, 0 };

	for (line = copy ? strtok_r(copy, "\n", &save) : NULL; line; line = strtok_r(NULL, "\n", &save)) {
		struct dav_line *l = talloc(tmp, struct dav_line);
		if (!l) continue;
		dav_line_parse(tmp, l, line, strlen(line), line, strlen(line));
		for (k = 0; k < 3 && strcasecmp(l->name, rule_names[k]) != 0; k++) ;
		if (k < 3) {
			want[k] = talloc_realloc(tmp, want[k], struct dav_line *, nwant[k] + 1);
			if (!want[k]) { talloc_free(tmp); return; }	/* no memory: change nothing more */
			want[k][nwant[k]++] = l;
		}
	}
	for (k = 0; k < 3; k++) {
		for (i = 0; i < nwant[k]; i++) {
			struct dav_line *w = want[k][i], *old = dav_icomp_find(m, rule_names[k], i);
			const char **params = talloc_zero_array(tmp, const char *, w->nparams + 1);
			size_t j;

			if (old && !strcmp(line_text(tmp, rule_names[k], old), line_text(tmp, rule_names[k], w))) continue;
			for (j = 0; params && j < w->nparams; j++) params[j] = w->params[j];
			if (params) dav_icomp_set(m, rule_names[k], i, w->value, params);
		}
		while (dav_icomp_find(m, rule_names[k], nwant[k])) dav_icomp_remove(m, rule_names[k], nwant[k]);
	}
	talloc_free(tmp);
}

_PUBLIC_ void dav_cfield_set(struct dav_ical *ic, struct dav_icomp *m, enum dav_cfield f, const char *value)
{
	TALLOC_CTX *tmp = talloc_new(NULL);
	char *cur;
	struct dav_line *l;

	if (value && !*value) value = NULL;
	cur = tmp ? dav_cfield_get(tmp, ic, m, f) : NULL;
	if (!tmp || (cur ? value && strcmp(cur, value) == 0 : !value)) goto out;	/* nothing to change: not one byte touched */
	switch (f) {
	case DAV_C_SUMMARY: set_text(m, "SUMMARY", value); break;
	case DAV_C_LOCATION: set_text(m, "LOCATION", value); break;
	case DAV_C_DESCRIPTION: set_text(m, "DESCRIPTION", value); break;
	case DAV_C_WHEN: if (value) set_when(ic, m, value); break;
	case DAV_C_BUSY: if (value && atoi(value) >= 0 && atoi(value) <= 4) set_busy(m, atoi(value)); break;
	case DAV_C_CLASS:
		if (!value) {
			if (cur) dav_icomp_remove(m, "CLASS", 0);
		} else if (!strcmp(value, "PRIVATE") || !strcmp(value, "CONFIDENTIAL")) {
			dav_icomp_set(m, "CLASS", 0, value, NULL);
		}
		break;
	case DAV_C_CATEGORIES:
		if (value) dav_icomp_set(m, "CATEGORIES", 0, value, NULL);
		else dav_icomp_remove(m, "CATEGORIES", 0);
		while ((l = dav_icomp_find(m, "CATEGORIES", 1))) dav_icomp_remove(m, "CATEGORIES", 1);
		break;
	case DAV_C_ALARM: set_alarm(m, value); break;
	case DAV_C_RULE: set_rule(m, value); break;
	case DAV_C_DUE: if (is_todo(m)) task_date_set(m, "DUE", value); break;
	case DAV_C_START: if (is_todo(m)) task_date_set(m, "DTSTART", value); break;
	case DAV_C_STATUS: if (is_todo(m) && value) task_status_set(m, value); break;
	case DAV_C_PRIORITY:
		if (!is_todo(m)) break;
		if (value) dav_icomp_set(m, "PRIORITY", 0, strcmp(value, "high") == 0 ? "1" : "9", NULL);
		else dav_icomp_remove(m, "PRIORITY", 0);
		break;
	case DAV_C_REMIND: if (is_todo(m)) task_remind_set(ic, m, value); break;
	default: break;
	}
out:
	talloc_free(tmp);
}

/* ---- MAPI view ---- */

static struct Binary_r *tzdef_blob(TALLOC_CTX *mem, struct TimeZoneDefinition *def, bool recur)
{
	uint16_t i;

	if (recur) for (i = 0; i < def->cRules; i++) if (def->TZRules[i].flags & TZRULE_FLAG_EFFECTIVE_TZREG) def->TZRules[i].flags |= TZRULE_FLAG_RECUR_CURRENT_TZREG;
	return set_TimeZoneDefinition(mem, def);
}

static uint32_t recur_type(const struct AppointmentRecurrencePattern *a)
{
	switch (a->RecurrencePattern.RecurFrequency) {
	case RecurFrequency_Daily: return 1;
	case RecurFrequency_Weekly: return 2;
	case RecurFrequency_Monthly: return 3;
	case RecurFrequency_Yearly: return 4;
	default: return 0;
	}
}

static enum mapistore_error organizer_props(TALLOC_CTX *mem, const struct dav_icomp *m, const char *const *user_addrs, uint32_t tg, void **v)
{
	struct dav_line *org = dav_icomp_find(m, "ORGANIZER", 0);
	char *cn;

	if (!org || dav_cal_is_user(org->value, NULL, user_addrs)) return MAPISTORE_ERR_NOT_FOUND;
	cn = dav_line_param(mem, org, "CN");
	if (tg == PidTagSentRepresentingName || tg == PidTagSenderName) *v = cn ? cn : talloc_strdup(mem, strip_mailto(org->value));
	else if (tg == PidTagSentRepresentingAddressType || tg == PidTagSenderAddressType) *v = talloc_strdup(mem, "SMTP");
	else if (tg == PidTagSentRepresentingEntryId || tg == PidTagSenderEntryId) {
		*v = dav_one_off(mem, cn, strip_mailto(org->value));
		talloc_free(cn);
	}
	else *v = talloc_strdup(mem, strip_mailto(org->value));
	return *v ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
}

/* An exception's embedded message is of this class ([MS-OXOCAL] 2.2.10.1.1) */
#define EXCEPTION_CLASS	"IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}"

/* m: the master, or an override (then the embedded message of its exception). */
static enum mapistore_error vevent_prop(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *m,
					const struct dav_cal_tags *t, const char *const *user_addrs, enum MAPITAGS tag, void **value)
{
	bool exc = m && m != dav_ical_master(ic);
	uint32_t tg = tag;
	enum series ser;
	struct AppointmentRecurrencePattern *arp = NULL;
	struct TimeZoneDefinition *def = NULL;
	struct TimeZoneStruct *ts = NULL;
	struct when w;
	struct dav_line *l;
	void *v = NULL;
	char *s;
	long min;
	TALLOC_CTX *tmp;
	enum mapistore_error ret = MAPISTORE_SUCCESS;

	*value = NULL;
	if (!m) return MAPISTORE_ERR_NOT_FOUND;
	ser = series_of(m);
	tmp = talloc_new(mem);
	if (!tmp) return MAPISTORE_ERR_NO_MEMORY;

	if (tag == PidTagMessageClass) {
		v = talloc_strdup(mem, exc ? EXCEPTION_CLASS : "IPM.Appointment");
	} else if (exc && tag == PidTagMessageFlags) {
		v = ulong_new(mem, MSGFLAG_READ | MSGFLAG_UNSENT);	/* what Outlook writes on an exception (lab capture) */
	} else if (exc && (tg == t->tz_struct || tg == t->tz_description || tg == t->tz_recur)) {
		/* the series' recurrence zone: not an exception's ([MS-OXOCAL] 2.2.1.39, 2.2.1.41) */
	} else if (tg == t->exception_replace_time) {
		l = exc ? dav_icomp_find(m, "RECURRENCE-ID", 0) : NULL;
		v = l && dav_tz_utc(ic, l) ? ft_new(mem, dav_tz_utc(ic, l)) : NULL;
	} else if (tag == PidTagSubject || tag == PidTagNormalizedSubject) {
		v = ltext(mem, m, "SUMMARY");
	} else if (tg == t->location) {
		v = ltext(mem, m, "LOCATION");
	} else if (tag == PidTagBody) {
		s = ltext(mem, m, "DESCRIPTION");
		if (ser == SER_OK) ser = series_shown(ic, m);
		if (ser == SER_UNSUPPORTED) {
			l = dav_icomp_find(m, "RRULE", 0);
			v = l ? talloc_asprintf(mem, UNSUP_PREFIX " %s]\r\n%s", l->value, s ? s : "")
			      : talloc_asprintf(mem, UNSUP_PREFIX " RDATE:%s]\r\n%s", dav_icomp_find(m, "RDATE", 0)->value, s ? s : "");
		} else {
			v = s;
		}
	} else if (tag == PidTagSensitivity) {
		s = dav_cfield_get(tmp, ic, m, DAV_C_CLASS);
		v = ulong_new(mem, s ? (strcmp(s, "PRIVATE") == 0 ? 2 : 3) : 0);
	} else if (tg == t->busy_status) {
		v = ulong_new(mem, busy_of(m));
	} else if (tg == t->sequence) {
		l = dav_icomp_find(m, "SEQUENCE", 0);
		v = ulong_new(mem, l ? (uint32_t)atol(l->value) : 0);
	} else if (tg == t->keywords) {
		struct StringArrayW_r *a = talloc_zero(mem, struct StringArrayW_r);
		unsigned i, n = 0;
		for (i = 0; a && (l = dav_icomp_find(m, "CATEGORIES", i)); i++) {
			const char *it = l->value;
			while (*it) {	/* items end at a comma that is not escaped */
				size_t len = 0;
				const char **arr;
				while (it[len] && it[len] != ',') len += it[len] == '\\' && it[len + 1] ? 2 : 1;
				arr = len ? talloc_realloc(a, a->lppszW, const char *, n + 1) : NULL;
				if (arr) {
					char *raw = talloc_strndup(tmp, it, len);
					a->lppszW = arr;
					a->lppszW[n++] = raw ? dav_text_unescape(a, raw) : NULL;
				}
				it += len + (it[len] == ',');
			}
		}
		if (a && n) { a->cValues = n; v = a; }
	} else if (tg == t->global_object_id || tg == t->clean_global_object_id) {
		l = dav_icomp_find(m, "UID", 0);
		v = l ? (tg == t->global_object_id ? dav_cal_goid(mem, l->value) : clean_goid(mem, l->value)) : NULL;
		/* an exception's GOID carries its original date, YH YL M D ([MS-OXOCAL] 2.2.1.27);
		   shortcut: the RECURRENCE-ID's own date (its TZID's day), not converted to another zone */
		l = exc && tg == t->global_object_id ? dav_icomp_find(m, "RECURRENCE-ID", 0) : NULL;
		if (v && l && strlen(l->value) >= 8 && ((struct Binary_r *)v)->cb >= GOID_HEAD) {
			unsigned y = 0, mo = 0, d = 0;
			if (sscanf(l->value, "%4u%2u%2u", &y, &mo, &d) == 3) {
				uint8_t *p = ((struct Binary_r *)v)->lpb + 16;
				p[0] = y >> 8; p[1] = y & 0xff; p[2] = mo; p[3] = d;
			}
		}
	} else if (tg == t->state_flags || tag == PidTagSentRepresentingName || tag == PidTagSentRepresentingEmailAddress ||
		   tag == PidTagSentRepresentingAddressType || tag == PidTagSenderName || tag == PidTagSenderEmailAddress ||
		   tag == PidTagSenderAddressType || tag == PidTagSentRepresentingEntryId || tag == PidTagSenderEntryId) {
		l = dav_icomp_find(m, "ORGANIZER", 0);
		if (tg == t->state_flags) {
			bool other = l && !dav_cal_is_user(l->value, NULL, user_addrs);
			v = ulong_new(mem, other ? 3 : dav_icomp_find(m, "ATTENDEE", 0) ? 1 : 0);	/* asfMeeting | asfReceived */
		} else {
			ret = organizer_props(mem, m, user_addrs, tg, &v);
		}
	} else if (tag == PidTagImportance) {
		/* iCal PRIORITY 1-4 high, 5 normal, 6-9 low; none: normal */
		l = dav_icomp_find(m, "PRIORITY", 0);
		min = l ? atol(l->value) : 0;
		v = ulong_new(mem, min >= 1 && min <= 4 ? 2 : min >= 6 && min <= 9 ? 0 : 1);
	} else if (tag == PidTagIconIndex) {
		/* [MS-OXOCAL] 2.2.1.49: appointment 0x400, recurring 0x401, meeting 0x402, recurring meeting 0x403 */
		v = ulong_new(mem, 0x400 | (dav_icomp_find(m, "ATTENDEE", 0) ? 2 : 0) |
			      (!exc && ser == SER_OK && series_shown(ic, m) == SER_OK ? 1 : 0));
	} else if (tag == PidTagMessageStatus || tg == t->appointment_color || tg == t->auxiliary_flags) {
		v = ulong_new(mem, 0);
	} else if (tg == t->f_invited) {
		v = bool_new(mem, dav_icomp_find(m, "ATTENDEE", 0) != NULL);
	} else if (tg == t->not_allow_propose) {
		v = bool_new(mem, false);
	} else if (tg == t->response_status) {
		v = ulong_new(mem, response_of(tmp, m, user_addrs));
	} else if (tg == t->reminder_set || tg == t->reminder_time || tg == t->reminder_signal_time) {
		int64_t at;
		bool on = reminder_of(tmp, ic, m, !exc && ser == SER_OK && series_shown(ic, m) == SER_OK, &min, &at);
		/* never dismissed: set, even when the occurrence cannot be worked out */
		if (tg == t->reminder_set) v = bool_new(mem, on || (display_alarm(m, NULL) && !acked_of(display_alarm(m, NULL))));
		else if (on) v = ft_new(mem, tg == t->reminder_time ? at : at - min * 60 * FT_SEC);
	} else if (tg == t->reminder_delta) {
		if (display_alarm(m, &min)) v = ulong_new(mem, (uint32_t)min);
	} else if (tg == t->recurring) {
		v = bool_new(mem, ser == SER_OK && series_shown(ic, m) == SER_OK);
	} else if (tg == t->common_start || tg == t->common_end || ((tg == t->clip_start || tg == t->clip_end) && (exc || ser != SER_OK || series_shown(ic, m) != SER_OK))) {
		/* a single event's or an exception's own span ([MS-OXOCAL] 2.2.1.14, 2.2.1.15, 2.2.1.18; Outlook writes
		   both on an exception); a series' CommonStart/End are its first instance's */
		if (!when_of(tmp, ic, m, &w)) goto done;
		v = ft_new(mem, tg == t->common_start || tg == t->clip_start ? w.start : w.end);
	} else if (tg == t->recur || tg == t->recurrence_type || tg == t->recurrence_pattern || tg == t->clip_start || tg == t->clip_end) {
		if (ser != SER_OK) goto done;
		ret = dav_recur_to_mapi(tmp, ic, &arp);
		if (ret == MAPISTORE_ERR_INVALID_DATA) ret = MAPISTORE_SUCCESS;	/* shown as unsupported: no pattern */
		if (ret != MAPISTORE_SUCCESS || !arp) goto done;
		if (tg == t->recur) {
			v = set_AppointmentRecurrencePattern(mem, arp);
		} else if (tg == t->recurrence_type) {
			v = ulong_new(mem, recur_type(arp));
		} else if (tg == t->recurrence_pattern) {
			/* shortcut: Outlook words the pattern itself; this is only its kind */
			static const char *const kinds[] = { "", "Daily", "Weekly", "Monthly", "Yearly" };
			v = talloc_strdup(mem, kinds[recur_type(arp)]);
		} else {
			/* the pattern's local midnights in UTC, as Outlook writes them (lab capture: 00:00 -03 = 03:00Z),
			   each in the offset of its own day; a DATE series' are taken as UTC */
			uint32_t d = tg == t->clip_start ? arp->RecurrencePattern.StartDate : arp->RecurrencePattern.EndDate;
			int64_t wall = (int64_t)d * 600000000LL, at = 0;
			if (d != 0x5AE980DF && when_of(tmp, ic, m, &w) && !w.date && (w.tzid[0] || w.floating))
				at = dav_tz_wall_utc(ic, w.tzid, wall);
			v = ft_new(mem, at ? at : wall);	/* "never" stays */
		}
	} else if (tag == PidTagStartDate || tag == PidTagEndDate || tg == t->start_whole || tg == t->end_whole ||
		   tg == t->duration || tg == t->sub_type) {
		if (!when_of(tmp, ic, m, &w)) goto done;
		if (tg == t->duration) v = ulong_new(mem, w.date ? (uint32_t)w.days * 1440 : (uint32_t)((w.end - w.start) / (60 * FT_SEC)));
		else if (tg == t->sub_type) v = bool_new(mem, w.date);
		else v = ft_new(mem, tag == PidTagStartDate || tg == t->start_whole ? w.start : w.end);
	} else if (tg == t->tz_struct || tg == t->tz_description || tg == t->tz_start_display || tg == t->tz_end_display || tg == t->tz_recur) {
		struct dav_icomp *z;
		if (!when_of(tmp, ic, m, &w) || !(z = zone_of(tmp, ic, &w)) || dav_tz_from_vtimezone(tmp, z, &def, &ts) != MAPISTORE_SUCCESS) goto done;
		if (tg == t->tz_struct) v = set_TimeZoneStruct(mem, ts);
		else if (tg == t->tz_description) v = talloc_strdup(mem, def->keyName);
		else v = tzdef_blob(mem, def, tg == t->tz_recur);
	}
done:
	talloc_free(tmp);
	if (ret != MAPISTORE_SUCCESS) return ret;
	if (!v) return MAPISTORE_ERR_NOT_FOUND;
	*value = v;
	return MAPISTORE_SUCCESS;
}

static void *double_new(TALLOC_CTX *mem, double v)
{
	double *p = talloc(mem, double);

	if (p) *p = v;
	return p;
}

/* A task ([MS-OXOTASK]): not assigned, not recurring. Its dates are the days, at 00:00 UTC, as Outlook writes them. */
static enum mapistore_error vtodo_prop(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *m,
				       const struct dav_cal_tags *t, const char *const *user_addrs, enum MAPITAGS tag, void **value)
{
	uint32_t tg = tag;
	TALLOC_CTX *tmp;
	char *st, *d;
	int64_t at;
	void *v = NULL;

	*value = NULL;
	if (tag == PidTagSubject || tag == PidTagNormalizedSubject || tag == PidTagBody || tag == PidTagSensitivity ||
	    tag == PidTagImportance || tag == PidTagMessageStatus || tg == t->keywords) {
		return vevent_prop(mem, ic, m, t, user_addrs, tag, value);
	}
	if (!(tmp = talloc_new(mem))) return MAPISTORE_ERR_NO_MEMORY;
	st = task_status_get(tmp, m);
	if (tag == PidTagMessageClass) {
		v = talloc_strdup(mem, "IPM.Task");
	} else if (tag == PidTagIconIndex) {
		v = ulong_new(mem, 0x500);
	} else if (tg == t->task_status) {
		/* 0 not started, 1 in progress, 2 complete, 4 deferred */
		v = ulong_new(mem, !strncmp(st, "COMPLETED", 9) ? 2 : !strncmp(st, "CANCELLED", 9) ? 4
			      : !strncmp(st, "IN-PROCESS", 10) || atoi(strchr(st, '/') + 1) > 0 ? 1 : 0);
	} else if (tg == t->percent_complete) {
		v = double_new(mem, atoi(strchr(st, '/') + 1) / 100.0);
	} else if (tg == t->task_complete) {
		v = bool_new(mem, !strncmp(st, "COMPLETED", 9));
	} else if (tg == t->task_start || tg == t->common_start || tg == t->task_due || tg == t->common_end) {
		d = line_date(tmp, m, tg == t->task_start || tg == t->common_start ? "DTSTART" : "DUE");
		if (d && date_ft_utc(d)) v = ft_new(mem, date_ft_utc(d));
	} else if (tg == t->task_date_completed) {
		d = strrchr(st, '/') + 1;
		if (*d && date_ft_utc(d)) v = ft_new(mem, date_ft_utc(d));
	} else if (tg == t->task_recurring) {
		v = bool_new(mem, false);
	} else if (tg == t->task_ownership || tg == t->task_acceptance || tg == t->task_mode) {
		v = ulong_new(mem, 0);
	} else if (tg == t->task_state) {
		v = ulong_new(mem, 1);	/* not assigned */
	} else if (tg == t->reminder_set) {
		v = bool_new(mem, task_alarm(ic, m, NULL) != NULL);
	} else if (tg == t->reminder_time || tg == t->reminder_signal_time) {
		if (task_alarm(ic, m, &at)) v = ft_new(mem, at);
	}
	talloc_free(tmp);
	if (!v) return MAPISTORE_ERR_NOT_FOUND;
	*value = v;
	return MAPISTORE_SUCCESS;
}

_PUBLIC_ enum mapistore_error dav_cal_get_prop(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_cal_tags *t,
					       const char *const *user_addrs, enum MAPITAGS tag, void **value)
{
	const struct dav_icomp *m = dav_ical_master(ic);

	return is_todo(m) ? vtodo_prop(mem, ic, m, t, user_addrs, tag, value) : vevent_prop(mem, ic, m, t, user_addrs, tag, value);
}

_PUBLIC_ enum mapistore_error dav_cal_get_exception_prop(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *ovr,
							 const struct dav_cal_tags *t, const char *const *user_addrs,
							 enum MAPITAGS tag, void **value)
{
	return vevent_prop(mem, ic, ovr, t, user_addrs, tag, value);
}

/* ---- Outlook's properties → field values ---- */

/* The TZID to store for Outlook's zone: "" for UTC; the object's own TZID when it is the same Windows zone
   (several IANA names share one). iana: what dav_tz_to_vtimezone names it. */
static char *store_tzid(TALLOC_CTX *mem, const struct TimeZoneDefinition *def, const char *iana, const struct when *b)
{
	const char *w;

	/* the key the read side gave Outlook for b->tzid: its Windows zone, or the TZID itself (a Windows or custom name) */
	if (b && b->tzid[0] && def->keyName && (w = dav_tz_windows(b->tzid) ? dav_tz_windows(b->tzid) : b->tzid)
	    && strcasecmp(w, def->keyName) == 0) return b->tzid;
	if (def->keyName && strcmp(def->keyName, "UTC") == 0) return talloc_strdup(mem, "");
	if (b && b->floating && def->keyName) {	/* the server's zone: a floating time stays floating */
		char *lz = local_tzid(mem, b->start);
		const char *lw = lz ? dav_tz_windows(lz) : NULL;
		if (lz && strcmp(lw ? lw : lz, def->keyName) == 0) return talloc_strdup(mem, "");
	}
	return iana ? talloc_strdup(mem, iana) : NULL;
}

_PUBLIC_ void dav_cal_props_to_fields(TALLOC_CTX *mem, struct SRow *props, const struct dav_cal_tags *t, const struct dav_ical *base,
				      char *values[DAV_C_COUNT], bool present[DAV_C_COUNT])
{
	struct dav_icomp *bm = base ? dav_ical_master(base) : NULL;
	const struct SPropValue *p, *p2, *pstart, *pend, *psub, *pdef;
	struct when b;
	bool have_b = bm && when_of(mem, base, bm, &b);
	uint32_t i, tag;
	const char *s;
	int f;

	for (f = 0; f < DAV_C_COUNT; f++) {
		values[f] = NULL;
		present[f] = false;
	}
	for (i = 0; i < props->cValues; i++) {
		s = dav_prop_string(&props->lpProps[i], &tag);
		if (!s) continue;
		if (tag == PidTagSubject) { values[DAV_C_SUMMARY] = dav_text_clean(mem, s); present[DAV_C_SUMMARY] = true; }
		else if (tag == PidTagNormalizedSubject && !dav_prop_find(props, PidTagSubject)) {
			/* a new item from Outlook has no PidTagSubject: prefix + normalized subject is its title */
			const struct SPropValue *pre = dav_prop_find(props, PidTagSubjectPrefix);
			const char *ps = pre && pre->value.lpszW ? pre->value.lpszW : "";
			values[DAV_C_SUMMARY] = dav_text_clean(mem, talloc_asprintf(mem, "%s%s", ps, s));
			present[DAV_C_SUMMARY] = true;
		}
		else if (tag == t->location) { values[DAV_C_LOCATION] = dav_text_clean(mem, s); present[DAV_C_LOCATION] = true; }
		else if (tag == PidTagBody) { values[DAV_C_DESCRIPTION] = dav_text_clean(mem, strip_series_line(s)); present[DAV_C_DESCRIPTION] = true; }
	}
	if ((p = dav_prop_find(props, PidTagSensitivity))) {
		values[DAV_C_CLASS] = p->value.l == 2 ? talloc_strdup(mem, "PRIVATE") : p->value.l == 3 ? talloc_strdup(mem, "CONFIDENTIAL") : NULL;
		present[DAV_C_CLASS] = true;
	}
	if ((p = dav_prop_find(props, t->busy_status)) && p->value.l <= 4) {
		values[DAV_C_BUSY] = talloc_asprintf(mem, "%u", (unsigned)p->value.l);
		present[DAV_C_BUSY] = true;
	}
	if ((p = dav_prop_find(props, t->keywords))) {
		char *out = NULL;
		for (i = 0; i < p->value.MVszW.cValues; i++) {
			char *e = p->value.MVszW.lppszW[i] ? dav_text_escape(mem, p->value.MVszW.lppszW[i]) : NULL;
			if (e && *e) out = out ? talloc_asprintf(mem, "%s,%s", out, e) : e;
		}
		values[DAV_C_CATEGORIES] = out;
		present[DAV_C_CATEGORIES] = true;
	}
	p = dav_prop_find(props, t->reminder_set);
	p2 = dav_prop_find(props, t->reminder_delta);
	if (p || p2) {
		long bmin = 15;
		bool had = bm && display_alarm(bm, &bmin), on = p ? p->value.b : had;
		present[DAV_C_ALARM] = true;
		if (on) values[DAV_C_ALARM] = talloc_asprintf(mem, "%ld", p2 ? (long)p2->value.l : bmin);
	}

	/* when: the start, the end and the zone are one decision */
	pstart = dav_prop_find(props, t->start_whole);
	pend = dav_prop_find(props, t->end_whole);
	psub = dav_prop_find(props, t->sub_type);
	pdef = dav_prop_find(props, t->tz_start_display);
	if (!pdef) pdef = dav_prop_find(props, t->tz_recur);
	if ((pstart || pend || psub || pdef) && (have_b || pstart)) {
		struct TimeZoneDefinition *def = pdef ? pull_tzdef(mem, &pdef->value.bin) : NULL;
		struct dav_ical *zic = NULL;
		const char *iana = NULL;
		char *vtz = def ? dav_tz_to_vtimezone(mem, def, &iana) : NULL, *zt;
		bool date = psub ? psub->value.b : have_b ? b.date : false;
		int64_t st = pstart ? ft_of(&pstart->value.ft) : b.start;
		int64_t en = pend ? ft_of(&pend->value.ft) : have_b ? b.end - b.start + st : st;
		char *tzid = have_b ? b.tzid : talloc_strdup(mem, "");

		if (def) tzid = store_tzid(mem, def, iana, have_b ? &b : NULL);
		zt = vtz ? talloc_asprintf(mem, "BEGIN:VCALENDAR\r\n%sEND:VCALENDAR\r\n", vtz) : NULL;
		if (zt) zic = dav_ical_parse(mem, zt, strlen(zt));
		if (date) {
			/* the day of each instant in Outlook's zone (the object's or the server's when it sent none; UTC for a new item) */
			char *sd, *ed;
			if (zic) {
				sd = dav_tz_local(mem, zic, iana, st, false);
				ed = dav_tz_local(mem, zic, iana, en, false);
				if (sd && strlen(sd) > 8) sd[8] = '\0';
				if (ed && strlen(ed) > 8) ed[8] = '\0';
			} else if (have_b) {
				sd = dav_tz_local(mem, base, NULL, st, true);
				ed = dav_tz_local(mem, base, NULL, en, true);
			} else {	/* a new item with no zone: the server's day, as dav_tz_utc reads a DATE */
				sd = local_day(mem, st);
				ed = local_day(mem, en);
			}
			if (sd && (!ed || strcmp(ed, sd) <= 0)) ed = date_add(mem, sd, 1);
			if (sd && ed) values[DAV_C_WHEN] = talloc_asprintf(mem, "%s/%s//date", sd, ed);
		} else if (tzid) {
			values[DAV_C_WHEN] = talloc_asprintf(mem, "%s/%s/%s/time", dav_tz_local(mem, NULL, NULL, st, false),
							     dav_tz_local(mem, NULL, NULL, en, false), tzid);
		}
		present[DAV_C_WHEN] = values[DAV_C_WHEN] != NULL;
	}

	/* rule: the blob onto a copy of the stored object; a series Outlook cannot show is never rewritten */
	p = dav_prop_find(props, t->recur);
	p2 = dav_prop_find(props, t->recurring);
	if ((p || p2) && !(bm && series_shown(base, bm) == SER_UNSUPPORTED)) {
		if (p && (!p2 || p2->value.b) && bm) {
			struct AppointmentRecurrencePattern *arp = get_AppointmentRecurrencePattern(mem, (struct Binary_r *)&p->value.bin);
			char *text = dav_ical_render(mem, base);
			struct dav_ical *copy = text ? dav_ical_parse(mem, text, strlen(text)) : NULL;
			int64_t *starts;
			size_t n;
			/* shortcut: without a stored object there is nothing to patch; the caller applies the blob with dav_recur_from_mapi */
			if (arp && copy && dav_recur_from_mapi(mem, copy, arp, have_b && b.tzid[0] ? b.tzid : NULL, &starts, &n) == MAPISTORE_SUCCESS) {
				values[DAV_C_RULE] = dav_cfield_get(mem, copy, dav_ical_master(copy), DAV_C_RULE);
				present[DAV_C_RULE] = true;
			}
		} else if (!p || (p2 && !p2->value.b)) {
			present[DAV_C_RULE] = true;
		}
	}
}

_PUBLIC_ void dav_task_props_to_fields(TALLOC_CTX *mem, struct SRow *props, const struct dav_cal_tags *t, const struct dav_ical *base,
				       char *values[DAV_C_COUNT], bool present[DAV_C_COUNT])
{
	static const enum dav_cfield not_task[] = { DAV_C_LOCATION, DAV_C_WHEN, DAV_C_BUSY, DAV_C_ALARM, DAV_C_RULE };
	static const char *const from_mapi[] = { "NEEDS-ACTION", "IN-PROCESS", "COMPLETED", "NEEDS-ACTION", "CANCELLED" };
	struct dav_icomp *bm = base ? dav_ical_master(base) : NULL;
	const struct SPropValue *p, *ps, *pc, *pk, *pd;
	size_t i;

	dav_cal_props_to_fields(mem, props, t, base, values, present);
	for (i = 0; i < sizeof not_task / sizeof not_task[0]; i++) {
		present[not_task[i]] = false;
		values[not_task[i]] = NULL;
	}
	if ((p = dav_prop_find(props, t->task_due))) {
		values[DAV_C_DUE] = ft_text(mem, ft_of(&p->value.ft), true);
		present[DAV_C_DUE] = true;
	}
	if ((p = dav_prop_find(props, t->task_start))) {
		values[DAV_C_START] = ft_text(mem, ft_of(&p->value.ft), true);
		present[DAV_C_START] = true;
	}
	ps = dav_prop_find(props, t->task_status);
	pc = dav_prop_find(props, t->percent_complete);
	pk = dav_prop_find(props, t->task_complete);
	pd = dav_prop_find(props, t->task_date_completed);
	if (ps || pc || pk || pd) {
		char *cur = bm && is_todo(bm) ? task_status_get(mem, bm) : talloc_strdup(mem, "NEEDS-ACTION/0/");
		char *slash = cur ? strchr(cur, '/') : NULL, *done = slash ? strrchr(cur, '/') + 1 : NULL;
		const char *st;
		int pct;

		if (!done) return;
		*slash = '\0';
		st = cur;
		pct = atoi(slash + 1);
		if (pc) pct = (int)(pc->value.dbl * 100 + 0.5);
		if (ps && ps->value.l <= 4) st = from_mapi[ps->value.l];
		if (pk && pk->value.b) st = "COMPLETED";
		else if (pk && !strcmp(st, "COMPLETED")) st = pct > 0 ? "IN-PROCESS" : "NEEDS-ACTION";
		if (strcmp(st, "COMPLETED") == 0) {
			pct = 100;
			if (pd) done = ft_text(mem, ft_of(&pd->value.ft), true);
			else if (!*done) done = ft_text(mem, ((int64_t)time(NULL) + FT_EPOCH) * FT_SEC, true);
		} else {
			done = talloc_strdup(mem, "");
			if (pct >= 100) pct = 99;
		}
		if (pct < 0) pct = 0;
		values[DAV_C_STATUS] = talloc_asprintf(mem, "%s/%d/%s", st, pct, done ? done : "");
		present[DAV_C_STATUS] = true;
	}
	if ((p = dav_prop_find(props, PidTagImportance))) {
		values[DAV_C_PRIORITY] = p->value.l == 2 ? talloc_strdup(mem, "high") : p->value.l == 0 ? talloc_strdup(mem, "low") : NULL;
		present[DAV_C_PRIORITY] = true;
	}
	p = dav_prop_find(props, t->reminder_set);
	ps = dav_prop_find(props, t->reminder_time);
	if (p || ps) {
		bool on = p ? p->value.b : bm && task_alarm(base, bm, NULL);

		present[DAV_C_REMIND] = true;
		if (on && ps) values[DAV_C_REMIND] = ft_text(mem, ft_of(&ps->value.ft), false);
		else if (on && bm) values[DAV_C_REMIND] = dav_cfield_get(mem, base, bm, DAV_C_REMIND);
	}
}

_PUBLIC_ char *dav_cal_vtimezone(TALLOC_CTX *mem, struct SRow *props, const struct dav_cal_tags *t, const char **tzid)
{
	const struct SPropValue *p = dav_prop_find(props, t->tz_start_display);
	struct TimeZoneDefinition *def;

	if (!p) p = dav_prop_find(props, t->tz_recur);
	def = p ? pull_tzdef(mem, &p->value.bin) : NULL;
	return def ? dav_tz_to_vtimezone(mem, def, tzid) : NULL;
}

_PUBLIC_ bool dav_cal_unsupported(const struct dav_ical *ic)
{
	const struct dav_icomp *m = ic ? dav_ical_master(ic) : NULL;

	return m && series_shown(ic, m) == SER_UNSUPPORTED;
}
