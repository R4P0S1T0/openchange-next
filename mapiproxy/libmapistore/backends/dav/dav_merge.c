/*
   CardDAV mapistore backend: field-level merge of an Outlook write into the server's card

   Per field: whichever side changed it since the version both last agreed on (its fingerprint) wins;
   when both did, the most recent edit wins, whichever client made it, and the other value goes to
   the NOTE so nothing is lost. List members merge as sets.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
 */

#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "dav_backend.h"
#include "dav_fpstore.h"
#include "dav_tz.h"
#include "dav_recur.h"

/* Members whose base is searched among subsets of the two sides' difference (2^n fingerprints). */
#define MEMBERS_SEARCH_MAX 16

/* What the user reads in the NOTE line of a losing value. */
static const char *labels[DAV_F_COUNT] = {
	[DAV_F_FN] = "nome", [DAV_F_N_FAMILY] = "sobrenome", [DAV_F_N_GIVEN] = "nome próprio",
	[DAV_F_N_MIDDLE] = "nome do meio", [DAV_F_N_PREFIX] = "tratamento", [DAV_F_N_SUFFIX] = "sufixo",
	[DAV_F_EMAIL1] = "e-mail 1", [DAV_F_EMAIL2] = "e-mail 2", [DAV_F_EMAIL3] = "e-mail 3",
	[DAV_F_TEL_WORK] = "telefone comercial", [DAV_F_TEL_HOME] = "telefone residencial", [DAV_F_TEL_CELL] = "celular",
	[DAV_F_TEL_FAX] = "fax", [DAV_F_ORG] = "empresa", [DAV_F_ORG_UNIT] = "departamento", [DAV_F_TITLE] = "cargo",
	[DAV_F_ADR_WORK] = "endereço comercial", [DAV_F_ADR_HOME] = "endereço residencial", [DAV_F_NOTE] = "anotações",
	[DAV_F_BDAY] = "aniversário", [DAV_F_URL] = "página web", [DAV_F_PHOTO] = "foto substituída",
	[DAV_F_LIST_NAME] = "nome da lista", [DAV_F_LIST_MEMBERS] = "membros",
};

static bool same(const char *a, const char *b)
{
	return !a || !*a ? !b || !*b : b && strcmp(a, b) == 0;
}

/* Whether field f exists in a card of this kind (lists: name, members, description). */
bool dav_field_applies(const struct dav_card *c, enum dav_field f)
{
	bool list = strcmp(dav_card_kind(c), "VLIST") == 0;

	return f == DAV_F_NOTE || list == (f == DAV_F_LIST_NAME || f == DAV_F_LIST_MEMBERS);
}

/* A losing value as the user reads it: an address's components joined, unescaped. */
static char *readable(TALLOC_CTX *mem, enum dav_field f, const char *v)
{
	char *out, *s, *e;

	if (f != DAV_F_ADR_WORK && f != DAV_F_ADR_HOME) return talloc_strdup(mem, v);
	out = talloc_strdup(mem, "");
	for (s = talloc_strdup(mem, v); out && s; s = e) {
		char *t;

		if ((e = strchr(s, '\n'))) *e++ = '\0';
		t = dav_text_unescape(mem, s);
		if (t && *t) out = talloc_asprintf_append_buffer(out, "%s%s", *out ? ", " : "", t);
	}
	return out;
}

static int cmp_str(const void *a, const void *b)
{
	return strcmp(*(char * const *)a, *(char * const *)b);
}

static char **keys_split(TALLOC_CTX *mem, const char *v, size_t *n)
{
	char **k = talloc_array(mem, char *, 1), *s, *e;

	*n = 0;
	for (s = v ? talloc_strdup(mem, v) : NULL; k && s && *s; s = e) {
		if ((e = strchr(s, '\n'))) *e++ = '\0';
		if (!*s) continue;
		if (!(k = talloc_realloc(mem, k, char *, *n + 2))) return NULL;
		k[(*n)++] = s;
	}
	return k;
}

/* The members field of a key set: sorted, '\n'-joined, NULL when empty (as dav_field_get gives it). */
static char *keys_join(TALLOC_CTX *mem, char **k, size_t n)
{
	char *out;
	size_t i;

	if (!n) return NULL;
	qsort(k, n, sizeof *k, cmp_str);
	out = talloc_strdup(mem, k[0]);
	for (i = 1; out && i < n; i++) out = talloc_asprintf_append_buffer(out, "\n%s", k[i]);
	return out;
}

static bool has(char **k, size_t n, const char *key)
{
	size_t i;

	for (i = 0; i < n; i++) if (strcmp(k[i], key) == 0) return true;
	return false;
}

static void add(char **k, size_t *n, char *key)
{
	if (!has(k, *n, key)) k[(*n)++] = key;
}

char *dav_members_normalize(TALLOC_CTX *mem, const struct dav_card *c, const char *keys)
{
	size_t n, i, j;
	char **k = keys_split(mem, keys, &n);
	struct dav_line *l;

	for (i = 0; k && i < n; i++) {
		if (strncmp(k[i], "mailto:", 7) != 0) continue;
		for (j = 0; (l = dav_card_find(c, "CARD", NULL, j)); j++) {
			char *email = dav_line_param(mem, l, "EMAIL"), *v = dav_text_unescape(mem, l->value), *p;
			size_t len = v ? strlen(v) : 0;

			for (p = email; p && *p; p++) *p = tolower((unsigned char)*p);
			if (!email || strcmp(email, k[i] + 7) != 0 || len == 0) continue;
			if (len > 4 && strcasecmp(v + len - 4, ".vcf") == 0) v[len - 4] = '\0';
			k[i] = v;
			break;
		}
	}
	return k ? keys_join(mem, k, n) : NULL;
}

/* The member set both sides last agreed on: the subset of S ∪ O whose fingerprint is base (members
   both removed are in neither side and need not be found). NULL when not found. */
static char **find_base(TALLOC_CTX *mem, char **s, size_t ns, char **o, size_t no, uint64_t base,
			const uint8_t *key, size_t key_len, size_t *nb)
{
	char **common = talloc_array(mem, char *, ns + 1), **diff = talloc_array(mem, char *, ns + no + 1);
	char **b = talloc_array(mem, char *, ns + no + 1);
	size_t nc = 0, nd = 0, i;
	unsigned long mask;

	if (!common || !diff || !b) return NULL;
	for (i = 0; i < ns; i++) {
		if (has(o, no, s[i])) add(common, &nc, s[i]);
		else add(diff, &nd, s[i]);
	}
	for (i = 0; i < no; i++) if (!has(s, ns, o[i])) add(diff, &nd, o[i]);
	if (nd > MEMBERS_SEARCH_MAX) return NULL;
	for (mask = 0; mask < (1UL << nd); mask++) {
		*nb = 0;
		for (i = 0; i < nc; i++) b[(*nb)++] = common[i];
		for (i = 0; i < nd; i++) if (mask & (1UL << i)) b[(*nb)++] = diff[i];
		if (dav_fp(key, key_len, DAV_F_LIST_MEMBERS, keys_join(mem, b, *nb)) == base) return b;
	}
	return NULL;
}

/* (S ∪ added by Outlook) − removed by Outlook; without the base set, S ∪ O. */
static void merge_members(TALLOC_CTX *mem, struct dav_card *server, const char *outlook, const uint64_t *base,
			  const uint8_t *key, size_t key_len)
{
	char *sv = dav_field_get(mem, server, DAV_F_LIST_MEMBERS), *ov = dav_members_normalize(mem, server, outlook);
	char **s, **o, **b = NULL, **r;
	size_t ns, no, nb = 0, nr = 0, i;

	if (same(sv, ov)) return;
	if (base && dav_fp(key, key_len, DAV_F_LIST_MEMBERS, ov) == *base) return;	/* Outlook did not change them */
	if (base && dav_fp(key, key_len, DAV_F_LIST_MEMBERS, sv) == *base) {
		dav_field_set(server, DAV_F_LIST_MEMBERS, ov);
		return;
	}
	s = keys_split(mem, sv, &ns);
	o = keys_split(mem, ov, &no);
	r = s && o ? talloc_array(mem, char *, ns + no + 1) : NULL;
	if (!r) return;
	if (base) b = find_base(mem, s, ns, o, no, *base, key, key_len, &nb);
	for (i = 0; i < ns; i++) if (!b || has(o, no, s[i]) || !has(b, nb, s[i])) add(r, &nr, s[i]);
	for (i = 0; i < no; i++) if (!b || !has(b, nb, o[i])) add(r, &nr, o[i]);
	dav_field_set(server, DAV_F_LIST_MEMBERS, keys_join(mem, r, nr));
}

/* For a field whose two values differ: -1 keep the server's (Outlook did not change it), 1 take Outlook's (only
   Outlook did), 2 / -2 both changed it and Outlook's / the server's edit is the most recent (a tie keeps the
   stored one). Without a base both changed. */
int dav_merge_decide(uint64_t base, bool has_base, uint64_t outlook_fp, uint64_t server_fp, time_t outlook_time,
		     time_t server_time)
{
	if (has_base && outlook_fp == base) return -1;
	if (has_base && server_fp == base) return 1;
	return outlook_time > server_time ? 2 : -2;
}

enum mapistore_error dav_merge(TALLOC_CTX *mem_ctx, struct dav_card *server, const char *outlook[DAV_F_COUNT],
			       const bool outlook_present[DAV_F_COUNT], const uint64_t base[DAV_F_COUNT],
			       time_t outlook_time, time_t server_time, const uint8_t *key, size_t key_len,
			       const char *today)
{
	TALLOC_CTX	*tmp = talloc_new(mem_ctx);
	char		*notes = NULL, *sv, *note;
	enum dav_field	f;
	int		d;

	if (!tmp) return MAPISTORE_ERR_NO_MEMORY;
	for (f = 0; f < DAV_F_COUNT; f++) {
		if (!outlook_present[f] || !dav_field_applies(server, f)) continue;
		if (f == DAV_F_LIST_MEMBERS) {
			merge_members(tmp, server, outlook[f], base ? &base[f] : NULL, key, key_len);
			continue;
		}
		sv = dav_field_get(tmp, server, f);
		if (same(sv, outlook[f])) continue;
		d = dav_merge_decide(base ? base[f] : 0, base != NULL, dav_fp(key, key_len, f, outlook[f]), dav_fp(key, key_len, f, sv),
				     outlook_time, server_time);
		if (d == -1) continue;
		if (d == 2 || d == -2) {
			bool outlook_wins = d == 2;
			const char *loser = outlook_wins ? sv : outlook[f];

			if (loser && *loser) {
				note = f == DAV_F_PHOTO ? talloc_asprintf(tmp, "[%s conflito] %s", today, labels[f])
				       : talloc_asprintf(tmp, "[%s conflito] %s: %s", today, labels[f], readable(tmp, f, loser));
				notes = note ? talloc_asprintf(tmp, "%s%s%s", notes ? notes : "", notes ? "\n" : "", note) : NULL;
				if (!notes) {
					talloc_free(tmp);
					return MAPISTORE_ERR_NO_MEMORY;
				}
			}
			if (!outlook_wins) continue;
		}
		dav_field_set(server, f, outlook[f]);
	}
	if (notes) {
		sv = dav_field_get(tmp, server, DAV_F_NOTE);
		dav_field_set(server, DAV_F_NOTE, sv ? talloc_asprintf(tmp, "%s\n%s", sv, notes) : notes);
	}
	talloc_free(tmp);
	return MAPISTORE_SUCCESS;
}

/* ---- appointments ---- */

/* What the user reads in the DESCRIPTION line of a losing value. */
static const char *cal_labels[DAV_C_COUNT] = {
	[DAV_C_SUMMARY] = "título", [DAV_C_LOCATION] = "local", [DAV_C_DESCRIPTION] = "descrição", [DAV_C_WHEN] = "horário",
	[DAV_C_BUSY] = "disponibilidade", [DAV_C_CLASS] = "particular", [DAV_C_CATEGORIES] = "categorias",
	[DAV_C_ALARM] = "lembrete", [DAV_C_RULE] = "recorrência",
};
static const char *const busy_names[] = { "livre", "provisório", "ocupado", "ausente", "trabalhando em outro lugar" };

#define FT_EPOCH	11644473600LL
#define FT_SEC		10000000LL

/* "YYYYMMDDTHHMMSSZ" → FILETIME, 0 when malformed */
static int64_t z_ft(const char *s)
{
	struct tm tm;

	memset(&tm, 0, sizeof tm);
	if (!s || strlen(s) != 16 || sscanf(s, "%4d%2d%2dT%2d%2d%2dZ", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour,
						&tm.tm_min, &tm.tm_sec) != 6) return 0;
	tm.tm_year -= 1900;
	tm.tm_mon -= 1;
	return ((int64_t) timegm(&tm) + FT_EPOCH) * FT_SEC;
}

/* "YYYYMMDD" plus days */
static char *day_add(TALLOC_CTX *mem, const char *d, int days)
{
	struct tm	tm;
	time_t		t;

	memset(&tm, 0, sizeof tm);
	if (!d || sscanf(d, "%4d%2d%2d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday) != 3) return NULL;
	tm.tm_year -= 1900;
	tm.tm_mon -= 1;
	tm.tm_mday += days;
	t = timegm(&tm);
	if (!gmtime_r(&t, &tm)) return NULL;
	return talloc_asprintf(mem, "%04d%02d%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
}

static int day_diff(const char *a, const char *b)
{
	struct tm	ta, tb;

	memset(&ta, 0, sizeof ta);
	memset(&tb, 0, sizeof tb);
	if (sscanf(a, "%4d%2d%2d", &ta.tm_year, &ta.tm_mon, &ta.tm_mday) != 3 ||
	    sscanf(b, "%4d%2d%2d", &tb.tm_year, &tb.tm_mon, &tb.tm_mday) != 3) return 1;
	return (int) ((timegm(&tb) - timegm(&ta)) / 86400);
}

/* "YYYYMMDD[THHMMSS[Z]]" as "YYYY-MM-DD[ HH:MM]" */
static char *pretty(TALLOC_CTX *mem, const char *v)
{
	if (!v || strlen(v) < 8) return talloc_strdup(mem, "?");
	if (strlen(v) < 13) return talloc_asprintf(mem, "%.4s-%.2s-%.2s", v, v + 4, v + 6);
	return talloc_asprintf(mem, "%.4s-%.2s-%.2s %.2s:%.2s", v, v + 4, v + 6, v + 9, v + 11);
}

/* A WHEN value ("<UTC start>/<UTC end>/<tzid>/time" or "<date>/<end date>//date") as the user reads it. */
static char *when_readable(TALLOC_CTX *mem, const struct dav_ical *ic, const char *v)
{
	char *s = talloc_strdup(mem, v), *e = s ? strchr(s, '/') : NULL, *tz = e ? strchr(e + 1, '/') : NULL, *kind = s ? strrchr(s, '/') : NULL;

	if (!tz || kind <= tz) return talloc_strdup(mem, v);	/* a TZID has '/' of its own */
	*e++ = *tz++ = *kind++ = '\0';
	if (!strcmp(kind, "date")) {
		char *last = day_add(mem, e, -1);
		return last && strcmp(last, s) > 0 ? talloc_asprintf(mem, "%s a %s", pretty(mem, s), pretty(mem, last))
		       : pretty(mem, s);
	}
	return talloc_asprintf(mem, "%s - %s (%s)", pretty(mem, dav_tz_local(mem, ic, *tz ? tz : NULL, z_ft(s), false)),
			       pretty(mem, dav_tz_local(mem, ic, *tz ? tz : NULL, z_ft(e), false)), *tz ? tz : "UTC");
}

/* A losing appointment value as the user reads it. */
static char *cal_readable(TALLOC_CTX *mem, const struct dav_ical *ic, enum dav_cfield f, const char *v)
{
	const char *r;

	switch (f) {
	case DAV_C_WHEN:	return when_readable(mem, ic, v);
	case DAV_C_BUSY:	return talloc_strdup(mem, atoi(v) >= 0 && atoi(v) <= 4 ? busy_names[atoi(v)] : v);
	case DAV_C_ALARM:	return talloc_asprintf(mem, "%s min", v);
	case DAV_C_RULE:	/* the loser's RRULE text */
		r = strstr(v, "RRULE");
		return r && strchr(r, ':') ? talloc_strndup(mem, strchr(r, ':') + 1, strcspn(strchr(r, ':') + 1, "\n"))
		       : talloc_strdup(mem, v);
	default:		return talloc_strdup(mem, v);
	}
}

uint64_t dav_cal_override_fp(const uint8_t *key, size_t key_len, char *const *v)
{
	TALLOC_CTX	*tmp;
	char		*s;
	uint64_t	fp;
	int		f;

	if (!v) return dav_fp(key, key_len, DAV_C_FP_ID(DAV_C_COUNT), NULL);
	tmp = talloc_new(NULL);
	s = tmp ? talloc_strdup(tmp, "") : NULL;
	for (f = 0; s && f < DAV_C_COUNT; f++) {
		if (v[f]) s = talloc_asprintf_append_buffer(s, "%d=%s\n", f, v[f]);
	}
	fp = dav_fp(key, key_len, DAV_C_FP_ID(DAV_C_COUNT), s);
	talloc_free(tmp);
	return fp;
}

/* The override VEVENT whose RECURRENCE-ID is rid (UTC FILETIME). */
static struct dav_icomp *override_at(const struct dav_ical *ic, int64_t rid)
{
	size_t			i;
	struct dav_icomp	*c;
	struct dav_line		*l;

	for (i = 0; i < ic->root->nchildren; i++) {
		c = ic->root->children[i];
		if (strcmp(c->name, "VEVENT") == 0 && (l = dav_icomp_find(c, "RECURRENCE-ID", 0)) && dav_tz_utc(ic, l) == rid) return c;
	}
	return NULL;
}

static const char *dtstart_tzid(TALLOC_CTX *mem, const struct dav_icomp *m)
{
	struct dav_line *s = dav_icomp_find(m, "DTSTART", 0);

	return s ? dav_line_param(mem, s, "TZID") : NULL;
}

static bool dtstart_is_date(const struct dav_icomp *m)
{
	struct dav_line *s = dav_icomp_find(m, "DTSTART", 0);

	return s && strlen(s->value) == 8;
}

/* "ocorrência AAAA-MM-DD": the occurrence's local date in the series' zone */
static char *occurrence_label(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *m, int64_t rid)
{
	char *d = dav_tz_local(mem, ic, dtstart_tzid(mem, m), rid, dtstart_is_date(m));

	return talloc_asprintf(mem, "ocorrência %s", pretty(mem, d && strlen(d) > 8 ? talloc_strndup(mem, d, 8) : d));
}

/* The fields the occurrence at rid has without an override: the master's, at its own time. */
static void occurrence_fields(TALLOC_CTX *mem, const struct dav_ical *ic, const struct dav_icomp *m, int64_t rid,
			      char *v[DAV_C_COUNT])
{
	char	*w, *e, *tz, *kind;
	int	f;

	for (f = 0; f < DAV_C_COUNT; f++) v[f] = f == DAV_C_RULE ? NULL : dav_cfield_get(mem, ic, m, f);
	w = v[DAV_C_WHEN];
	v[DAV_C_WHEN] = NULL;
	if (!w || !(e = strchr(w, '/')) || !(tz = strchr(e + 1, '/')) || (kind = strrchr(w, '/')) <= tz) return;
	*e++ = '\0';
	if (!strcmp(kind + 1, "date")) {
		char *d = dav_tz_local(mem, ic, NULL, rid, true);
		*tz = '\0';
		v[DAV_C_WHEN] = d ? talloc_asprintf(mem, "%s/%s//date", d, day_add(mem, d, day_diff(w, e))) : NULL;
	} else {
		v[DAV_C_WHEN] = talloc_asprintf(mem, "%s/%s%s", dav_tz_local(mem, NULL, NULL, rid, false),
						dav_tz_local(mem, NULL, NULL, rid + z_ft(talloc_strndup(mem, e, tz - e)) - z_ft(w), false), tz);
	}
}

/* A new override for the occurrence at rid: UID, RECURRENCE-ID (as DTSTART is written) and SEQUENCE of the master. */
static struct dav_icomp *override_new(TALLOC_CTX *mem, struct dav_ical *ic, const struct dav_icomp *m, int64_t rid)
{
	struct dav_line		*uid = dav_icomp_find(m, "UID", 0), *ds = dav_icomp_find(m, "DTSTART", 0), *seq = dav_icomp_find(m, "SEQUENCE", 0);
	const char		**params;
	struct dav_icomp	*o;
	char			*value;
	size_t			i, k;

	if (!uid || !ds || !(params = talloc_zero_array(mem, const char *, ds->nparams + 1))) return NULL;
	for (i = 0; i < ds->nparams; i++) params[i] = ds->params[i];
	/* shortcut: a floating DTSTART gets a UTC RECURRENCE-ID; upgrade if a client writes floating series */
	value = dav_tz_local(mem, ic, dtstart_is_date(m) ? NULL : dtstart_tzid(mem, m), rid, dtstart_is_date(m));
	if (!value || !(o = dav_icomp_add_child(ic->root, "VEVENT"))) return NULL;
	dav_icomp_set(o, "UID", 0, uid->value, NULL);
	dav_icomp_set(o, "RECURRENCE-ID", 0, value, params);
	if (seq) dav_icomp_set(o, "SEQUENCE", 0, seq->value, NULL);
	/* an occurrence of a meeting has the meeting's organizer and attendees (Outlook writes no recipients for it) */
	for (k = 0; k < 2; k++) {
		const char *name = k ? "ATTENDEE" : "ORGANIZER";
		struct dav_line *l;

		for (i = 0; (l = dav_icomp_find(m, name, i)); i++) {
			const char **lp = talloc_zero_array(mem, const char *, l->nparams + 1);
			size_t j;

			if (!lp) return NULL;
			for (j = 0; j < l->nparams; j++) lp[j] = l->params[j];
			dav_icomp_set(o, name, i, l->value, lp);
		}
	}
	return o;
}

static void stamp(struct dav_icomp *c, const char *now)
{
	dav_icomp_set(c, "DTSTAMP", 0, now, NULL);
	dav_icomp_set(c, "LAST-MODIFIED", 0, now, NULL);
}

/* One override against Outlook's entry for it. */
struct ovr_merge {
	struct dav_icomp	*s;		/* the server's override, or NULL */
	char			*sv[DAV_C_COUNT], *ov[DAV_C_COUNT], *dv[DAV_C_COUNT];	/* server's, Outlook's, the plain occurrence's */
	int			d;		/* dav_merge_decide; 0: the same */
};

static bool by_outlook(int d) { return d == 1 || d == 2 || d == -2; }
static bool by_server(int d) { return d == -1 || d == 2 || d == -2; }

static bool add_note(TALLOC_CTX *mem, char **notes, const char *today, const char *label, const char *value)
{
	*notes = talloc_asprintf(mem, "%s%s[%s conflito] %s: %s", *notes ? *notes : "", *notes ? "\n" : "", today, label, value);
	return *notes != NULL;
}

/* The fields of one side of an occurrence that are its own (differ from the plain occurrence) as conflict lines. */
static bool occurrence_notes(TALLOC_CTX *mem, char **notes, const char *today, const struct dav_ical *ic, const char *label,
			     char *const *v, char *const *other)
{
	int f;

	for (f = 0; f < DAV_C_COUNT; f++) {
		if (!v[f] || !*v[f] || same(v[f], other[f])) continue;
		if (!add_note(mem, notes, today, label, talloc_asprintf(mem, "%s %s", cal_labels[f], cal_readable(mem, ic, f, v[f])))) return false;
	}
	return true;
}

/* RECURRENCE-IDs of the overrides of text that are no occurrence of its rule (all of them when the rule cannot be
   read): stale since a change made elsewhere, never Outlook's to drop (Review Focus 4) */
static int64_t *stale_rids(TALLOC_CTX *mem, const char *text, size_t *n)
{
	struct dav_ical *ic = dav_ical_parse(mem, text, strlen(text));
	struct AppointmentRecurrencePattern *arp;
	struct dav_icomp **all, **match = NULL;
	struct dav_line *rl;
	size_t nall = 0, nmatch = 0, i, j;
	int64_t *out;

	*n = 0;
	if (!ic || !(all = dav_ical_overrides(mem, ic, &nall)) || !(out = talloc_array(mem, int64_t, nall + 1))) return NULL;
	if (dav_recur_exceptions(mem, ic, &arp, &match) == MAPISTORE_SUCCESS) nmatch = arp->ExceptionCount;
	for (i = 0; i < nall; i++) {
		for (j = 0; j < nmatch && match[j] != all[i]; j++);
		if (j == nmatch) out[(*n)++] = (rl = dav_icomp_find(all[i], "RECURRENCE-ID", 0)) ? dav_tz_utc(ic, rl) : 0;
	}
	return out;
}

enum mapistore_error dav_cal_merge(TALLOC_CTX *mem_ctx, struct dav_ical *server, const char *outlook[DAV_C_COUNT],
				   const bool present[DAV_C_COUNT], const uint64_t base[DAV_C_COUNT],
				   struct dav_cal_override *ovr, size_t n_ovr, const uint64_t *base_ovr_fp,
				   time_t outlook_time, time_t server_time, const uint8_t *key, size_t key_len,
				   const char *today, unsigned locked)
{
	TALLOC_CTX			*tmp = talloc_new(mem_ctx);
	struct dav_icomp		*m = dav_ical_master(server), **all, **match = NULL;
	struct AppointmentRecurrencePattern *arp;
	struct ovr_merge		*om;
	char				*sv[DAV_C_COUNT], *notes = NULL, *before, *orig_rule, *orig_when, *new_rule, *label, now[20];
	int				d[DAV_C_COUNT], f;
	bool				o_rule, s_rule, o_ovr = false, s_ovr = false, cross, rule_wins = false;
	size_t				i, j, nall, nmatch = 0;
	struct tm			tm;
	time_t				t = time(NULL);

	if (!tmp) return MAPISTORE_ERR_NO_MEMORY;
	om = talloc_zero_array(tmp, struct ovr_merge, n_ovr + 1);
	before = dav_ical_render(tmp, server);
	if (!m || !om || !before || !gmtime_r(&t, &tm) || !strftime(now, sizeof now, "%Y%m%dT%H%M%SZ", &tm)) {
		talloc_free(tmp);
		return m ? MAPISTORE_ERR_NO_MEMORY : MAPISTORE_ERR_INVALID_DATA;
	}
	orig_rule = dav_cfield_get(tmp, server, m, DAV_C_RULE);
	orig_when = dav_cfield_get(tmp, server, m, DAV_C_WHEN);

	/* decide everything first: a refused change writes nothing */
	for (f = 0; f < DAV_C_COUNT; f++) {
		d[f] = 0;
		sv[f] = dav_cfield_get(tmp, server, m, f);
		if (!present[f] || same(sv[f], outlook[f])) continue;
		d[f] = dav_merge_decide(base ? base[f] : 0, base != NULL, dav_fp(key, key_len, DAV_C_FP_ID(f), outlook[f]),
					dav_fp(key, key_len, DAV_C_FP_ID(f), sv[f]), outlook_time, server_time);
		if (locked & (1u << f)) {
			/* refused only when Outlook's value would be written; the server's winning anyway is no write */
			if (d[f] == 1 || d[f] == 2) goto denied;
			d[f] = -1;
		}
	}
	for (i = 0; i < n_ovr; i++) {
		struct ovr_merge	*o = &om[i];
		uint64_t		sfp, ofp;
		bool			any = false;

		o->s = override_at(server, ovr[i].rid);
		occurrence_fields(tmp, server, m, ovr[i].rid, o->dv);
		for (f = 0; f < DAV_C_COUNT; f++) {
			o->sv[f] = o->s ? dav_cfield_get(tmp, server, o->s, f) : NULL;
			o->ov[f] = ovr[i].present[f] ? (char *) ovr[i].values[f] : o->s ? o->sv[f] : o->dv[f];
			any |= ovr[i].present[f];
		}
		if (ovr[i].removed) {
			/* only what Outlook was shown and nobody changed since goes */
			if (o->s) o->d = base_ovr_fp && base_ovr_fp[i] && dav_cal_override_fp(key, key_len, o->sv) == base_ovr_fp[i] ? 1 : -1;
			if (o->d == 1 && (locked & (1u << DAV_C_RULE))) goto denied;
			continue;
		}
		if (!o->s && !any) continue;	/* an exception Outlook did not write: nothing to do */
		sfp = dav_cal_override_fp(key, key_len, o->s ? o->sv : NULL);
		ofp = dav_cal_override_fp(key, key_len, o->ov);
		if (sfp == ofp) continue;
		if (base_ovr_fp && base_ovr_fp[i]) {
			o->d = dav_merge_decide(base_ovr_fp[i], true, ofp, sfp, outlook_time, server_time);
		} else {
			/* never shown to Outlook: an exception it makes is its own; one the server has, both changed */
			o->d = o->s ? dav_merge_decide(0, false, ofp, sfp, outlook_time, server_time) : 1;
		}
		for (f = 0; by_outlook(o->d) && f < DAV_C_COUNT; f++) {
			if (!(locked & (1u << f)) || same(o->ov[f], o->s ? o->sv[f] : o->dv[f])) continue;
			if (o->d == -2) o->d = -1;	/* the server's wins: nothing of Outlook's written, no line */
			else goto denied;
		}
	}

	/* rule vs occurrences: a rule change on one side and an occurrence change on the other are one decision */
	for (i = 0; i < n_ovr; i++) {
		o_ovr |= by_outlook(om[i].d);
		s_ovr |= by_server(om[i].d);
	}
	o_rule = by_outlook(d[DAV_C_RULE]);
	s_rule = by_server(d[DAV_C_RULE]);
	cross = (o_rule && !s_rule && s_ovr) || (s_rule && !o_rule && o_ovr);
	if (cross) {
		rule_wins = o_rule == (outlook_time > server_time);
		/* the rule side wins: its rule; else the occurrence side's rule, the other one in a line */
		d[DAV_C_RULE] = rule_wins ? (o_rule ? 1 : -1) : (o_rule ? -2 : 2);
	}

	/* the master */
	for (f = 0; f < DAV_C_COUNT; f++) {
		const char *loser = d[f] == 2 ? sv[f] : d[f] == -2 ? outlook[f] : NULL;

		if (loser && *loser && !add_note(tmp, &notes, today, cal_labels[f], cal_readable(tmp, server, f, loser))) goto nomem;
		if (d[f] > 0) dav_cfield_set(server, m, f, outlook[f]);
	}
	/* the occurrences */
	for (i = 0; i < n_ovr; i++) {
		struct ovr_merge *o = &om[i];

		if (o->d == 0 || o->d == -1) continue;
		label = occurrence_label(tmp, server, m, ovr[i].rid);
		if (!label) goto nomem;
		if (ovr[i].removed) {
			dav_icomp_remove_child(server->root, o->s);
			continue;
		}
		if (o->d == -2) {
			if (!occurrence_notes(tmp, &notes, today, server, label, o->ov, o->s ? o->sv : o->dv)) goto nomem;
			continue;
		}
		if (o->d == 2 && o->s && !occurrence_notes(tmp, &notes, today, server, label, o->sv, o->ov)) goto nomem;
		if (!o->s && !(o->s = override_new(tmp, server, m, ovr[i].rid))) goto nomem;
		for (f = 0; f < DAV_C_COUNT; f++) {
			if (f != DAV_C_RULE) dav_cfield_set(server, o->s, f, o->ov[f]);
		}
		stamp(o->s, now);
	}
	/* a rule other than the one Outlook was shown (changed now, or by the server since): occurrences it no longer has
	   go, as Outlook drops them */
	new_rule = dav_cfield_get(tmp, server, m, DAV_C_RULE);
	if (!same(new_rule, orig_rule) || (cross && rule_wins) ||
	    (base && present[DAV_C_RULE] && dav_fp(key, key_len, DAV_C_FP_ID(DAV_C_RULE), new_rule) != base[DAV_C_RULE])) {
		enum mapistore_error rc = dav_recur_exceptions(tmp, server, &arp, &match);
		bool rule_by_outlook = d[DAV_C_RULE] > 0;	/* whose rule this is */
		size_t nstale, k;
		int64_t *stale = stale_rids(tmp, before, &nstale);

		if (rc == MAPISTORE_SUCCESS) nmatch = arp->ExceptionCount;
		/* no series any more: none matches; a rule Outlook cannot read: left alone */
		all = rc == MAPISTORE_SUCCESS || rc == MAPISTORE_ERR_NOT_FOUND ? dav_ical_overrides(tmp, server, &nall) : NULL;
		if (!all) nall = 0;
		for (i = 0; i < nall; i++) {
			struct dav_line *rl = dav_icomp_find(all[i], "RECURRENCE-ID", 0);
			int64_t rid = rl ? dav_tz_utc(server, rl) : 0;

			for (j = 0; j < nmatch && match[j] != all[i]; j++);
			if (j < nmatch) continue;
			for (k = 0; k < nstale && stale[k] != rid; k++);
			if (k < nstale) continue;	/* not an occurrence before either: left alone */
			/* the other side's changes to it (the rule's side dropped its own) as conflict lines; a value already in a
			   line from the occurrence's own decision (server's on 2, Outlook's on -2) is not repeated, and a value
			   Outlook was not allowed to write (-1 after a lock) is none of Outlook's */
			for (j = 0; j < n_ovr && ovr[j].rid != rid; j++);
			if (j < n_ovr && (rule_by_outlook ? om[j].d == -1 || om[j].d == -2 : om[j].d == 1 || om[j].d == 2) &&
			    !occurrence_notes(tmp, &notes, today, server, occurrence_label(tmp, server, m, rid),
					      rule_by_outlook ? om[j].sv : om[j].ov, om[j].dv)) goto nomem;
			dav_icomp_remove_child(server->root, all[i]);
		}
	}
	if (!same(dav_cfield_get(tmp, server, m, DAV_C_WHEN), orig_when) || !same(dav_cfield_get(tmp, server, m, DAV_C_RULE), orig_rule)) {
		struct dav_line *seq = dav_icomp_find(m, "SEQUENCE", 0);
		char *n = talloc_asprintf(tmp, "%ld", seq ? atol(seq->value) + 1 : 1);

		if (!n) goto nomem;
		dav_icomp_set(m, "SEQUENCE", 0, n, NULL);
	}
	if (notes) {
		char *desc = dav_cfield_get(tmp, server, m, DAV_C_DESCRIPTION);

		dav_cfield_set(server, m, DAV_C_DESCRIPTION, desc ? talloc_asprintf(tmp, "%s\n%s", desc, notes) : notes);
	}
	/* anything written: when, for every client */
	if (strcmp(before, dav_ical_render(tmp, server) ?: "") != 0) stamp(m, now);
	talloc_free(tmp);
	return MAPISTORE_SUCCESS;
denied:
	talloc_free(tmp);
	return MAPISTORE_ERR_DENIED;
nomem:
	talloc_free(tmp);
	return MAPISTORE_ERR_NO_MEMORY;
}
