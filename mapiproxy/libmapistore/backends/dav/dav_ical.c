/*
   CalDAV mapistore backend: iCalendar line model

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   A component keeps its properties and its sub-components in file order
   (a child records how many of the parent's lines precede it), so a render of
   an untouched object is the input, byte for byte. Blank lines are dropped.
 */

#include <stdint.h>
#include <string.h>
#include <strings.h>

#include "dav_ical.h"

#define MAX_DEPTH 16

static struct dav_icomp *comp_new(TALLOC_CTX *mem, const char *name, size_t n)
{
	struct dav_icomp *c = talloc_zero(mem, struct dav_icomp);
	size_t i;

	if (!c) return NULL;
	c->name = talloc_strndup(c, name, n);
	if (!c->name) { talloc_free(c); return NULL; }
	for (i = 0; i < n; i++) if (c->name[i] >= 'a' && c->name[i] <= 'z') c->name[i] -= 32;
	return c;
}

static struct dav_icomp *attach(struct dav_icomp *parent, const char *name, size_t n)
{
	struct dav_icomp *c = comp_new(parent, name, n), **a;

	if (!c) return NULL;
	a = talloc_realloc(parent, parent->children, struct dav_icomp *, parent->nchildren + 1);
	if (!a) { talloc_free(c); return NULL; }
	parent->children = a;
	a[parent->nchildren++] = c;
	c->at = parent->nlines;
	return c;
}

/* One unfolded logical line (u) with its physical text (raw); false = malformed. */
static bool take_line(struct dav_ical *ic, struct dav_icomp **st, int *depth, bool *ended, const char *u, size_t n, const char *raw, size_t rawlen)
{
	struct dav_icomp *top = *depth ? st[*depth - 1] : NULL, *c;
	struct dav_line *l;

	if (n == 0) return true;
	if (*ended) return false;
	if (n >= 6 && strncasecmp(u, "BEGIN:", 6) == 0) {
		if (*depth >= MAX_DEPTH) return false;
		if (!top) {
			if (n != 15 || strncasecmp(u + 6, "VCALENDAR", 9) != 0) return false;
			c = ic->root = comp_new(ic, u + 6, n - 6);
		} else {
			c = attach(top, u + 6, n - 6);
		}
		if (!c) return false;
		c->raw_begin = talloc_strndup(c, raw, rawlen);
		st[(*depth)++] = c;
		return c->raw_begin != NULL;
	}
	if (!top) return false;
	if (n >= 4 && strncasecmp(u, "END:", 4) == 0) {
		if (strlen(top->name) != n - 4 || strncasecmp(u + 4, top->name, n - 4) != 0) return false;
		top->raw_end = talloc_strndup(top, raw, rawlen);
		if (!top->raw_end) return false;
		if (--*depth == 0) *ended = true;
		return true;
	}
	l = talloc_realloc(top, top->lines, struct dav_line, top->nlines + 1);
	if (!l) return false;
	top->lines = l;
	dav_line_parse(top, &l[top->nlines++], u, n, raw, rawlen);
	return true;
}

struct dav_ical *dav_ical_parse(TALLOC_CTX *mem, const char *text, size_t len)
{
	struct dav_ical *ic = talloc_zero(mem, struct dav_ical);
	struct dav_icomp *st[MAX_DEPTH];
	const char *p = text, *end = text + len;
	char *un = talloc_array(ic, char, len + 1), *rw = talloc_array(ic, char, 2 * len + 2);
	int depth = 0;
	bool ended = false, ok = ic && un && rw;

	while (ok && p < end) {
		size_t n = 0, rn = 0;
		bool first = true;

		/* a logical line: the physical line plus every following one that starts with space/tab */
		while (p < end && (first || *p == ' ' || *p == '\t')) {
			const char *e = p;
			while (e < end && *e != '\n' && *e != '\r') e++;
			if (!first) { memcpy(rw + rn, "\r\n", 2); rn += 2; }
			memcpy(rw + rn, p, e - p); rn += e - p;
			memcpy(un + n, p + (first ? 0 : 1), e - p - (first ? 0 : 1)); n += e - p - (first ? 0 : 1);
			p = e;
			if (p < end && *p == '\r') p++;
			if (p < end && *p == '\n') p++;
			first = false;
		}
		un[n] = rw[rn] = '\0';
		ok = take_line(ic, st, &depth, &ended, un, n, rw, rn);
	}
	if (!ok || !ended) {
		talloc_free(ic);
		return NULL;
	}
	talloc_free(un);
	talloc_free(rw);
	return ic;
}

static char *render_comp(TALLOC_CTX *mem, char *out, const struct dav_icomp *c)
{
	size_t i, k = 0;

	out = out ? (c->raw_begin ? talloc_asprintf_append_buffer(out, "%s\r\n", c->raw_begin)
				  : talloc_asprintf_append_buffer(out, "BEGIN:%s\r\n", c->name)) : NULL;
	for (i = 0; out && i < c->nlines; i++) {
		while (out && k < c->nchildren && c->children[k]->at <= i) out = render_comp(mem, out, c->children[k++]);
		if (out) out = dav_line_render(mem, out, &c->lines[i]);
	}
	while (out && k < c->nchildren) out = render_comp(mem, out, c->children[k++]);
	return out ? (c->raw_end ? talloc_asprintf_append_buffer(out, "%s\r\n", c->raw_end)
				 : talloc_asprintf_append_buffer(out, "END:%s\r\n", c->name)) : NULL;
}

char *dav_ical_render(TALLOC_CTX *mem, const struct dav_ical *ic)
{
	return render_comp(mem, talloc_strdup(mem, ""), ic->root);
}

struct dav_icomp *dav_ical_child(const struct dav_icomp *c, const char *name, unsigned index)
{
	size_t i;

	for (i = 0; i < c->nchildren; i++)
		if (strcasecmp(c->children[i]->name, name) == 0 && index-- == 0) return c->children[i];
	return NULL;
}

struct dav_icomp *dav_ical_master(const struct dav_ical *ic)
{
	size_t i;

	for (i = 0; i < ic->root->nchildren; i++) {
		struct dav_icomp *c = ic->root->children[i];
		if ((strcmp(c->name, "VEVENT") == 0 || strcmp(c->name, "VTODO") == 0) && !dav_icomp_find(c, "RECURRENCE-ID", 0)) return c;
	}
	return NULL;
}

bool dav_ical_is_task(const struct dav_ical *ic)
{
	const struct dav_icomp *m = ic ? dav_ical_master(ic) : NULL;

	return m && strcmp(m->name, "VTODO") == 0;
}

struct dav_icomp **dav_ical_overrides(TALLOC_CTX *mem, const struct dav_ical *ic, size_t *n)
{
	struct dav_icomp **out = NULL;
	size_t i;

	*n = 0;
	for (i = 0; i < ic->root->nchildren; i++) {
		struct dav_icomp *c = ic->root->children[i];
		if (strcmp(c->name, "VEVENT") != 0 || !dav_icomp_find(c, "RECURRENCE-ID", 0)) continue;
		out = talloc_realloc(mem, out, struct dav_icomp *, *n + 1);
		if (!out) { *n = 0; return NULL; }
		out[(*n)++] = c;
	}
	return out;
}

struct dav_line *dav_icomp_find(const struct dav_icomp *c, const char *name, unsigned index)
{
	size_t i;

	for (i = 0; i < c->nlines; i++)
		if (strcasecmp(c->lines[i].name, name) == 0 && index-- == 0) return &c->lines[i];
	return NULL;
}

void dav_icomp_set(struct dav_icomp *c, const char *name, unsigned index, const char *value, const char *const *params)
{
	struct dav_line *l = dav_icomp_find(c, name, index), *a;
	char *v, **np = NULL;
	size_t i, n = 0;

	if (!l) {
		a = talloc_realloc(c, c->lines, struct dav_line, c->nlines + 1);
		if (!a) return;
		c->lines = a;
		for (i = 0; i < c->nchildren; i++) /* sub-components stay after the properties */
			if (c->children[i]->at >= c->nlines && c->children[i]->at != SIZE_MAX) c->children[i]->at = c->nlines + 1;
		l = &a[c->nlines++];
		memset(l, 0, sizeof(*l));
		l->name = talloc_strdup(c, name);
	}
	/* copied before the old ones go: value and params may be the line's own */
	v = talloc_strdup(c, value);
	if (params) {
		for (n = 0; params[n]; n++);
		np = talloc_array(c, char *, n ? n : 1);
		for (i = 0; np && i < n; i++) np[i] = talloc_strdup(np, params[i]);
	}
	talloc_free(l->value);
	l->value = v;
	if (params) {
		talloc_free(l->params);
		l->params = np;
		l->nparams = np ? n : 0;
	}
	l->touched = true;
}

void dav_icomp_remove(struct dav_icomp *c, const char *name, unsigned index)
{
	struct dav_line *l = dav_icomp_find(c, name, index);
	size_t i, at;

	if (!l) return;
	at = l - c->lines;
	talloc_free(l->group); talloc_free(l->name); talloc_free(l->params);
	talloc_free(l->value); talloc_free(l->raw);
	memmove(l, l + 1, (c->nlines - at - 1) * sizeof(*l));
	c->nlines--;
	for (i = 0; i < c->nchildren; i++)
		if (c->children[i]->at > at && c->children[i]->at < SIZE_MAX) c->children[i]->at--;
}

struct dav_icomp *dav_icomp_add_child(struct dav_icomp *c, const char *name)
{
	struct dav_icomp *n = attach(c, name, strlen(name));

	if (n) n->at = SIZE_MAX; /* at the end */
	return n;
}

bool dav_icomp_remove_child(struct dav_icomp *c, struct dav_icomp *child)
{
	size_t i;

	for (i = 0; i < c->nchildren; i++) {
		if (c->children[i] != child) continue;
		memmove(&c->children[i], &c->children[i + 1], (c->nchildren - i - 1) * sizeof(*c->children));
		c->nchildren--;
		talloc_free(child);
		return true;
	}
	return false;
}
