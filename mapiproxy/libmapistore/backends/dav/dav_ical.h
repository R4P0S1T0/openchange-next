/*
   CalDAV mapistore backend: iCalendar line model

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   Same contract as the vCard model: untouched lines (and BEGIN/END lines) are
   rendered byte-for-byte as received; only lines set here are re-rendered.
 */

#ifndef	__DAV_ICAL_H__
#define	__DAV_ICAL_H__

#include "dav_vcard.h"

struct dav_icomp {
	char			*name;		/* "VEVENT", upper-cased */
	struct dav_line		*lines;		/* properties, without BEGIN/END and sub-components */
	size_t			nlines;
	struct dav_icomp	**children;
	size_t			nchildren;
	char			*raw_begin, *raw_end;	/* original BEGIN/END text; NULL = synthesized */
	size_t			at;		/* in the parent: number of its lines that come before this child (>= nlines: after all) */
};

struct dav_ical {
	struct dav_icomp *root;	/* VCALENDAR */
};

/* NULL on malformed nesting, text outside VCALENDAR, or a missing END. Free with talloc_free. */
struct dav_ical *dav_ical_parse(TALLOC_CTX *, const char *text, size_t len);
char *dav_ical_render(TALLOC_CTX *, const struct dav_ical *);

/* the VEVENT (or VTODO) without RECURRENCE-ID, or NULL */
struct dav_icomp *dav_ical_master(const struct dav_ical *);
/* the master is a VTODO: a task (dav://tasks/), not an event */
bool dav_ical_is_task(const struct dav_ical *);
/* VEVENTs with RECURRENCE-ID, in file order; *n may be 0 (then NULL) */
struct dav_icomp **dav_ical_overrides(TALLOC_CTX *, const struct dav_ical *, size_t *n);
struct dav_icomp *dav_ical_child(const struct dav_icomp *, const char *name, unsigned index);

struct dav_line *dav_icomp_find(const struct dav_icomp *, const char *name, unsigned index);
/* params: NULL-terminated array, or NULL to keep the line's current ones. Absent line: appended at the end. */
void dav_icomp_set(struct dav_icomp *, const char *name, unsigned index, const char *value, const char *const *params);
void dav_icomp_remove(struct dav_icomp *, const char *name, unsigned index);
struct dav_icomp *dav_icomp_add_child(struct dav_icomp *, const char *name);
bool dav_icomp_remove_child(struct dav_icomp *, struct dav_icomp *child);

#endif /* ! __DAV_ICAL_H__ */
