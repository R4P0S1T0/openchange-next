/*
   CalDAV mapistore backend: recurring series and exceptions

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   RRULE/EXDATE/override VEVENTs ↔ Outlook's AppointmentRecurrencePattern
   ([MS-OXOCAL] 2.2.1.44). Every date and time in the blob is local time of
   the series' zone (DTSTART's), in minutes since 1601-01-01.
 */

#ifndef	__DAV_RECUR_H__
#define	__DAV_RECUR_H__

#include <stdbool.h>
#include <stdint.h>

#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "gen_ndr/property.h"
#include "dav_ical.h"

/* false when Outlook cannot hold the master's rule (or it has none) */
bool dav_recur_supported(const struct dav_icomp *master);

/* MAPISTORE_ERR_NOT_FOUND: no master or no RRULE; MAPISTORE_ERR_INVALID_DATA: unsupported rule.
   Overrides whose RECURRENCE-ID is not an occurrence are left out (logged). */
enum mapistore_error dav_recur_to_mapi(TALLOC_CTX *, const struct dav_ical *, struct AppointmentRecurrencePattern **);
/* The same, and *ovr (allocated on the pattern; NULL: not wanted): the override VEVENT of each ExceptionInfo, in its
   order. Outlook pairs each ExceptionInfo with an exception attachment in this order. */
enum mapistore_error dav_recur_exceptions(TALLOC_CTX *, const struct dav_ical *, struct AppointmentRecurrencePattern **,
					  struct dav_icomp ***ovr);

/* Patches the master's RRULE and EXDATE lines (left byte-for-byte alone when the
   blob says what they already say). tzid: the series' zone (NULL: UTC, or
   floating/DATE as DTSTART is). *starts: UTC FILETIME of each exception's
   original start (its RECURRENCE-ID), *n of them, allocated on mem.
   MAPISTORE_ERR_DENIED, object untouched: its current rule is one Outlook cannot show. */
enum mapistore_error dav_recur_from_mapi(TALLOC_CTX *, struct dav_ical *, const struct AppointmentRecurrencePattern *,
					 const char *tzid, int64_t **starts, size_t *n);

/* *start: UTC FILETIME of the series' first occurrence whose start - lead is after `after` (EXDATEs left out;
   shortcut: an override's moved start is not followed). false: none, or not a series it can walk. */
bool dav_recur_next(const struct dav_ical *, int64_t after, int64_t lead, int64_t *start);

#endif /* ! __DAV_RECUR_H__ */
