/*
   CalDAV mapistore backend: time zones between iCalendar and Outlook

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   libical computes instants; it never writes stored text. A TZID resolves
   against the object's own VTIMEZONE first.
 */

#ifndef	__DAV_TZ_H__
#define	__DAV_TZ_H__

#include <stdbool.h>
#include <stdint.h>

#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "gen_ndr/property.h"
#include "dav_ical.h"

/* CLDR windowsZones (generated dav_tzmap.c), NULL-terminated */
struct dav_tzmap { const char *windows, *iana; };
extern const struct dav_tzmap dav_tzmap_win2iana[], dav_tzmap_iana2win[];

/* territory "001" entry / any territory; NULL if unknown */
const char *dav_tz_iana(const char *windows_name);
const char *dav_tz_windows(const char *iana);

/* One TZRule per year range of the VTIMEZONE's transitions; the rule in effect
   today carries TZRULE_FLAG_EFFECTIVE_TZREG (callers building the Recur variant
   add TZRULE_FLAG_RECUR_CURRENT_TZREG to it). *ts is that rule. Key name =
   dav_tz_windows(TZID) or the TZID. */
enum mapistore_error dav_tz_from_vtimezone(TALLOC_CTX *, const struct dav_icomp *vtimezone,
					   struct TimeZoneDefinition **def, struct TimeZoneStruct **ts);
/* "BEGIN:VTIMEZONE..END:VTIMEZONE\r\n"; *tzid = dav_tz_iana(key) or the key */
char *dav_tz_to_vtimezone(TALLOC_CTX *, const struct TimeZoneDefinition *, const char **tzid);

/* FILETIME of a DTSTART-like line (0 if unparsable). DATE values: midnight of
   the event's zone (the object's first VTIMEZONE, else the server's local zone);
   floating times: the server's local zone. */
int64_t dav_tz_utc(const struct dav_ical *, const struct dav_line *dt_line);
/* The value text for the instant: tzid → its local time; NULL → "...Z" (date_only:
   the event's zone as in dav_tz_utc). */
char *dav_tz_local(TALLOC_CTX *, const struct dav_ical *, const char *tzid, int64_t filetime, bool date_only);
/* The instant of wall-clock time wall (a FILETIME read as if UTC) in zone tzid; NULL or "": the server's zone. */
int64_t dav_tz_wall_utc(const struct dav_ical *, const char *tzid, int64_t wall);

#endif /* ! __DAV_TZ_H__ */
