/*
   CalDAV mapistore backend: iCalendar appointment <-> merge fields <-> MAPI appointment

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
 */

#ifndef	__DAV_CAL_H__
#define	__DAV_CAL_H__

#include "mapiproxy/libmapistore/mapistore.h"
#include "dav_ical.h"
#include "dav_map.h"

/* The unit of the field-level merge of an appointment; fingerprint ids are 0x100 + the field. */
enum dav_cfield {
	DAV_C_SUMMARY, DAV_C_LOCATION, DAV_C_DESCRIPTION,
	DAV_C_WHEN,	/* DTSTART+DTEND/DURATION+TZID: "<UTC start>/<UTC end>/<tzid>/<time>"; all-day: "<date>/<end date>//date" */
	DAV_C_BUSY,	/* "0".."4" as PidLidBusyStatus */
	DAV_C_CLASS,	/* PRIVATE, CONFIDENTIAL or NULL */
	DAV_C_CATEGORIES, /* the (escaped) items, "," joined */
	DAV_C_ALARM,	/* minutes before start of the first display alarm, or NULL */
	DAV_C_RULE,	/* RRULE, EXDATE and RDATE lines, one "NAME[;params]:value" per line, "\n" joined */
	/* a task's (VTODO) only; NULL on an event */
	DAV_C_DUE,	/* "YYYYMMDD" of DUE */
	DAV_C_START,	/* "YYYYMMDD" of DTSTART */
	DAV_C_STATUS,	/* "<STATUS>/<percent>/<YYYYMMDD of COMPLETED, or empty>" */
	DAV_C_PRIORITY,	/* "high" (PRIORITY 1-4), "low" (6-9), NULL: normal */
	DAV_C_REMIND,	/* the display alarm's time, "YYYYMMDDTHHMMSSZ" */
	DAV_C_COUNT
};
#define DAV_C_FP_ID(f) (0x100 + (unsigned)(f))

/* Full property tags (mapped id << 16 | type) of the named properties used. */
struct dav_cal_tags {
	uint32_t	start_whole, end_whole, duration, sub_type, recur, state_flags;
	uint32_t	recurring, recurrence_type, recurrence_pattern, clip_start, clip_end;
	uint32_t	tz_struct, tz_description, tz_start_display, tz_end_display, tz_recur;
	uint32_t	busy_status, location, reminder_set, reminder_delta, reminder_time, reminder_signal_time;
	uint32_t	common_start, common_end;
	uint32_t	keywords, global_object_id, clean_global_object_id, sequence;
	uint32_t	exception_replace_time, response_status;
	uint32_t	f_invited, appointment_color, auxiliary_flags, not_allow_propose;
	/* tasks ([MS-OXOTASK]) */
	uint32_t	task_status, percent_complete, task_start, task_due, task_date_completed, task_complete;
	uint32_t	task_recurring, task_ownership, task_state, task_acceptance, task_mode;
};

enum mapistore_error dav_cal_tags_resolve(struct namedprops_context *, struct dav_cal_tags *);

/* Normalized value of a field of the VEVENT (NULL when absent). ic: the object, for its VTIMEZONEs. */
char *dav_cfield_get(TALLOC_CTX *, const struct dav_ical *ic, const struct dav_icomp *vevent, enum dav_cfield);
/* Patches only what differs: a value equal to the current one touches nothing. NULL removes.
   A WHEN with a zone needs that zone's VTIMEZONE in the object (the caller adds it). */
void dav_cfield_set(struct dav_ical *, struct dav_icomp *vevent, enum dav_cfield, const char *value);

/* user_addrs: NULL-terminated addresses that are the user (username first); NULL: none.
   An unsupported series shows as a plain appointment at its first occurrence. */
enum mapistore_error dav_cal_get_prop(TALLOC_CTX *, const struct dav_ical *, const struct dav_cal_tags *,
				      const char *const *user_addrs, enum MAPITAGS, void **value);
/* The same for the embedded message of an exception ([MS-OXOCAL] 2.2.10.1): its override VEVENT's properties. */
enum mapistore_error dav_cal_get_exception_prop(TALLOC_CTX *, const struct dav_ical *, const struct dav_icomp *ovr,
						const struct dav_cal_tags *, const char *const *user_addrs, enum MAPITAGS,
						void **value);

/* Outlook's properties as field values. base (may be NULL): the stored object, for what Outlook did not send. */
void dav_cal_props_to_fields(TALLOC_CTX *, struct SRow *, const struct dav_cal_tags *, const struct dav_ical *base,
			     char *values[DAV_C_COUNT], bool present[DAV_C_COUNT]);

/* The same for a task (base: its stored VTODO, may be NULL). */
void dav_task_props_to_fields(TALLOC_CTX *, struct SRow *, const struct dav_cal_tags *, const struct dav_ical *base,
			      char *values[DAV_C_COUNT], bool present[DAV_C_COUNT]);

/* "BEGIN:VTIMEZONE..END:VTIMEZONE\r\n" of the zone Outlook sent (*tzid its TZID); NULL when it sent none. */
char *dav_cal_vtimezone(TALLOC_CTX *, struct SRow *, const struct dav_cal_tags *, const char **tzid);
/* A series Outlook cannot show, or cannot expand (its times and rule are not Outlook's to change). */
bool dav_cal_unsupported(const struct dav_ical *);

struct dav_cal_attendee {
	char		*name, *email;
	uint32_t	type;	/* MAPI_TO (required), MAPI_CC (optional) */
	uint32_t	track;	/* PidTagRecipientTrackStatus from PARTSTAT: 0 none, 2 tentative, 3 accepted, 4 declined */
};
/* The ATTENDEE lines of the master, in order. */
struct dav_cal_attendee *dav_cal_attendees(TALLOC_CTX *, const struct dav_ical *, size_t *n);

/* An exception as Outlook's write has it: an entry of dav_cal_merge's list. */
struct dav_cal_override {
	int64_t	rid;			/* UTC FILETIME of the occurrence's original start: its RECURRENCE-ID */
	bool	removed;		/* no longer an exception in Outlook's pattern */
	char	*values[DAV_C_COUNT];	/* what its embedded message set (present), as dav_cal_props_to_fields gives them */
	bool	present[DAV_C_COUNT];
};

/* UID <-> PidLidGlobalObjectId ([MS-OXOCAL] 2.2.1.27, vCal-Uid: [MS-OXCICAL] 2.1.3.1.1.20.26) */
struct Binary_r *dav_cal_goid(TALLOC_CTX *, const char *uid);
char *dav_cal_uid(TALLOC_CTX *, const struct Binary_r *goid);

/* The user's answer to someone else's meeting (PidLidResponseStatus 2 tentative, 3 accepted, 4 declined) as the
   PARTSTAT of the user's ATTENDEE lines, master and overrides; false: not changed (not an attendee, other values). */
bool dav_cal_set_response(TALLOC_CTX *, struct dav_ical *, const char *const *user_addrs, uint32_t response);

/* Outlook's dismiss of the series' (or event's) reminder: ACKNOWLEDGED (RFC 9074) on its display alarm, so the
   reminder is not shown again; a series' next one comes after it. false: no reminder. */
bool dav_cal_acknowledge(struct dav_ical *, time_t now);

/* Outlook's attendee list of the user's own meeting (no ORGANIZER, or the user) as the master's ATTENDEE lines, the
   user its ORGANIZER; SOGo then invites them and records their answers. An attendee already there keeps its PARTSTAT,
   a new one needs action; an empty list makes it an appointment again. false: someone else's meeting, or nothing
   changed. shortcut: overrides keep their own attendees; upgrade when Outlook sends an update of one occurrence. */
bool dav_cal_set_attendees(TALLOC_CTX *, struct dav_ical *, const struct dav_cal_attendee *, size_t n,
			   const char *user, const char *user_name, const char *const *user_addrs);

/* The master has an ORGANIZER that is not the user. */
bool dav_cal_organized_by_other(const struct dav_ical *, const char *const *user_addrs);

/* mailto: optional, case-insensitive; NULL or empty (no ORGANIZER) is the user's own. */
bool dav_cal_is_user(const char *mailto, const char *username, const char *const *user_addrs);

#endif /* ! __DAV_CAL_H__ */
