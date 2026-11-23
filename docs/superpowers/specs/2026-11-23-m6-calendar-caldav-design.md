# M6 slice 2 — Outlook appointments stored in SOGo over CalDAV (design)

Date: 2026-11-23. Status: draft, awaiting the maintainer's approval.

## Intent

Same intent and essence as slice 1
([contacts design](2026-11-17-m6-contacts-carddav-design.md)): Outlook's
calendar lives in SOGo, so the same appointments show in Outlook, SOGo webmail
and phones (SOGo ActiveSync). **SOGo is the hub and every client is equal;
Outlook is one more client, never the privileged one.** Nothing a client can
show is hidden from Outlook, and nothing any client wrote is dropped.

M6 calendar work is split into slices (maintainer, 2026-11-23):

- **slice 2 (this document): appointments** — the user's own calendars, read
  and write, including recurring series and their exceptions;
- slice 3: free/busy of colleagues when scheduling;
- slice 4: meeting requests (send, accept, decline).

Recurrence is in this slice, exceptions included (my call, 2026-11-23: the
maintainer did not say how much recurring meetings are used; a weekly series
created on a phone must look right in Outlook, or the essence fails).

## Goals

- **Every SOGo calendar of the user is an Outlook calendar folder**: `personal`
  is Outlook's default Calendar; each other calendar is an `IPF.Appointment`
  subfolder under it. Calendars created, renamed or deleted on either side
  follow, as address books do.
- Appointments: subject, location, start/end with time zone, all-day (single
  and multi-day), body, reminder, busy status (free/tentative/busy/away),
  private flag, categories.
- **Recurring series**: daily, weekly, monthly (by day and by "n-th weekday"),
  yearly, with end by count, by date or never; **exceptions** (one occurrence
  moved or edited) and **deleted occurrences**.
- Cached-mode Outlook receives everything through ICS and later changes from
  webmail/phone within ~1 min (same poll as contacts).
- Create, modify and delete in Outlook reach SOGo; the reverse reaches Outlook.
- Concurrent edits merged field by field without a conflict shown (slice 1
  rules).

## Non-goals (this slice)

- Free/busy (slice 3), sending/answering meeting requests (slice 4).
- Tasks (VTODO, Outlook Tasks folder) and journal entries.
- Calendars other users shared with this user.
- Outlook in online (non-cached) mode: its calendar view uses table
  restrictions the backend does not implement; the lab and target profile is
  cached mode.

## Anti-goals (failure even if it "works")

- Losing data another client wrote: unknown iCalendar properties, X-
  properties, VALARMs Outlook does not model, ATTENDEE/ORGANIZER of a meeting
  someone else organized, attachments by URI. **Writes patch the server's
  current iCalendar object; they never regenerate it.**
- An appointment at the wrong hour anywhere (time zone or DST mistake).
- A series that shows a different set of occurrences in Outlook than in
  webmail/phone.
- Breaking a meeting someone else organized: an Outlook edit of such an event
  must not drop its attendees or change its ORGANIZER/UID/SEQUENCE in a way
  that makes it a different meeting.
- Calendar content stored outside SOGo (only keyed field fingerprints, as in
  slice 1); a password anywhere but session memory.
- Mail or contacts broken because the calendar side fails.

## Constraints

- Everything from slice 1 still holds: C inside the existing `mapistore_dav.so`;
  standard CalDAV only (RFC 4791 + RFC 6578 sync-collection), nothing
  SOGo-specific and no SOGo configuration change; fixtures tests, no network;
  ASan/UBSan clean; all existing `check-*` targets and Rust tests green;
  development and acceptance on the lab VM (<lab-host>), never production.
- New dependency: **libical** (already probed in `configure.ac:674`, used by
  libexchange2ical). Required only with `--enable-mapistore-dav`.
- Configuration: new `mapistore:dav_calendar_url` (template, `%u` = MAPI
  username, e.g. `https://lab…/SOGo/dav/%u/Calendar/`). Unset → the calendar
  side is inert and the existing Calendar folder is left as it is, so contacts
  can be deployed without calendar (my call: separate switch for a separate
  rollout).

## Approaches considered (maintainer handed me the how, 2026-11-23)

1. **Extend the `dav` C backend** — chosen. libical parses and patches the
   iCalendar object; libexchange2ical's `ical2exchange_property_*` converters
   (including `RRULE_EXDATE_RDATE` → `RecurrencePattern`) give the iCal → MAPI
   direction; libmapi's NDR push/pull for `AppointmentRecurrencePattern`
   (`libmapi_private.h:81`) gives the Outlook recurrence blob. **libical only
   reads and computes** (time zones, recurrence expansion); writes go through a
   line-preserving iCalendar patcher in the style of `dav_vcard.c`, so lines
   this slice does not map keep their exact text (folding, parameter order,
   escaping). Reuses
   credentials, HTTP, sync-collection, polling, indexing, change numbers,
   reissue-on-conflict and the fingerprint store from slice 1. New code: the
   MAPI → iCal direction as a patch (libexchange2ical only renders a whole
   object, which the anti-goals forbid).
2. Expand every occurrence of a series as a separate Outlook item — rejected:
   the series cannot be edited in Outlook and occurrences look duplicated.
3. Series without exceptions now, exceptions later — rejected: an occurrence
   moved on a phone would be wrong in Outlook meanwhile.

## Design

### Folder binding and listing

- `list_contexts` also lists calendar collections (Depth 1 PROPFIND on the
  calendar home, keep `calendar` collections whose
  `supported-calendar-component-set` includes `VEVENT`): `personal` →
  `dav://calendar/personal/` with `MAPISTORE_CALENDAR_ROLE`, `main_folder`;
  others → `IPF.Appointment` subfolders with `parent_fid` = personal's fid
  (same fix as books, `dav_create_context`).
- Calendar folders need the same notification columns books needed
  (PidTagHierRev, PidTagFolderFlags, PidTagDeletedCountTotal) — shared code.
- Hierarchy writes: MKCALENDAR / PROPPATCH displayname / DELETE, as MKCOL for
  books. Deleting `personal` is refused.
- Item identity, change numbers, sync-collection, multiget
  (`calendar-multiget`), `get_deleted_fmids`, the 60 s poll in `davpoll.rs`,
  and the existing-folder replacement at provisioning work exactly as for
  contacts. SOGo down at provisioning → `MAPISTORE_ERR_CONN_REFUSED`.
  Appointments already in the native Calendar folder are lab test data (no
  production deployment exists): replaced without migration, as contacts
  were.

### One resource = one Outlook item

A CalDAV resource holds one UID: the master VEVENT plus zero or more override
VEVENTs (same UID, `RECURRENCE-ID`). It maps to **one** Outlook appointment;
overrides become exceptions inside it (exception info in
`PidLidAppointmentRecur` + exception attachments), never separate items.

### iCalendar ↔ MAPI mapping (minimum set)

| iCalendar (master VEVENT) | MAPI |
| --- | --- |
| SUMMARY, LOCATION, DESCRIPTION | PidTagSubject (+ normalized), PidLidLocation, PidTagBody |
| DTSTART/DTEND (or DURATION) with TZID | PidLidAppointmentStartWhole/EndWhole (UTC), PidTagStartDate/EndDate, PidLidAppointmentDuration, PidLidAppointmentTimeZoneDefinitionStartDisplay/EndDisplay (+ RecurrenceTimeZone for series), PidLidTimeZoneStruct/Description |
| DTSTART;VALUE=DATE | PidLidAppointmentSubType = 1, midnight-to-midnight local |
| TRANSP + X-MICROSOFT-CDO-BUSYSTATUS (when present) | PidLidBusyStatus (TRANSPARENT → free; else busy unless the X- says tentative/OOF) |
| CLASS PRIVATE/CONFIDENTIAL | PidTagSensitivity |
| CATEGORIES | PidNameKeywords |
| first VALARM ACTION=DISPLAY with relative TRIGGER before start | PidLidReminderSet, PidLidReminderDelta, PidLidReminderTime/SignalTime |
| RRULE, EXDATE, RDATE + override VEVENTs | PidLidRecurring, PidLidAppointmentRecur, PidLidRecurrenceType/Pattern, PidLidClipStart/ClipEnd, exception attachments |
| ORGANIZER, ATTENDEE | shown read-only: PidLidAppointmentStateFlags (meeting/received), recipients table, PidTagSentRepresenting*; **never rewritten by this slice** |
| UID | PidLidGlobalObjectId / CleanGlobalObjectId (derived, stable); kept, never changed; generated on create |
| SEQUENCE, DTSTAMP, LAST-MODIFIED | maintained per RFC 5545 on write (SEQUENCE bumped only when times/recurrence change) |

Everything else is preserved untouched on write (anti-goal 1). Named
properties resolve at context creation, as in slice 1.

### Time zones

- Reading: libical resolves TZID against the object's own VTIMEZONE (SOGo
  always sends one) to get UTC instants; the VTIMEZONE's rules are written
  into Outlook's time-zone definition blobs so Outlook shows the same wall
  clock and recurring series keep their local hour across DST.
- Writing: Outlook's definition carries a Windows zone name; map it to an IANA
  TZID through an embedded copy of CLDR's `windowsZones` table and emit that
  TZID with a VTIMEZONE built from Outlook's rules (phones and SOGo show the
  IANA name). Unknown name → TZID from the Windows key name, rules from
  Outlook's blob (still correct instants).
- Tests must cover America/Sao_Paulo (no DST today, DST historically), a
  zone with DST (Europe/Lisbon), a series that crosses a DST change, and UTC
  floating/`Z` times.

### Recurrence

- iCal → Outlook: RRULE → `RecurrencePattern` via the libexchange2ical
  converter (extended where it lacks cases: BYSETPOS/n-th weekday, UNTIL with
  TZID, COUNT); EXDATE → deleted instance dates; override VEVENTs → modified
  instances with their changed fields (subject, location, times, body, busy
  status, reminder) as exception info and exception attachments.
- Outlook → iCal: the recurrence blob → RRULE (+ EXDATE for deleted
  instances); each modified instance → an override VEVENT patched in place
  (created when new, removed when the exception is removed).
- **A rule Outlook cannot represent** (e.g. RRULE with BYHOUR, several RRULEs,
  RDATE lists, FREQ=SECONDLY…): the item is shown in Outlook as a plain
  appointment on its first occurrence with a neutral line at the top of the
  body (`[série não suportada pelo Outlook: <RRULE>]`), and Outlook edits to
  its non-time fields are written back; its times/recurrence are not
  writable from Outlook (refused with the MAPI access error). (My call: honest
  display beats a wrong series; the series stays correct in SOGo/phones.) The
  line is only in the Outlook view, never stored in SOGo: on write, a first
  body line that begins with that prefix is stripped before the body is
  compared or patched. Start/end values Outlook resends unchanged with a body
  edit are ignored; only a real change of times or recurrence is refused.

### Writing and conflicts

- Create: render a minimal VCALENDAR (VEVENT + VTIMEZONE), PUT
  `If-None-Match: *` to `<collection>/<uuid>.ics`.
- Modify / delete / delete-after-remote-edit / edit-after-remote-delete:
  exactly slice 1 (`If-Match`, keep-on-412, reissue with a new MID, recreate
  on 404).
- **Field merge** with the slice 1 fingerprint store. Fields: every row of the
  mapping table except ORGANIZER/ATTENDEE (read-only). The recurrence rule
  (RRULE+EXDATE+RDATE) is one field; **each override (by RECURRENCE-ID) is one
  field**; start+end+time zone of the master are one field (moving an
  appointment is one decision, never half-merged). Most recent edit wins on a
  true conflict; the losing value goes into DESCRIPTION as the slice 1 NOTE
  line (`[AAAA-MM-DD conflito] <campo>: <valor>`).
- **Rule vs. occurrences** (my call, from slice 1's "most recent wins"): Outlook
  drops a series' exceptions when its pattern changes. So a rule change on one
  side and an override change on the other are **one conflict**: the most
  recent wins. If the rule wins, the overrides that no longer match an
  occurrence of the new rule are dropped and each changed field is written
  into DESCRIPTION as a conflict line. If the override wins, the rule change
  loses and goes into DESCRIPTION. Overrides that still match a valid
  RECURRENCE-ID of the new rule are kept. A rule change with no override
  change on the other side is the same as in Outlook: overrides that no longer
  match are dropped.
- **Reminders:** Outlook dismissing or snoozing a reminder does not write to
  SOGo (it would bump the event on every client for a local action; my call).
  Changing the reminder time in the appointment form does write.
- **Who the user is** (my call): an ORGANIZER whose `mailto:` address matches
  the MAPI username (which is the user's e-mail address in this system), or an
  address in the user's CalDAV `calendar-user-address-set` (RFC 6638 property;
  read once per session, ignored if missing), is the user. An event with no
  ORGANIZER is the user's own.
- **Meetings someone else organized** (event has ORGANIZER ≠ the user): Outlook
  edits are written only for the user's own fields (reminder, categories, busy
  status, private flag, body); time/location/subject changes are refused, as a
  real attendee cannot change the organizer's meeting. Meetings the user
  organized behave like plain appointments, attendees preserved but not
  notified (notifications are slice 4).

### Failure behavior

As slice 1: SOGo unreachable → calendar folders error cleanly, mail and
contacts keep working, logon never fails because of dav.

## Tests

- Fixtures (`make check-dav-backend` / new calendar cases): iCal parse → MAPI
  for single, all-day multi-day, each recurrence kind, EXDATE, override,
  unsupported rule; MAPI → patch keeps unknown properties, VALARMs and
  attendees byte-for-byte; time zones as listed above; the recurrence blob
  round trip (blob → RRULE → blob equal); merge table with recurrence and
  override fields; SOGo-shaped calendar-multiget and sync-collection fixtures.
- Lab acceptance, Outlook on the terminal server, cached mode:
  1. existing SOGo events and every calendar appear in Outlook at the right
     hour; a calendar created on either side appears on the other;
  2. Outlook create/edit/delete (single, all-day, series) → webmail and phone;
  3. webmail/phone create/edit/delete → Outlook within ~1 min;
  4. weekly series created on the phone; move one occurrence and delete
     another in webmail → Outlook shows the same occurrences; do the same in
     Outlook → webmail and phone match;
  5. an event with a phone-only alarm and an X- property survives an Outlook
     edit; an invite received in webmail shows in Outlook with its attendees
     and keeps them after an Outlook reminder change;
  6. offline conflicts: Outlook moves the event while webmail renames it →
     both kept; both move it → the later move wins and the other time is in
     the description; delete offline + edit in webmail → event survives;
  7. SOGo stopped → mail and contacts keep working, Calendar errors cleanly.

## Known risk

No mapistore backend implements `open_embedded_message` today (only the
default stub), and the dav attachment code handles only the contact photo.
Exception attachments need embedded messages through emsmdb, so that path is
new and untested; plan it as its own task with lab verification early.

## Left to the builder

- File split (e.g. `dav_ical.c` next to `dav_vcard.c`), struct layout, how the
  shared calendar/contacts folder code is factored.
- Which libexchange2ical converters are reused as-is vs. copied and fixed
  (do not change `exchange2ical` tool behavior).
- Exact MAPI error codes for the refused writes.
- The exception-attachment details Outlook needs (verify against
  [MS-OXOCAL] and the lab Outlook).
