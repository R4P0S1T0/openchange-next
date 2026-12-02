# M6 slice 2 — Appointments in SOGo over CalDAV Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every SOGo calendar of the user is an Outlook calendar folder: appointments, all-day events, recurring series with exceptions, read and write, synced both ways in cached mode, merged field by field with no privileged client and nothing lost.

**Architecture:** The existing `mapistore_dav.so` gains a second kind of collection. A nested iCalendar line model (same verbatim-preserving idea as `dav_vcard.c`) is what gets stored and patched; libical only reads and computes (time zones, recurrence expansion). New units convert time zones (VTIMEZONE ↔ Outlook TZ blobs, Windows ↔ IANA names), recurrence (RRULE/EXDATE/overrides ↔ `AppointmentRecurrencePattern`) and the field mapping. Folders, ICS, poll, credentials, fingerprints, reissue-on-conflict are the slice 1 code, generalized by a `kind` on the context.

**Tech Stack:** C (talloc), libcurl, expat, libical (read/compute only), libmapi NDR (`property.idl`: `AppointmentRecurrencePattern`, `TimeZoneStruct`, `TimeZoneDefinition`, `GlobalObjectId`), Python 3 (fake DAV server), CLDR `windowsZones.xml` (generated table).

**Spec:** `docs/superpowers/specs/2026-11-23-m6-calendar-caldav-design.md` (approved 2026-11-23). Slice 1 spec and plan (`2026-11-17-m6-contacts-carddav*`) describe the machinery reused here. Read the spec first; this plan does not repeat its reasoning.

## Global Constraints

- SOGo is the hub; every client is equal. Nothing any client wrote is dropped: untouched iCalendar lines are rendered byte-for-byte as received (folding, parameter order, escaping); writes patch, never regenerate.
- Losing value of a true conflict → one DESCRIPTION line `[AAAA-MM-DD conflito] <campo>: <valor>` (slice 1 format, local server date). Labels: `título`, `local`, `descrição`, `horário`, `disponibilidade`, `particular`, `categorias`, `lembrete`, `recorrência`, `ocorrência <AAAA-MM-DD>`.
- Unsupported series body line, Outlook view only: `[série não suportada pelo Outlook: <RRULE text>]` + CRLF at the top of PidTagBody.
- Config (smb.conf `mapistore`): new `dav_calendar_url` (template, `%u`, calendar home, e.g. `https://lab.example.invalid/SOGo/dav/%u/Calendar/`). Unset → calendar side inert, Calendar folder untouched; contacts unaffected.
- Standard CalDAV only (RFC 4791, RFC 6578, RFC 6638 `calendar-user-address-set` read-only); no SOGo configuration change.
- libical joins the `--enable-mapistore-dav` dependency check (enabled without it → `AC_MSG_ERROR`); default build still needs none of them.
- Tests: no network; `make check-dav-backend` passes plain and with `CC='gcc -fsanitize=address,undefined -fno-omit-frame-pointer'`; `make all`, the 17 `check-*` targets in `doc/CONTINUITY.md`, `check-imap-backend`, `check-oc-emsmdb`, `check-emsmdb`, `check-mapistore-changes`, Rust suite (`cargo test` with/without `c-backend`, fmt, Clippy `-D warnings`) stay green.
- Never production (<prod-mail-host>). Lab <lab-host>, `/root/*.so.<tag>` backups before each deploy; `.build/labcheck.sh`.
- Branch `m6-calendar` (worktree `.build/worktrees/m6`); commits `feat(mapistore-dav): …`; push/merge only after asking the maintainer.
- Preserve `.build/worktrees/*`, `.superpowers/sdd/`, `.build/sql-lab-*`; no `git clean -X`.

## Review Focus

1. **DST and zone edges** — an appointment at 09:00 America/Sao_Paulo stays 09:00 in Outlook; a weekly Europe/Lisbon series keeps 09:00 local across the March/October change; an all-day event never shifts a day in either direction. Tests in Task 2 and Task 3.
2. **Invite from someone else** (ORGANIZER ≠ user, many ATTENDEE lines with PARTSTAT/RSVP params) — after an Outlook reminder change, the stored object differs only in the VALARM line(s) and DTSTAMP/LAST-MODIFIED. Test in Task 7.
3. **Outlook reminder dismiss** — dismissing (ReminderSet → false after the reminder fired, or a new ReminderSignalTime) writes nothing to SOGo; turning the reminder off before it fires removes the display VALARM. Test in Task 7.
4. **Override whose RECURRENCE-ID is not an occurrence** (stale after a rule change made elsewhere) — reading never fails: it is not shown as an exception, stays in SOGo untouched, and is logged at level 3. Test in Task 3.
5. **Huge series** (FREQ=DAILY, no end, started 2010) — reading builds the blob without expanding unboundedly (pattern blob needs only rule + exception dates); expansion is bounded to override/EXDATE matching. Test in Task 3.

---

## File structure

`mapiproxy/libmapistore/backends/dav/`:

| File | Responsibility |
| --- | --- |
| `dav_ical.{c,h}` (new) | iCalendar component tree of `struct dav_line` (reused from `dav_vcard.h`): parse, render verbatim, find/set/add/remove lines and child components |
| `dav_tz.{c,h}` (new) | VTIMEZONE ↔ `TimeZoneStruct`/`TimeZoneDefinition`; Windows ↔ IANA names; local ↔ UTC via libical |
| `dav_tzmap.c` (new, generated) | CLDR windowsZones table; generator `script/gen_dav_tzmap.py` |
| `dav_recur.{c,h}` (new) | RRULE/EXDATE/overrides ↔ `AppointmentRecurrencePattern`; supported-rule check |
| `dav_cal.{c,h}` (new) | calendar fields enum, iCal ↔ fields ↔ MAPI appointment properties, GlobalObjectId, organizer identity |
| `dav_merge.c` | field decision split out for reuse; calendar merge incl. rule-vs-override rule |
| `dav_http.c`, `dav_folder.c`, `dav_message.c`, `mapistore_dav.c` | `kind`-aware listing, multiget, MKCALENDAR, contexts, ICS, poll, save/delete, exception attachments |

Tests: `testsuite/modernization/dav_backend_smoke.c` (+ calendar cases), `testsuite/modernization/carddav_fake.py` (gains a CalDAV mode; file name kept so the Makefile rule stays), `testsuite/modernization/fixtures/dav/cal/*.ics` (anonymized SOGo/phone-shaped objects).

---

### Task 0: Build wiring and the calendar kind

**Files:** Modify `configure.ac` (dav block: require libical), `config.mk.in`/`Makefile:822-868` (`DAV_CFLAGS/LIBS` += `ICAL_*`, new `.po` objects), `mapistore_dav.c`, `dav_backend.h`, `.github/workflows/modernization.yml` (`libical-dev`)

**Interfaces:**
- Produces:
  - `struct dav_settings` + `char *cal_template;` (from `mapistore:dav_calendar_url`).
  - `enum dav_kind { DAV_KIND_CONTACTS, DAV_KIND_CALENDAR };` `struct dav_context` + `enum dav_kind kind;`; `struct dav_item` + `struct dav_ical *ical;` (exactly one of `card`/`ical` set, by kind).
  - `#define DAV_CALENDAR_URI DAV_NAMESPACE "calendar/"`.
- [ ] **Step 1: Failing tests:** `test_settings_calendar_url` (set → template kept; unset → `cal_template == NULL` and `list_contexts` output equals slice 1's exactly).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS; `./configure` default (no dav) still builds `make all`. **Step 5:** Commit `feat(mapistore-dav): calendar settings and build wiring`.

### Task 1: iCalendar line model

**Files:** Create `dav_ical.{c,h}`; Modify `dav_vcard.c` only to export its content-line parser for reuse (no behavior change).

**Interfaces:**
- Produces:
  - `struct dav_icomp { char *name; struct dav_line *lines; size_t nlines; struct dav_icomp **children; size_t nchildren; char *raw_begin, *raw_end; };` `struct dav_ical { struct dav_icomp *root; /* VCALENDAR */ };`
  - `struct dav_ical *dav_ical_parse(TALLOC_CTX *, const char *text, size_t len)` (NULL on malformed nesting); `char *dav_ical_render(TALLOC_CTX *, const struct dav_ical *)`.
  - `struct dav_icomp *dav_ical_master(const struct dav_ical *)` (VEVENT without RECURRENCE-ID); `struct dav_icomp **dav_ical_overrides(TALLOC_CTX *, const struct dav_ical *, size_t *n)`; `struct dav_icomp *dav_ical_child(const struct dav_icomp *, const char *name, unsigned index)`.
  - Line ops on a component mirror the vCard ones: `dav_icomp_find(comp, name, index)`, `dav_icomp_set(comp, name, index, const char *value, const char *const *params /* NULL = keep */)`, `dav_icomp_remove(comp, name, index)`, `dav_icomp_add_child`, `dav_icomp_remove_child`.
- [ ] **Step 1: Failing tests:** `test_ical_roundtrip_identical` (fixtures: SOGo event with VTIMEZONE + VALARM, phone event with X-APPLE lines, invite with 12 ATTENDEEs, long folded UTF-8 DESCRIPTION with `\,` `\;` `\n`) → render == input byte-for-byte; `test_ical_set_only_touched` (set SUMMARY → only that line's bytes differ); `test_ical_master_and_overrides` (3 VEVENTs, 2 with RECURRENCE-ID); `test_ical_malformed` (missing END → NULL, no leak under ASan).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS plain + ASan; vCard tests unchanged. **Step 5:** Commit `feat(mapistore-dav): iCalendar line model that keeps untouched lines`.

### Task 2: Time zones

**Files:** Create `dav_tz.{c,h}`, `dav_tzmap.c`, `script/gen_dav_tzmap.py` (input: CLDR `common/supplemental/windowsZones.xml`, pinned release, URL + SHA-256 in the script header; output committed).

**Interfaces:**
- Produces:
  - `const char *dav_tz_iana(const char *windows_name)` / `const char *dav_tz_windows(const char *iana)` (territory `001` entry; NULL if unknown).
  - `enum mapistore_error dav_tz_from_vtimezone(TALLOC_CTX *, const struct dav_icomp *vtimezone, struct TimeZoneDefinition **def, struct TimeZoneStruct **ts)` (rules for every DST transition year range present; key name = `dav_tz_windows(TZID)` or the TZID).
  - `char *dav_tz_to_vtimezone(TALLOC_CTX *, const struct TimeZoneDefinition *, const char **tzid)` (TZID = `dav_tz_iana(key)` or the key).
  - `int64_t dav_tz_utc(const struct dav_ical *, const struct dav_line *dt_line)` (FILETIME of the instant; DATE values → local midnight of the event's zone; floating → server local zone) and `char *dav_tz_local(TALLOC_CTX *, const struct dav_ical *, const char *tzid, int64_t filetime, bool date_only)` (iCal value text).
- [ ] **Step 1: Failing tests:** `test_tz_sao_paulo_now` (2026-11-23T09:00 TZID=America/Sao_Paulo → 12:00Z), `test_tz_sao_paulo_2018_dst` (2018-12-01T09:00 → 11:00Z), `test_tz_lisbon_both_sides` (2026-03-27 and 2026-03-30 09:00 → 09:00Z and 08:00Z), `test_tz_windows_map` (`E. South America Standard Time` ↔ `America/Sao_Paulo`; `GMT Standard Time` ↔ `Europe/London`), `test_tz_definition_roundtrip` (VTIMEZONE → def → VTIMEZONE gives same UTC for 30 sample instants 2015–2030), `test_tz_all_day_no_shift` (DATE 2026-12-25 → Outlook start 2026-12-25 00:00 local; back → `VALUE=DATE:20261225`).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS plain + ASan. **Step 5:** Commit `feat(mapistore-dav): time zones between iCalendar and Outlook`.

### Task 3: Recurrence

**Files:** Create `dav_recur.{c,h}`; reuse (copy and fix, do not change the tool) the RRULE logic of `libexchange2ical/ical2exchange_property.c:465` and `exchange2ical_property.c` recurrence code.

**Interfaces:**
- Consumes: Task 1, Task 2.
- Produces:
  - `bool dav_recur_supported(const struct dav_icomp *master)` — false for: more than one RRULE, RDATE, BYHOUR/BYMINUTE/BYSECOND, FREQ below DAILY, BYSETPOS other than single -1..4 with BYDAY, BYMONTHDAY lists.
  - `enum mapistore_error dav_recur_to_mapi(TALLOC_CTX *, const struct dav_ical *, struct AppointmentRecurrencePattern **)` — pattern from RRULE; `DeletedInstanceDates` = EXDATEs + overridden dates; `ModifiedInstanceDates` + `ExceptionInfo`/`ExtendedException` per override that matches an occurrence (changed subject, location, start/end, busy, reminder, body flag); non-matching overrides skipped (Review Focus 4). Occurrence matching iterates the rule only up to the latest RECURRENCE-ID/EXDATE (Review Focus 5).
  - `enum mapistore_error dav_recur_from_mapi(TALLOC_CTX *, struct dav_ical *, const struct AppointmentRecurrencePattern *, const char *tzid)` — rewrites RRULE and EXDATE lines of the master; returns the list of exception start times (`int64_t *`, count) so Task 8 knows which overrides must exist.
  - Struct dump of the blob: `libmapi` `set_AppointmentRecurrencePattern`/`get_AppointmentRecurrencePattern` (add the `set_` if missing, next to `set_RecurrencePattern`, `libmapi/property.c:1344`).
- [ ] **Step 1: Failing tests:** one per kind, each as `ics → blob → ics` equality of RRULE/EXDATE and `blob → ics → blob` byte equality: `test_recur_daily_count`, `test_recur_weekly_mo_we_fr_until`, `test_recur_monthly_day_15`, `test_recur_monthly_second_tuesday`, `test_recur_monthly_last_friday`, `test_recur_yearly`, `test_recur_no_end`; `test_recur_exdate_and_override` (1 EXDATE + 1 moved occurrence → 2 deleted dates, 1 modified date, ExceptionInfo start/end = the override's), `test_recur_lisbon_dst_series` (weekly 09:00 across 2026-03-29: every expanded occurrence local 09:00), `test_recur_unsupported` (each excluded pattern → false), `test_recur_orphan_override` (RECURRENCE-ID not an occurrence → not in blob, function succeeds), `test_recur_daily_since_2010_fast` (< 50 ms, override in 2026).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS plain + ASan. **Step 5:** Commit `feat(mapistore-dav): recurring series and exceptions`.

### Task 4: Appointment mapping and identity

**Files:** Create `dav_cal.{c,h}`; Modify `dav_fpstore.{c,h}` (`dav_fp` field parameter becomes `unsigned field_id`; contact values unchanged).

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `enum dav_cfield { DAV_C_SUMMARY, DAV_C_LOCATION, DAV_C_DESCRIPTION, DAV_C_WHEN /* DTSTART+DTEND/DURATION+TZID */, DAV_C_BUSY, DAV_C_CLASS, DAV_C_CATEGORIES, DAV_C_ALARM, DAV_C_RULE /* RRULE+EXDATE+RDATE */, DAV_C_COUNT };` with `_Static_assert(DAV_C_COUNT <= DAV_F_COUNT)` so the fingerprint store's arrays are reused; fingerprint field ids = `0x100 + dav_cfield`.
  - `char *dav_cfield_get(TALLOC_CTX *, const struct dav_icomp *vevent, enum dav_cfield)` (normalized text; WHEN as `<UTC start>/<UTC end>/<tzid>/<date|time>`) and `void dav_cfield_set(struct dav_ical *, struct dav_icomp *vevent, enum dav_cfield, const char *)`.
  - `struct dav_cal_tags` (named-prop IDs: AppointmentStartWhole/EndWhole/Duration/SubType/Recur/StateFlags, Recurring, RecurrenceType/Pattern, ClipStart/ClipEnd, TimeZoneStruct/Description, AppointmentTimeZoneDefinitionStartDisplay/EndDisplay/Recur, BusyStatus, Location, ReminderSet/Delta/Time/SignalTime, Keywords, GlobalObjectId, CleanGlobalObjectId, AppointmentSequence) resolved like `dav_named_tags_resolve`.
  - `enum mapistore_error dav_cal_get_prop(TALLOC_CTX *, const struct dav_ical *, const struct dav_cal_tags *, const char *const *user_addrs, enum MAPITAGS, void **value)` — spec mapping table; PidTagMessageClass `IPM.Appointment`; unsupported series → plain appointment at first occurrence + body line; ORGANIZER ≠ user → `asfMeeting|asfReceived` state flags, recipients from ATTENDEE lines.
  - `void dav_cal_props_to_fields(TALLOC_CTX *, struct SRow *, const struct dav_cal_tags *, const struct dav_ical *base, char *values[DAV_C_COUNT], bool present[DAV_C_COUNT])` (strips the unsupported-series body line before DESCRIPTION).
  - `struct Binary_r *dav_cal_goid(TALLOC_CTX *, const char *uid)` — UID that is a hex GOID beginning `040000008200E00074C5B7101A82E008` → decoded; else GOID with the `vCal-Uid` marker + UID bytes ([MS-OXCICAL] 2.1.3.1.1.20.26); `dav_cal_uid(TALLOC_CTX *, const struct Binary_r *goid)` the inverse.
  - `bool dav_cal_is_user(const char *mailto, const char *username, const char *const *user_addrs)` (case-insensitive, `mailto:` optional); no ORGANIZER → user's own.
  - Busy: `TRANSP:TRANSPARENT` → free (0); else `X-MICROSOFT-CDO-BUSYSTATUS` FREE/TENTATIVE/BUSY/OOF/WORKINGELSEWHERE → 0/1/2/3/4; default busy (2). Write: free ↔ TRANSPARENT; tentative/OOF/elsewhere also set the X- line; busy → OPAQUE and the X- line removed only if present with another value.
  - Alarm: first VALARM with `ACTION:DISPLAY` and a relative TRIGGER before start → ReminderSet + Delta (minutes); other VALARMs never touched.
- [ ] **Step 1: Failing tests:** `test_cal_props_single` (subject/location/body/start/end/zone blobs/busy/class/categories/reminder from one fixture), `test_cal_props_all_day_three_days` (SubType 1, end = start + 3 days local), `test_cal_props_series` (Recurring, blob present, Clip*), `test_cal_props_unsupported_series` (plain + body line), `test_cal_props_invite` (state flags, 12 recipients, organizer as sender), `test_cal_goid_roundtrip` (Outlook-made UID and a SOGo UUID), `test_cal_is_user` (username, alias from `user_addrs`, other), `test_cal_busy_table` (each value both directions), `test_cal_alarm_only_display_mapped` (EMAIL VALARM untouched), `test_cal_fields_strip_body_line`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS plain + ASan; contacts tests unchanged. **Step 5:** Commit `feat(mapistore-dav): appointment properties from iCalendar`.

### Task 5: CalDAV client and fake server

**Files:** Modify `dav_http.{c,h}`, `testsuite/modernization/carddav_fake.py`

**Interfaces:**
- Produces:
  - `dav_list_books(h, mem, enum dav_kind, books, n)` — contacts unchanged; calendar keeps `C:calendar` collections whose `supported-calendar-component-set` includes VEVENT (absent set = all components).
  - `dav_multiget(h, mem, enum dav_kind, href, hrefs, n, bodies, etags)` — `calendar-multiget` with `calendar-data` for calendars.
  - `dav_mkcol_book(h, enum dav_kind, href, name)` — `MKCALENDAR` with displayname for calendars.
  - `enum mapistore_error dav_user_addresses(struct dav_http *, TALLOC_CTX *, char ***addrs, size_t *n)` — `current-user-principal` then `calendar-user-address-set`; any failure → success with n = 0.
  - Fake: `--caldav` serves `/dav/<u>/Calendar/<cal>/*.ics` with ETags, sync-collection tokens, multiget, MKCALENDAR, principal props; same `_ctl` edit/delete hooks as contacts; ignores If-Match on DELETE (like SOGo, slice 1).
- [ ] **Step 1: Failing tests:** `test_http_list_calendars` (personal + "Trabalho" + a VTODO-only calendar → 2), `test_http_calendar_multiget`, `test_http_mkcalendar`, `test_http_user_addresses` (2 addresses; principal 404 → 0, success), `test_http_calendar_sync_token`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS plain + ASan. **Step 5:** Commit `feat(mapistore-dav): CalDAV client`.

### Task 6: Read path — calendars as folders, appointments, ICS, poll

**Files:** Modify `dav_folder.c`, `dav_message.c`, `mapistore_dav.c`

**Interfaces:**
- Consumes: Tasks 0–5.
- Produces:
  - `list_contexts` also lists calendars when `cal_template` set: `personal` → `dav://calendar/personal/`, `MAPISTORE_CALENDAR_ROLE`, `main_folder`; others → `IPF.Appointment` entries; SOGo down/401 → `MAPISTORE_ERR_CONN_REFUSED` (as contacts).
  - Calendar contexts reuse the book code paths with `kind`; non-personal calendar's `parent_fid` = personal calendar's fid; folder columns PidTagHierRev/FolderFlags/DeletedCountTotal and PidTagContainerClass `IPF.Appointment` (shared with books).
  - `dav_poll_changes` iterates calendars as well as books (state string per collection; calendar hierarchy changes → FOLDER_ADDED/DELETED/RENAMED like books).
  - Appointments already in the native Calendar folder are replaced by provisioning, no migration (lab data, spec).
  - Context keeps the user's addresses (`dav_user_addresses`, once per context).
  - Fingerprints written on read: master row keyed by href, `fp[DAV_C_*]`; each override row keyed `href "#" <RECURRENCE-ID as UTC YYYYMMDDTHHMMSSZ>`, `fp[0]` = fingerprint of the override's mapped fields; `dav_fp_prune` deletes `#` rows with their href.
- [ ] **Step 1: Failing tests:** `test_cal_list_contexts` (calendar role + subfolder; unset url → no calendar entries), `test_cal_contents_rows` (message class, start/end columns, a series row), `test_cal_ics_incremental` (webmail-side edit → new CN for that MID only; delete → deleted fmids), `test_cal_poll_reports` (edit in calendar + new calendar → CONTENTS + FOLDER_ADDED), `test_cal_fp_rows_written` (master + 1 override row), `test_cal_sogo_down_keeps`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS plain + ASan; `check-oc-emsmdb`, `check-emsmdb` PASS. **Step 5:** Commit `feat(mapistore-dav): SOGo calendars as Outlook calendar folders`.

### Task 7: Exceptions as embedded messages (read) — the known risk, verified early

**Files:** Modify `dav_message.c` (attachment table + `open_embedded_message`), `dav_backend.h` (`struct dav_attachment` gains `int64_t exception_start;` and a kind tag), `mapiproxy/servers/default/emsmdb/oxcmsg.c`/`oxcfxics.c` only if the lab shows a server gap (none expected; fix there with a test in `check-emsmdb`).

**Interfaces:**
- Produces: for each modified instance, a hidden attachment: PidTagAttachMethod 5 (embedded), PidTagAttachmentFlags `afException` (0x2), PidTagAttachmentHidden true, PidTagExceptionStartTime/EndTime (local), PidTagExceptionReplaceTime (UTC original start), PidTagDisplayName = subject; its embedded message `IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}` with the override's mapped properties (Task 4 getter on the override component).
- [ ] **Step 1: Failing tests:** `test_cal_exception_attachments` (series with 1 moved + 1 retitled occurrence → 2 hidden attachments, properties as above), `test_cal_embedded_message_props`, and an emsmdb-level FastTransfer export of the message including attachments (`check-emsmdb` style) succeeds.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS plain + ASan.
- [ ] **Step 5: Lab read check (before any write work):** deploy read-only build (`dav_calendar_url` set) on the lab; in webmail create a weekly series, move one occurrence and retitle another; Outlook (terminal server, cached) shows the series with both exceptions at the right hours, and a Lisbon-zone event. Record in `doc/MODERNIZATION.md`. If Outlook rejects the sync, stop and fix here.
- [ ] **Step 6:** Commit `feat(mapistore-dav): series exceptions as Outlook exception attachments`.

### Task 8: Write path — create, modify, delete, merge, restrictions

**Files:** Modify `dav_message.c`, `dav_merge.c`, `dav_folder.c`

**Interfaces:**
- Consumes: Tasks 1–7; slice 1 `dav_item_put`, `dav_change_record`, `remove_card` (generalized to `remove_item`), `item_reissue`.
- Produces:
  - `int dav_merge_decide(uint64_t base, bool has_base, uint64_t outlook_fp, uint64_t server_fp, time_t outlook_time, time_t server_time)` (−1 keep server, 1 take Outlook, 2 both-changed Outlook wins, −2 both-changed server wins) split out of `dav_merge` with contacts behavior unchanged.
  - `enum mapistore_error dav_cal_merge(TALLOC_CTX *, struct dav_ical *server, const char *outlook[DAV_C_COUNT], const bool present[DAV_C_COUNT], const uint64_t base[DAV_C_COUNT] /* NULL */, struct dav_cal_override *outlook_ovr, size_t n_ovr, const uint64_t *base_ovr_fp /* per RECURRENCE-ID, from the # rows */, time_t outlook_time, time_t server_time, const uint8_t *key, size_t key_len, const char *today)` — fields by `dav_merge_decide`; **rule vs overrides**: if RULE changed on one side and any override changed on the other, decide once by time; rule wins → overrides that no longer match an occurrence are removed and each of their changed fields becomes a `ocorrência <date>` conflict line; override side wins → RULE keeps the server/Outlook value of that side and the loser's RRULE text is a `recorrência` conflict line; overrides still matching are kept. SEQUENCE += 1 when WHEN or RULE changed; DTSTAMP/LAST-MODIFIED = now.
  - Save: new → VCALENDAR with PRODID `-//openchange-next//dav//EN`, VTIMEZONE from Outlook's definition (Task 2), VEVENT with UID from GlobalObjectId when Outlook sent one (`dav_cal_uid`) else a new UUID; `PUT <cal>/<uuid>.ics` `If-None-Match: *`. Existing → GET, `dav_cal_merge`, `PUT If-Match`; 412 → redo ×3 then `MAPISTORE_ERR_CONFLICT`; 404 → recreate (same UID). Exceptions Outlook saved as embedded messages → `struct dav_cal_override` list (RECURRENCE-ID + fields).
  - Restrictions: ORGANIZER ≠ user (Task 4) → only ALARM, CATEGORIES, BUSY, CLASS, DESCRIPTION writable; a changed SUMMARY/LOCATION/WHEN/RULE → `MAPISTORE_ERR_DENIED`, nothing written. Unsupported series → WHEN/RULE changes `MAPISTORE_ERR_DENIED`; unchanged resent WHEN ignored.
  - Reminders: ReminderSet → false when ReminderSignalTime ≤ now (already fired) = dismiss → ALARM not present in the write; ReminderSignalTime alone never written (`shortcut: dismiss is told apart from "reminder off" by the signal time; a reminder turned off after it fired is treated as a dismiss — revisit if users report it`).
  - Delete: slice 1 rules (keep-on-412 reissue, tombstone), `dav_fp_delete` also removes `#` rows.
  - Calendars: create under personal → `dav_mkcol_book(DAV_KIND_CALENDAR, <home>/<uuid>/, name)`; rename/delete as books; deleting personal → `MAPISTORE_ERR_DENIED`.
- [ ] **Step 1: Failing tests:** `test_cal_save_new_put` (renders, PUT If-None-Match, UID from GOID), `test_cal_save_patch_only_touched` (invite fixture, change reminder → diff limited to VALARM TRIGGER + DTSTAMP/LAST-MODIFIED; Review Focus 2), `test_cal_merge_move_vs_rename` (both kept), `test_cal_merge_both_move_newer_wins_line`, `test_cal_merge_rule_vs_override_rule_newer` (override dropped + `ocorrência` line), `test_cal_merge_rule_vs_override_override_newer` (`recorrência` line), `test_cal_merge_no_base`, `test_cal_save_exception_from_outlook` (embedded message → override VEVENT; removed exception → override removed), `test_cal_invite_time_change_denied`, `test_cal_invite_reminder_allowed`, `test_cal_unsupported_series_body_edit` (body written without the line; times resent unchanged ignored; changed → denied), `test_cal_dismiss_not_written` / `test_cal_reminder_off_before_fire_written` (Review Focus 3), `test_cal_delete_after_remote_edit_survives`, `test_cal_calendar_create_rename_delete`, `test_cal_sequence_bump`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS plain + ASan; all slice 1 tests unchanged. **Step 5:** Commit `feat(mapistore-dav): write appointments and series with field merge`.

### Task 9: Lab acceptance, docs, CI

**Files:** Modify `doc/MAPIHTTP.md` (`dav_calendar_url`), `doc/MODERNIZATION.md` (M6 slice 2 acceptance table), `doc/CONTINUITY.md`, CI workflow if not done in Task 0.

- [ ] **Step 1:** Full verification on the branch (Global Constraints list), plain and ASan. All PASS.
- [ ] **Step 2:** Lab deploy with backups (`/root/*.so.m6cal-pre`), `.build/labcheck.sh`, set `dav_calendar_url`, restart mapihttpd; journal has no password.
- [ ] **Step 3:** Spec acceptance 1–7 in the terminal server Outlook (cached, `teste@`), phone checks via SOGo ActiveSync where the spec says phone; record each result.
- [ ] **Step 4:** Commit `docs: M6 slice 2 appointments accepted on the lab`; ask the maintainer before push/PR/merge.
