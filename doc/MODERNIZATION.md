# OpenChange modernization

## Project direction (2026-10-30)

Maintainer decision on 2026-10-30. This section sets the target; the dated
sections below remain the validation history and are not changed by it.

### Goal

Outlook for Windows (desktop) connects "as Exchange" to a common open-source
mail stack, with **no Active Directory and no LDAP**, all on one server.
Supported clients are Outlook 2013 SP1 and later (2013, 2016, 2019, 2021, 2024
and classic Microsoft 365 Outlook), **over MAPI/HTTP only**. Microsoft lists
"Outlook 2013 SP1 and all later versions of Outlook" as MAPI/HTTP capable
([MAPI over HTTP in Exchange Server](https://learn.microsoft.com/en-us/exchange/clients/mapi-over-http/mapi-over-http)).
Outlook 2010 is not supported. Mobile devices are out of scope; SOGo's
ActiveSync already serves them.

### Language policy

Maintainer decision on 2026-10-30: **new code is written in Rust.** The
existing C core (libmapi, emsmdb, nspi, mapistore) stays in C and keeps being
fixed. C code is migrated only gradually, and only when there is a clear gain
(for example a parser of untrusted input that keeps needing memory-safety
fixes), each migration as its own planned change. Rust talks to C through
narrow, explicit C APIs that pass bytes, strings, integers and opaque handles;
Samba, talloc and dcerpc types stay on the C side, and `unsafe` Rust is
confined to the FFI module. Rust crates are vendored for offline builds and a
future Debian package.

### Architecture

```text
 Outlook 2013 SP1+ (Windows)
        |  HTTPS 443: /autodiscover/autodiscover.xml, /mapi/emsmdb, /mapi/nspi
        v
 nginx (TLS termination, request size/time limits)
        |  HTTP on 127.0.0.1 only
        v
 mapihttpd (Rust) MAPI/HTTP service --- Dovecot auth socket (Basic credentials)
   | Autodiscover (POX)
   | EMSMDB: Connect/Execute/Disconnect/NotificationWait -> existing C ROP handlers via liboc_emsmdb
   | NSPI: Bind/Unbind/GetProps/QueryRows/... -> existing NSPI logic
   | mapistore backends
   |    +-- imap: Dovecot IMAP on localhost, master user, CONDSTORE/QRESYNC
   |    +-- dav:  SOGo CalDAV/CardDAV on localhost (user's Basic credentials, memory only)
   | MAPI state: MariaDB (indexing_mysql, namedprops_mysql, openchangedb)
   | directory/GAL: MariaDB PostfixAdmin schema (mailbox, alias, domain), read-only
   v
 Postfix (submission 587) for sending
```

Samba is used only as a **library** (NDR/PIDL, talloc, tevent). No Samba
daemon runs and no AD is provisioned.

### Dependencies and what is used from each

| Component | Used for | Not used for |
| --- | --- | --- |
| nginx | TLS on 443, reverse proxy to 127.0.0.1, size/time limits | Authentication decisions |
| Dovecot 2.4 | Auth protocol socket for Basic credentials; IMAP mailbox content via master user (`user*master`) with CONDSTORE/QRESYNC | Storing MAPI state |
| Postfix | Submission on 587 for outgoing mail (M4) | Delivery logic inside openchange-next |
| SOGo 5.12 | CalDAV/CardDAV content for calendar and contacts (M6), authenticated with the user's own Basic credentials held in session memory only | Mobile (stays on SOGo ActiveSync); any SOGo-specific code path; `SOGoTrustProxyAuthentication` or any other SOGo configuration change |
| MariaDB | PostfixAdmin `mailbox`/`alias`/`domain` read-only; openchange state through the existing `indexing_mysql` and `namedprops_mysql` | Writing PostfixAdmin tables |
| Samba 4.22 libraries | NDR/PIDL generated code, talloc, tevent | samba daemon, SamDB, AD schema, NTLM/Kerberos |
| Rust 1.85 (Debian 13) and vendored crates (tokio, hyper, quick-xml, ...) | New code, starting with the M1 MAPI/HTTP service | Rewriting the C core without a planned, clear gain |

### Scope

In scope: MAPI/HTTP (MS-OXCMAPIHTTP) mailbox and address-book endpoints,
Autodiscover POX with the `mapiHttp` Protocol element (MS-OXDSCLI), Basic
authentication over TLS verified by Dovecot, reuse of the ROP processing in
`mapiproxy/servers/default/emsmdb` and the NSPI logic, the PostfixAdmin
directory, IMAP and DAV mapistore backends.

Out of scope: RPC/TCP and RPC/HTTP (Outlook Anywhere) as client targets; NTLM,
Kerberos and SamDB; mobile clients; the Windows "new Outlook" (not evaluated
here; recorded as a risk because it may replace classic Outlook for target
users); Outlook 2010 (not supported).

Normative sources are Microsoft's open MS-OX* specifications. Gromox/grommunio
(AGPL) may be read as a behavior reference only; no code is copied from it.

Acceptance uses a real Outlook on a Windows VM with the edition, version and
build recorded: at least one Outlook 2016 or 2019 and one classic Microsoft 365
Outlook; Outlook 2013 SP1 when a license is available. Microsoft's
[OfficeDev/Interop-TestSuites](https://github.com/OfficeDev/Interop-TestSuites)
is an optional secondary check after M2: on 2026-10-30 the repository was not archived (MIT,
last push 2025-06-25) and `ExchangeMAPI/Source` contains `MS-OXCMAPIHTTP`,
`MS-OXNSPI`, `MS-OXCROPS` and related suites. Its documented system under test
is Exchange 2007–2016, so running it against this server is unverified.

Development and tests run on a disposable VM that mirrors the target server,
never on a production server.

### Roadmap

| Milestone | Work | Acceptance |
| --- | --- | --- |
| M1 | Lab spike with real Outlook first (done 2026-10-30), then the Rust MAPI/HTTP service, Autodiscover, authentication through Dovecot | Autodiscover with `mapiHttp`, Basic verified by Dovecot, and a well-formed Connect response against the lab server; a real Outlook Connect captured, sanitized and used as a test fixture ([plan](../docs/plans/2026-10-30-m1-mapihttp-autodiscover.md)) |
| M2 | PostfixAdmin directory: provisioning/openchangedb without SamDB or AD schema (`python/openchange/provision.py` imports `samba.samdb.SamDB` and extends the schema today); NSPI GAL from MariaDB | Outlook creates the profile (moved from M1 on 2026-10-30) and the GAL lists the users |
| M3 | Read-only IMAP mapistore backend (folders, contents tables, messages) | Outlook in online mode reads the Inbox |
| M4 | Writes: send through submission 587, move, delete, flags | Recorded send/move/delete/flag results per client version |
| M5 | ICS/FastTransfer (cached mode). **Largest risk** | Cached-mode initial sync and incremental changes complete |
| M6 | Outlook calendar and contacts stored in SOGo, the same way Outlook rules are stored as Sieve (Stage B): no separate OpenChange copy. A dav mapistore backend reads and writes CalDAV (calendar) and CardDAV (contacts) on the local SOGo, so the same items show in Outlook, SOGo webmail and phones (SOGo ActiveSync). Create, modify and delete in both directions, with ETag conflicts (412) reported to Outlook instead of overwriting; free/busy from CalDAV; meeting requests (invite, accept, decline; deferred from M4). Authenticates with the user's own Basic credentials held in session memory only; no SOGo configuration change and no `SOGoTrustProxyAuthentication`. Open question for the lab: does SOGo DAV accept these credentials for an account with TOTP enabled? ([read-only calendar plan](../docs/plans/2026-10-30-mapistore-dav-calendar-readonly.md), the first slice) | An appointment or contact created, changed or deleted in Outlook appears in SOGo webmail and on a phone, and the reverse; a conflicting edit is reported, not lost; Outlook shows colleagues' free/busy when scheduling; a meeting invite can be sent, accepted and declined |
| M7 | Debian packaging, one configuration file, example nginx block, community installation guide | Install, start and remove on a fresh VM from the guide alone |

Open questions are tracked in [development continuity](CONTINUITY.md).

## M1 local validation (2026-10-30)

The Rust MAPI/HTTP service is reviewed and merged into `main`, including
Tasks 5/6 and Task 7 documentation. The maintainer authorized integration after
green CI. This is implementation validation; lab acceptance and deployment
remain outstanding. See [MAPIHTTP.md](MAPIHTTP.md) for options,
systemd/nginx examples, vendor refresh, client proxy/PAC exceptions and the
complete deferred minor review list.

Validated in the existing isolated development environment with the extracted
Debian 13 toolchain (Rust 1.85.1, GCC 14.2.0, Samba/PIDL 4.22.10):

- `./configure --enable-mapihttp` with the local Samba paths and `make -j2 all`.
  The daemon links the C backend. Its library prerequisites and transitive
  library search paths are explicit, including the SONAME links.
- `make check-emsmdb check-oc-emsmdb check-mapihttp`: 83 Rust tests without
  `c-backend`, 84 with it, plus the C boundary and existing RPC harnesses.
- `check-oc-emsmdb` with ASan/UBSan: the boundary, extracted execution core and
  harness were explicitly rebuilt with the sanitizer compiler flags. Plain
  objects were rebuilt and the harness passed afterward. Native dependencies
  were not instrumented in this run; default leak detection was retained.
- All 17 focused native targets listed in CONTINUITY.md passed, including
  EMSMDB/NSPI/RPC, named properties and MySQL utilities. These are isolated
  harnesses; no live SQL endpoint was selected.
- `cargo fmt --check` and offline, locked, all-target Clippy with `-D warnings`
  passed both with and without `c-backend`.
- Default configure followed by `make -j2 all` passed without the Rust wrapper;
  generated CARGO and OC_MAPIHTTP settings were empty.
- Direct versions are pinned exactly and the refreshed lock/vendor set is
  within local Debian 13 package ceilings, including transitive crates, except
  the subsequently authorized bytes/quick-xml security updates below.
  Windows/WASI targets without Debian packages remain pruned and unsupported.

Task 5/6 review found NotificationWait incorrectly blocked by ordinary session
requests. A failing regression test demonstrated this; separate ordinary and
notification slots now permit the overlap required by MS-OXCMAPIHTTP 3.1.5.5.
Pending operations prevent expiry and completion refreshes the idle timer.
The final pass also restored the plan's X-PendingPeriod header, verified with
a test that failed before the fix. The whole-branch review found no Critical
issues; its Important CI-coverage and dependency-ceiling findings were fixed.
The updated native CI job checks the enabled daemon and C boundary after its
default-off build, including sanitizer and plain rebuilds. The final code
commit `de5387f6` passed all ten checks across
[push CI](https://github.com/R4P0S1T0/openchange-next/actions/runs/41116650682) and
[PR CI](https://github.com/R4P0S1T0/openchange-next/actions/runs/41116658873),
including the Rust audit and enabled C backend.

Audit follow-up after the authorized push: CI run 41111907637 passed
native-library, tooling 3.11/3.13 and python-runtime, but the Rust job failed.
Local cargo-audit 0.21.2 reproduced a CVSS 4.0 database parse error. The workflow
now installs cargo-audit 0.22.1, verified to build with Rust 1.85.1 and read the
current database. It initially reported bytes RUSTSEC-2026-0007 and quick-xml
RUSTSEC-2026-0194/0195. The maintainer authorized upstream packages outside
Debian 13's version ceiling for these fixes. bytes 1.11.1 and quick-xml 0.41.0
are now pinned and vendored; all other locked versions remain unchanged.
Local audit against advisory database commit
2295466c4e9df26647fd67d8fa1c705ac2fc7f81 now returns zero vulnerabilities and
exit status 0, without suppressions. Informational warnings remain for unused
adler/backtrace and Tokio AsyncFd constructors; the service does not use the
affected APIs. See MAPIHTTP.md for the explicit disposition.

The XML migration preserves named/numeric references, literal whitespace and
reference whitespace; the regression test ran before the update, failed with
a mechanical API migration, and passed with the new event handling. These
crates declare Rust minimum versions of 1.57/1.79 and are built here with
Rust 1.85.1. Existing upstream C compiler warnings remain. The authorized
merge followed the green CI results above; this merge adds only handoff
documentation changes to the tested code.

Not validated against this Rust service: real Dovecot (including canonical
full-email user output), nginx, TLS, any Outlook version, Interop-TestSuites,
NSPI request types beyond PING, chunked/PENDING responses, successful C Connect,
Outlook profile creation, mailbox content or a complete SamDB-free deployment.
The C Connect path deliberately fails closed pending M2's identity check.
Task 0's Microsoft 365 Outlook 16.0.19127.20800 spike is separate evidence;
Outlook 2016/2019/2013 SP1 still need lab validation. NotificationWait currently
returns no events after its timeout, and reconnect cleanup waits for the idle
sweeper. Never run these checks or deployment examples against production.

## M1 lab acceptance (2026-11-03, partial)

Run on the disposable lab VM (Debian 13.7, real Postfix/Dovecot 2.4.1/SOGo/
PostfixAdmin replica with test accounts only, nginx with a trusted certificate)
against `main` at `5cf02005`. This lab run used a **Rust-only build, without
`c-backend`**: in M1 both variants refuse Connect with `MAPI_E_LOGON_FAILED`,
so the native library was not built on the VM. `cargo test --offline --locked`
passed there (83 tests); `make check-mapihttp` was not run on the VM.

Setup: service on 127.0.0.1:8080 as a dedicated `openchange` account, a
dedicated Dovecot auth-client listener (`openchange-auth`, mode 0600) instead of
widening `auth-client`, nginx routing `/autodiscover/autodiscover.xml` and
`/mapi/` to it, and an access log without query strings, Authorization,
cookies or bodies.

Client: classic Microsoft 365 Outlook 16.0.19127 (Windows NT 10.0, Pro), new
profile for a lab test account. Observed, from the nginx log:

- Autodiscover: two 401 Basic challenges, then 200 after the password prompt;
  the response carried `mapiHttp` with the lab URLs. Dovecot returned the full
  email address as the canonical user, as Autodiscover assumes.
- NSPI: six Bind requests reached `/mapi/nspi/` (M1 answers code 5).
- EMSMDB: 24 Connect attempts in about one second, each as a 401 challenge
  followed by an authenticated 200 carrying the well-formed Connect failure
  body (`0x80040111`). Outlook then reported that it could not open the
  profile, as decision 5 expects before M2.
- No Execute was sent (no session exists), so the 401-before-Execute count
  remains open for M2. The build matches Task 0's capture, so no new fixture.

Still open for M1: Outlook 2016 or 2019 (and 2013 SP1 if licensed), the
`c-backend` build on the VM, and `make check-mapihttp` there. A first attempt
from the same client never reached the VM; the next one did. The cause was not
confirmed; the client proxy issue in [MAPIHTTP.md](MAPIHTTP.md) is the likely one.

## M2a lab result (2026-11-03)

Branch `m2a` (plan `docs/plans/2026-11-03-m2a-directory-connect.md`) on the
same lab VM, now with the **C backend** (`--enable-mapihttp`, native build on
the VM): `make check-oc-emsmdb check-emsmdb check-asyncemsmdb check-mapihttp`
passed there (C smoke tests, 85 Rust tests without and with `c-backend`),
the C Connect paths also under ASan/UBSan; both Python suites passed.

Setup: `openchange_directory_sync` every 60 s from a column-restricted,
read-only MariaDB account; `mapiproxy:directory_url` in a dedicated smb.conf;
openchangedb created with the project's `OpenChangeDB.setup/add_server/
add_public_folders` (no SamDB). The daemon and `liboc_emsmdb` were copied by
hand (no install rule before M7).

Observed with classic Microsoft 365 Outlook 16.0.19127 and a new profile:

- Autodiscover returned the directory LegacyDN (`.../cn=teste-a2fdd352`).
- Connect succeeded (StatusCode 0, `MapiContext` cookie, display name from
  PostfixAdmin); each Connect was preceded by exactly one 401 challenge and
  **no 401 preceded any Execute** (Task 0 finding 1 answered: the session
  cookie and Basic credentials are reused).
- Outlook created the profile window, but RopLogon (`0xFE`) failed in mailbox
  provisioning: with no mapistore backend there is no fallback context
  (`emsmdbp_provisioning.c`, MAPI_E_DISK_ERROR). Outlook then looped
  Connect/Execute/Disconnect (about 50 cycles) and showed a local data file.
  This is the expected M2a limit; M2c adds the store.
- NSPI Bind still answers code 5 (M2b).

Found and fixed during the run: mapistore refused to initialize without any
backend (blocking Connect), and ldb's tdb backend opens files read-write even
for read-only connects (directory mode 0660 for the service group).
The first attempt from a second Windows host never reached the VM until its
client configuration was corrected; the cause was not recorded.

## M2c lab result (2026-11-03)

Branch `m2c` (plan `docs/plans/2026-11-03-m2c-native-store.md`), openchangedb
and mapistore indexing on MariaDB, no mapistore backend. `make
check-oc-emsmdb` passed on the VM. Classic Microsoft 365 Outlook 16.0.19127
with a new profile (cached mode left on) **opened the mailbox**: status bar
"Connected to: Microsoft Exchange", "All folders are up to date", the server
folder tree (Inbox, Drafts, Sent Items, Deleted Items, Outbox, Junk E-mail,
RSS Feeds, Search Folders) and no local data file. Hierarchy ICS
(SyncConfigure, upload state, FastTransfer GetBuffer) succeeded; Outlook
created its own folders (Sync Issues tree) with RopCreateFolder.

Fixed during the run, each with a test: inverted mapistore `run_init`
status, GlobalCount over-read, mailbox fids in the public range, the MySQL
URL (with password) written to the log, unescaped SQL and NULL locale in the
MySQL backend, missing address templates (RopGetAddressTypes, "could not
open the information store"), unchecked fid allocation that stored the
mailbox root as fid 0 (provisioning then duplicated the special folders on
every logon), and RopCreateFolder requiring a backend (now native).

Known gaps, not blocking the open:

- Folders and mail from Dovecot are not visible (M3).
- Message uploads from the cache (`RopSyncImportMessageChange`, 0x72) answer
  MAPI_E_NO_SUPPORT: native folders do not store messages (M4/M5).
- One table QueryRows runs SQL with an unknown column (MySQL 1054); not yet
  traced.
- Many `Unsupported property tag` notices from openchangedb (warnings only).
- NSPI is still Bind-only (M2b); Outlook waits about 90 s on it before Connect.

## M2b lab result (2026-11-03)

Branch `m2b` (plan `docs/plans/2026-11-03-m2b-nspi.md`): NSPI over MAPI/HTTP in
the Rust daemon, from the directory snapshot. `cargo test` (110 tests),
`cargo clippy -D warnings`, the Python directory suite and `make
check-oc-emsmdb check-mapihttp` passed on the VM. Outlook 16.0.19127 with the
lab mailbox: the Address Book ("Global Address List") lists the PostfixAdmin
mailboxes sorted by name, "Name only" search positions on the typed name
(SeekEntries), Check Names resolves `teste` (ResolveNames), the People pane
search finds "Ana" (GetMatches with an ANR restriction), and every NSPI
request in the nginx log answered X-ResponseCode 0.

Found during the run: the `MapiContext` cookie had `Path=/mapi/`, so the NSPI
cookie would have overwritten the EMSMDB one (now scoped per endpoint); the
daemon's make rule ignored source files in subdirectories; GetMatches
restrictions carry a presence byte before the value (as the RPC pointer).

Known gaps:

- Every daemon restart drops the Session Contexts; Outlook then shows an
  error or a long "Loading profile" until it binds again.
- Before its first request after a restart Outlook waited up to 2 minutes
  with no traffic to the VM (client side; possibly the Microsoft 365
  endpoint lookup, not verified).
- No display templates (details dialog), no distribution lists, no
  "More columns" searches beyond ANR/display name/address/account.

## M3 lab setup and result (2026-11-04)

Branch `m3` (plan `docs/plans/2026-11-03-m3-imap-read.md`): read-only IMAP
mapistore backend over libetpan. `make check-imap-backend` runs it against
Dovecot's `imap` binary in PREAUTH mode on a throwaway Maildir (no root, no
network), plain and under ASan/UBSan; `make check-oc-emsmdb` covers the
provisioning changes. Both passed on the VM.

Lab: Dovecot master user `openchange` (loopback only, `passwd-file`
`/etc/dovecot/master-users`, password in `/etc/openchange/imap-master.pw`
0600 openchange; IMAP listens on 127.0.0.1 only), smb.conf
`mapistore:imap_master_password_file`. After a RopLogon of the lab mailbox,
openchangedb maps Inbox, Sent Items, Deleted Items and Drafts to their IMAP
mailboxes with their existing folder IDs, and adds Junk and Archive. A ROP
sequence as Outlook sends it (Logon, OpenFolder of the IMAP Inbox,
GetContentsTable, SetColumns, QueryRows) answers 0 for every ROP with the
real subjects and senders; Dovecot logged `deleted=0 expunged=0 trashed=0`
for every backend session.

Found in the lab: special folders (Drafts) were never taken over by a
backend once created natively; mapistore passes create_context the URI
without its namespace. Both fixed with tests.

Outlook acceptance (classic Outlook for Microsoft 365, cached mode): the
folder tree shows the webmail folders, including subfolders under Inbox;
message lists and message bodies display; a message moved on the server
(`doveadm move`, as webmail would) leaves its old folder and appears in the
new one after the client restarts.

Found with Outlook and fixed:

- ICS recipients carried duplicate properties, and Outlook dropped the
  message.
- The IMAP context root used the indexing's folder ID instead of the one
  emsmdb provisioned, so subfolders pointed at an unknown parent.
- The backend did not report messages gone from a mailbox
  (`get_deleted_fmids`); the FAI pass then pushed a zero change number and
  the daemon aborted.
- The change properties of provisioned IMAP folders came from openchangedb,
  so the hierarchy never told Outlook the Inbox changed. They now come from
  the backend, falling back to openchangedb.
- Outlook writes sync logs into Sync Issues / Local Failures. Every refused
  upload produced another log, about 1,200 a minute, and downloads starved.
  Three causes: non-mapistore imports were rejected and the message open
  status was not mapped; `messages_properties.value` was VARCHAR(512)
  (openchangedb migration 2 makes it MEDIUMTEXT); the directory's
  administrative group lacked `legacyExchangeDN`. RopSaveChangesMessage
  also answered success on a failed save; it now returns the error.

Known limits, for later milestones: Outlook learns of IMAP changes only on
a client restart (M5 adds notifications); IMAP folder change numbers are
per process, so a service restart resends the hierarchy; unread counts of
provisioned folders read 0; the IMAP side is read-only (M4).


## M4 writes and sending (2026-11-05)

Branch `m4` (plan `docs/plans/2026-11-04-m4-imap-writes.md`): what Outlook
does reaches Dovecot and Postfix. Move/copy (UID MOVE/COPY), permanent
delete (UID EXPUNGE of exactly the UIDs deleted, never a bare EXPUNGE),
read state, follow-up flag, replied/forwarded, folder create/rename/move/
delete, drafts, and sending. Received mail is never rewritten: only its
IMAP flags change.

smb.conf parameters (besides M3's `mapistore:imap_*`):

- `mapistore:smtp_host` (default `127.0.0.1`, loopback only, as
  `imap_host`) and `mapistore:smtp_port` (default `587`): the submission
  service. The backend always uses STARTTLS, logs in with SASL PLAIN as
  `<user>*<imap_master_user>` with the master password, and uses the user's
  own address as the envelope sender, so Postfix's
  `reject_sender_login_mismatch` and DKIM signing apply as for any client.
  The PLAIN mechanism needs `libsasl2-modules` on the server.
- `mapistore:smtp_tunnel` (tests only): a command speaking SMTP on stdio.

The Outbox is the IMAP mailbox `Outbox`, created unsubscribed at logon.
Drafts and Outbox messages are stored with their Bcc header (as other
clients do); the bytes sent and filed in Sent have none.

- `mapistore:imap_expunged_mailbox` (unset by default): the mailbox where
  Dovecot's `lazy_expunge` keeps expunged messages (`EXPUNGED` in the lab).
  The backend only reads it, to find the original of a message Outlook
  moved itself (see below).

### Outlook acceptance (2026-11-05 to 2026-11-06)

Classic Outlook for Microsoft 365 in cached mode, lab mailbox `teste`, on
the branch up to `226f4765`. Accepted: move; delete and Shift+Delete;
read/unread; follow-up flag; reply (the original gets `\Answered`); a
folder under Inbox and one at the root; a draft with an attachment, and
removing that attachment from the saved draft; sending to another mailbox
with accents and an attachment, DKIM-signed, one copy in Sent; sending as
another address is refused (`MAPI_E_NO_ACCESS`, nothing reaches Postfix)
and Outlook shows a non-delivery report and keeps its Sent copy, as with
Exchange; Outlook's rules and views are saved, reopened and deleted
without errors; a client-only rule run on demand moves a message with its
attachment intact (byte-identical to the original).

Found with Outlook and fixed:

- IMAP change numbers come from the indexing ID counter, above the IDs
  Outlook uploads with; ICS no longer filters changes by a byte-swapped
  number; upload states that saw those change numbers are accepted.
- One-off recipient EntryIDs, the `RES:` reply prefix and refused sends
  are handled; Outlook's own Sent copy is the only one (RopTransportSend
  files none); a sent item is not stored as `\Draft`.
- Outlook's change key is kept for its uploads, so editing a draft no
  longer opens a conflict that doubled its attachments; a cached-mode draft
  upload starts from an empty message, so removed attachments are removed.
- The first write after a night idle failed (Dovecot's autologout closed
  the connection); the connection is now probed before use.
- Outlook keeps rules and views as FAI messages. The IMAP backend cannot
  store them, so those of a mapistore root folder live in openchangedb.
  This exposed old openchangedb faults: compound RopFindRow/RopRestrict
  restrictions, FAI tables returning no rows, the MySQL query with the
  wrong alias (the frequent error 1054), PR_FID truncated to 32 bits, a
  stream written to an openchangedb message being dropped, a reopened FAI
  message saved as a normal one, and native RopOpenMessage failing on
  messages without a public free/busy subject.
- A message Outlook moves itself (a client rule, an offline move) arrives
  as a new upload in the target plus a delete in the source, in either
  order. Rebuilt from its MAPI properties it lost its sender, date and
  attachments. The backend now copies the original (UID COPY), found by
  Message-ID and subject in the other mailboxes or, when the delete came
  first, as the newest match of the lazy_expunge mailbox. Without a match
  it is rebuilt as before.

Recovery: with Dovecot's `lazy_expunge` (lab: `lazy_expunge_mailbox =
EXPUNGED`, kept 30 days), every message the backend expunges stays in
`EXPUNGED`. Restore one with `doveadm move -u <user> <mailbox> mailbox
EXPUNGED uid <uid>`. Three messages rebuilt before the fix above were
restored this way.

Known limits, for later milestones:

- Server-side rules: RopModifyRules and RopGetRulesTable are stubs, so a
  rule that runs on the server (move on arrival) is saved, then reported
  by Outlook as not loaded into Exchange and disabled. The plan is to
  translate Outlook's rules into a Sieve script of their own, run by
  Dovecot next to SOGo's, so they also apply with Outlook closed.
- Outlook sees new mail only on a restart (M5 adds notifications), so a
  client-only rule fires on arrival only then.
- No offline address book: Autodiscover advertises no OAB URL, so Outlook
  resolves names online through NSPI (answers in about 1 ms in the lab).
  The compose stalls reported in acceptance did not come from the server:
  of 8,667 requests on 2026-11-05/06, 19 took more than a second, the
  slowest before the idle-connection fix or during a service restart.
- Until 2026-12-10 (now supported, see MAPIHTTP.md), embedded-message attachments (forward as attachment,
  RopOpenEmbeddedMessage) are not supported by the IMAP backend.
- Until 2026-12-10, FAI messages in IMAP subfolders were refused and ICS did
  not download the FAI messages kept in openchangedb (both done, below).
- The libcheck openchangedb suites (LDB and MySQL) fail in their fixtures,
  so the MySQL-only fixes above were verified in the lab, not by a test.

### openchangedb messages in cached mode (2026-12-10)

ICS sent nothing of an openchangedb table, so in cached mode the rules,
views and Quick Steps kept in openchangedb (the FAI messages of a backend
root folder), and the items of openchangedb folders such as Notes, never
reached the user's other PCs. Now:

- Each save of an openchangedb message gives it a change number, as folders
  get one. A message saved before this gets one when ICS first reads it.
- ICS lists the rows of openchangedb tables and sends each message with its
  own properties (`openchangedb_message_get_proptags`): its table only lists
  a folder's. The change key is the server's XID of the change. The
  predecessor change list is the one Outlook uploaded, plus that XID.
- Messages of openchangedb folders can be deleted (RopDeleteMessages and
  cached-mode deletes answered MAPI_E_NO_SUPPORT or MAPI_E_INVALID_OBJECT).
  Each deletion is recorded on the folder (property `0x7FF10102`, the last
  512), so ICS tells the other clients. On MySQL that list needs
  openchangedb migration 3 (`openchange_migrate`), which widens the folder
  and mailbox property values.

- FAI messages of a backend subfolder (views of an IMAP subfolder; IMAP and
  DAV cannot store FAI messages) live in a hidden openchangedb folder of
  their own, named after the subfolder's fid, under the hidden folder
  `OpenChange FAI` of the mailbox root, created with the first one. The
  subfolder's own fid never gets an openchangedb record, and webmail never
  sees them. A deleted subfolder leaves its holder behind.
- openchangedb now keeps PT_CLSID properties (base64 of the 16 bytes, as
  PT_BINARY). A view's CLSID (`0x68330048`) was dropped on save, so a new
  OST downloaded the view without it and Outlook crashed opening the folder.
- A string property is stored under a string name only. Its id alone picked
  the first name in the table, so a navigation link's group name
  (`PidTagWlinkGroupName`, `0x6851001F`) was saved as the multi-valued long
  `PidTagScheduleInfoMonthsTentative` and read back as one: every new OST
  found no link in its group and added the Common Views links again. Rows
  saved before: `UPDATE messages_properties SET name='PidTagWlinkGroupName'
  WHERE name='PidTagScheduleInfoMonthsTentative'` (MySQL backend).
- The folder properties that name the view a backend subfolder shows
  (`PR_FOLDER_XVIEWINFO_E`, `PidTagExtendedFolderFlags`) live on the same
  holder: the IMAP backend dropped them, so a new OST got the subfolder's
  view but did not select it. GetProps and the hierarchy rows read them back.
- Moving an openchangedb message to another store in cached mode (deleting a
  Note to Deleted Items) is refused as for a backend message: Outlook copies
  it, and it leaves openchangedb, recorded for the other clients.
- On MySQL, a message's PidTagSubject (never stored: Outlook saves the
  prefix and the normalized subject) is their concatenation, so a Note
  downloaded by another client keeps its title.

Left: the properties RopSynchronizationConfigure excludes are not filtered
out of an openchangedb message's own.

## Stage B: Outlook server rules as Sieve (2026-11-13)

Branch `stage-b` (spec `docs/superpowers/specs/2026-11-13-stage-b-outlook-rules-sieve-design.md`,
plan `docs/superpowers/plans/2026-11-13-stage-b-outlook-rules-sieve.md`): rules Outlook
saves on the Inbox (`RopModifyRules`) run at delivery in Dovecot, with Outlook closed.

- The rules live only in the user's Sieve script `outlook` (`~/sieve/outlook.sieve`),
  written through ManageSieve as the master user and never made active. Each rule keeps
  its MAPI properties as a `# rule <base64 NDR>` line, followed by the Sieve that runs it;
  `RopGetRulesTable` reads them back from the same script. Hand edits are overwritten.
- SOGo keeps its own active script; neither side touches the other's. The Outlook script
  runs first (`type = before`), so a rule with "stop processing rules" also skips SOGo's.
- Translated: subject/body/from/to/cc text, "from"/"sent to" people, importance; move,
  copy, delete (to the Trash, never discarded), mark as read, flag, forward (as a
  redirect), stop. Anything else (templates, forward as attachment, "only to me") is
  kept with `ST_ERROR`, which Outlook shows as a rule in error. Client-only rules are
  stored and run by Outlook as before.
- Other folders keep the old behaviour (rules accepted and dropped).

Production prerequisites:

- Dovecot (Pigeonhole) with ManageSieve on loopback and, after the global before-scripts:

  ```
  sieve_script outlook {
    type = before
    driver = file
    path = ~/sieve/outlook.sieve
  }
  ```

  A user without the file delivers normally (checked in the lab).
- smb.conf, only when the defaults do not fit: `mapistore:sieve_host` (default
  `127.0.0.1`, loopback only), `mapistore:sieve_port` (default `4190`). The master user
  and password file are the IMAP ones; STARTTLS is always used.

Outlook acceptance (lab, Outlook 2019 classic over MAPI/HTTP, account `teste`, 2026-11-13):

1. "Always move messages from ana" to StageB: shown enabled after an Outlook restart;
   mail from ana is filed in StageB by Dovecot with Outlook closed.
2. Subject "apagar", "delete it" and stop: mail lands in Trash; mail matching no rule
   stays in INBOX.
3. Editing rule 1's folder to Archive and deleting the "apagar" rule rewrite the script.
4. "Forward as an attachment" is stored with `ST_ERROR` and no Sieve; the other rules keep
   running. Outlook 2019 does not mark the rule in its dialog.
5. A SOGo filter (subject "sogofiltro" to Junk) is saved by SOGo as its own active script;
   both run, the Outlook one first, and saving rules in Outlook leaves SOGo's script alone.

Fixed during acceptance:

- Restrictions on the rules table did not see rule columns, so Outlook (which restricts by
  `PidTagRuleProvider` before reading) showed no rules.
- "Delete it" is a move to Deleted Items, whose FID only openchangedb knows: the move
  target falls back to openchangedb's MAPIStore URI.
- Rule ids were max+1 and came back after removals. Outlook's client rules stream (an FAI
  message that outlives profiles) still named an old id, so it asked to remove a rule that
  by then was another one, and kept re-adding a client-only rule. Ids now come from the
  indexing ID counter, and removing an id that is not there is a no-op.

Known limits:

- Outlook itself makes rules with "flag", "mark as read" or "reply using a template"
  client-only (it warns so), as with Exchange; they never reach the server, although the
  translator handles flag and mark as read for other MAPI clients.
- "Forward" and "redirect" become a Sieve `redirect`, also to outside addresses; limit it
  where Exchange admins would (Dovecot `sieve_max_redirects`, Postfix policy).
- Scripts written before the id fix keep their small ids; on the lab the script was reset
  and Outlook's "keep the client rules" prompt re-sent them.

## M5: Outlook sees mailbox changes without a restart (2026-11-16)

Branch `m5` (spec `docs/superpowers/specs/2026-11-13-m5-notifications-design.md`, plan
`docs/superpowers/plans/2026-11-13-m5-notifications.md`): a change made outside Outlook (SOGo,
a phone, a Sieve rule, SMTP delivery) reaches an open cached-mode Outlook in seconds.

- **Detection (Rust, `mapihttpd/src/imapwatch.rs`):** one IMAP connection per user with a live
  session, as the Dovecot master user on loopback, started at Connect. `NOTIFY` (RFC 5465) STATUS
  and MailboxName events, coalesced for 1 s; without NOTIFY, LIST-STATUS every 60 s. After a
  dropped connection it reconnects (1 s to 60 s backoff) and reports what changed meanwhile.
- **Delivery (C, `emsmdbp_notify.c`):** Outlook keeps a deep hierarchy table open on the
  mailbox root. A changed folder goes out as RopNotify TableModified with the folder's row
  (Outlook synchronizes the folder when its PidTagLocalCommitTimeMax is newer); the pending flag
  wakes the session's NotificationWait.
- **Folders added, renamed or deleted:** the row added or deleted alone is not enough, Outlook
  leaves it to its next hierarchy synchronization. The parent folder (the IPM subtree for a
  top-level mailbox) also goes out with a PidTagHierRev newer than any before, kept in the
  session: that makes Outlook synchronize the hierarchy at once.
- **Hierarchy synchronization reports deletions:** a whole-mailbox walk that met every folder
  reports as deleted each folder the store indexed whose fmid and URI it did not meet
  (`list_folders` on the indexing backends). This also removes folders deleted while no session
  watched them, and folders Outlook learnt from a notification only. Not "in IdsetGiven but not
  met": Outlook's IdsetGiven holds folders it created with its own reserved IDs that the store
  never kept, and deleting those makes Outlook recreate them on every synchronization.
- **A folder gone from the backend** that Outlook still synchronizes answers
  `MAPI_E_NOT_FOUND` to RopSyncConfigure; it aborted the whole daemon before.

Outlook acceptance (lab, Outlook M365 classic 16.0.19127 over MAPI/HTTP, account `teste`,
2026-11-16, Outlook not restarted; server changes made with `doveadm`, which is what SOGo does
over IMAP; each shown within 30 s):

1. New mail by SMTP: in the Inbox.
2. Mail from ana filed by the Outlook rule (Sieve) into Archive: Archive's count went 3 -> 4.
3. Read and flag changed on the server: Archive back to 3 unread, Inbox message flagged.
4. Message moved to Inbox/Clientes and another expunged: both left the Inbox list.
5. Folders: subfolder and top-level folder created, renamed and deleted; one created 2 s after
   Outlook reconnected; one deleted while the daemon was down (gone on reconnect).
6. After `doveadm kick` of the watcher's IMAP connection: new mail still shown.

Limits:

- A folder deleted from the store keeps its index row, so it goes out as deleted on every
  whole-mailbox synchronization (Outlook ignores IDs it does not hold).
- The newer PidTagHierRev lives in the session only (otherwise it is the creation time of an
  openchangedb folder, and absent for an IMAP one); a new session begins with a full hierarchy
  synchronization anyway.
- Folders Outlook uploads itself (RopSyncImportHierarchyChange) with no PidTagContainerClass were
  answered with success but never stored; fixed (they are now kept natively in openchangedb).
  Those lost before the fix stay only in the Outlook caches that made them; a new OST does not
  bring them back (checked on the lab: the reset Outlook synced with no errors).
- C code that logs with printf wrote to a block-buffered stdout under systemd, so those lines
  reached the journal late and cut in 4 KiB pieces; stdout is now line-buffered.
- One watcher per user on the C worker thread; the cost per change is one folder property read
  per open deep hierarchy table.

## M6 slice 1: Outlook contacts in SOGo over CardDAV (2026-11-18)

Branch `m6-contacts` (spec `docs/superpowers/specs/2026-11-17-m6-contacts-carddav-design.md`, plan
`docs/superpowers/plans/2026-11-17-m6-contacts-carddav.md`). Lab acceptance on 2026-11-18 with
Outlook 16.0.19127 (classic Microsoft 365, cached mode) on the terminal server test host, account `teste@`:

| Test | Result |
| --- | --- |
| 1 Existing contacts, photo, list and books appear; books created on either side appear on the other | Pass |
| 1b A webmail list expands to its members in a new mail; a group made in Outlook is a VLIST in SOGo | Pass |
| 2 Create, edit and delete in Outlook reach SOGo (delete: Outlook's refused move to Deleted Items falls back to copy + delete) | Pass |
| 3 Create, edit and delete in webmail reach an open Outlook in about a minute | Pass |
| 4 A phone-only field (`X-` line, pager number) survives an Outlook edit | Pass |
| 5 Offline: different fields on both sides are both kept; the same field: the later edit wins, the other value is a NOTE line, and the merged card reaches the Outlook that uploaded | Pass |
| 5 Offline delete in Outlook (+ webmail edit) | Pass on 2026-11-23: an unedited contact goes from SOGo; one edited elsewhere stays in SOGo and comes back to that Outlook in about a minute (its copy also in Deleted Items) |
| 6 SOGo stopped: mail keeps working; a contact created meanwhile stays in Outlook and is uploaded on the folder's next sync | Pass |
| 7 TOTP enabled: DAV accepts the plain password (webmail asks for the code) | Pass (DAV bypasses the second factor, SOGo's behaviour) |

The password never appears in the journal. Fixed during the acceptance (all with tests):

- the backend sends a User-Agent: SOGo 5.12 leaves lists and extra books out of listings
  for a client without one (`0e32dcca`);
- fingerprints were kept in memory only (the indexing URL was read from the wrong field), so
  merge bases were lost on every restart (`3c021bc3`);
- a backend without `create_root_folder` hid the ones loaded after it, so folders Outlook
  creates failed once the dav backend was installed (`2eedba61`);
- a store that is down answers uploads with a network error, so Outlook retries instead of
  filing the item under Local Failures (`9ca72839`);
- contacts carry what Outlook's contacts address book needs (address-book provider
  properties, original display names and entry IDs, subject) (`148bcae3`);
- an offline edit Outlook uploads by reopening the contact (no PredecessorChangeList) merges
  from the version Outlook had been given, not the one current at the reopen (`2e5e5fe3`);
- the merged card is a change after Outlook's own, so it reaches that Outlook (`1ca463c8`),
  and a session's first CardDAV poll runs at Connect, so a change made while the session
  starts is notified (`b84e9af3`).

Fixed on 2026-11-23, reproducing the open case in the lab (`807cd4cd`, `80f75b3f`):

- an offline delete never reached SOGo: Outlook uploads it as a move to Deleted Items, the IMAP
  store refuses it and Outlook only copies the contact. A refused move now tells the source
  store the message left; the dav backend deletes the version the move's PredecessorChangeList
  names, so one edited elsewhere since is kept;
- SOGo 5.12 ignores If-Match on DELETE (204 on a stale ETag): every delete went through, edits
  elsewhere included. The backend checks the current ETag before deleting;
- Outlook never shows again an ID it deleted, whatever its change number: a contact kept against
  Outlook's delete comes back under a new ID, and the poll tells the session;
- a list with no members gave empty multivalued member properties, and Outlook failed the
  whole Contacts sync (E_INVALIDARG): no contact reached it until the list was gone;
- a session's first poll was skipped until Outlook registered its notification table, so a
  contact created in that minute became the starting state and was never notified.
- the extra books could not be opened by ID from the store (their parent was worked out by
  cutting the URI to `dav://contacts/`), so Outlook's sync of them failed on every session
  (0x8004010F in Sync Issues) and their contacts never reached it. emsmdb now asks the backend
  for the parent when the URI does not give one, and maps it to the folder Outlook knows.
- a change in an extra book reached Outlook only when a session started: the poll notified the
  book's row, but the row lacked PidTagHierRev, PidTagFolderFlags and PidTagDeletedCountTotal
  (emsmdb fills them for provisioned folders only), and Outlook ignored it. The dav backend now
  gives them; a contact created in webmail in an extra book reaches an open Outlook live.

Open:

- an online delete (ImportDeletes, no PredecessorChangeList) still names the version Outlook
  was last given; per client, a PC that was given version 2 and deletes it deletes version 2;
- the indexing still allocates a second fid for some folders (also seen for IMAP folders before
  M6).

Closed since: a contact given a new ID reaches the other open sessions through a per-book local
change count folded into the poll state (2026-11-23); a contact saved while SOGo is down goes
up as soon as SOGo is back, since the poll reports the books it could not list before; a list
member gets its name without the ` (address)` Outlook adds (both 2026-12-10).


## M6 slice 2: Outlook appointments in SOGo over CalDAV (2026-11-24)

Branch `m6-calendar` (spec `docs/superpowers/specs/2026-11-23-m6-calendar-caldav-design.md`, plan
`docs/superpowers/plans/2026-11-23-m6-calendar-caldav.md`). Configuration is `mapistore:dav_calendar_url`
([MAPIHTTP.md](MAPIHTTP.md#caldav-calendar-m6-slice-2)); it needs libical with `--enable-mapistore-dav`.

What it does:

- every SOGo calendar is an Outlook calendar folder (`personal` is the default Calendar);
- appointments in both directions: subject, location, start/end with time zone, all-day, body,
  reminder, busy status, private flag, categories;
- recurring series (daily, weekly, monthly by day and n-th weekday, yearly; end by count, date
  or never) with exceptions and deleted occurrences, each exception an embedded message;
- invites (an event with attendees) are read-only except reminder, categories, busy status,
  class and description; Outlook's other edits to them are refused;
- field-by-field merge as in slice 1; a true conflict keeps the later edit and writes the other
  value as a conflict line in the description, also for series rule vs. exceptions;
- a series SOGo can hold but this slice cannot map (RDATE, several RRULEs, a rule that cannot be
  expanded) is shown with an "unsupported series" line and is not written back.

Known shortcuts (`shortcut:` comments under `mapiproxy/libmapistore/backends/dav/`):

- an exception's embedded message has no recipients, and its MID is the series' MID;
- an exception that names no original start is dropped; exceptions beyond 55 years of a daily
  series are treated as stale;
- a dismissed reminder is told apart from "reminder off" by the signal time (absent or "never",
  the stored reminder's); absolute and `RELATED=END` triggers read as no reminder;
- an override's merge base is its row for the version Outlook was last shown, not the version its
  PCL names;
- a floating series reads values of other zones as UTC, and a floating DTSTART gets a UTC
  RECURRENCE-ID;
- monthly day 29-31 means "or the last day" in Outlook while iCal skips such months;
- the ANSI copy of an exception's text is Latin-1 only (Outlook reads the Unicode copy);
- time zones: the server's zone is described as the fixed offset it has at the event's date;
  RDATE as DATE, UTC or PERIOD is not read; one standard and one daylight change per year; only
  the relative (n-th weekday) rule form is accepted from Outlook; a multi-year rule assumes its
  own previous rule;
- an edit landing between the GET and the DELETE is lost (a server that honours If-Match closes it);
- the server's listing order is taken as stable; another session open on the same calendar keeps
  the old ID until it ends; tdb indexing keeps fingerprints in memory only;
- reminders: a dismiss is kept as `ACKNOWLEDGED` (RFC 9074) on the alarm; a series' next reminder is
  its first occurrence after that and after the series was last written (`LAST-MODIFIED`), so a
  series made elsewhere does not come with an overdue reminder;
- online mode: search folders (Reminders, To-Do, Contact Search) are created native in openchangedb
  and stay empty (their criteria are kept in memory and not run), so online Outlook shows no
  reminders.

The branch passed `.build/labcheck.sh` (26 checks, all but `check-mysql-live`, which needs a
database) at `e3e03351` and runs on the lab. Acceptance with Outlook (lab, terminal server, Outlook M365
classic 16.0.19127, `teste@`, 2026-11-30 and 2026-12-01; "phone" is a CalDAV client writing to
SOGo):

| Test | Result |
| --- | --- |
| 1 Existing events and every calendar appear in Outlook at the right hour; a calendar created on either side appears on the other | ok: events at the right hour (Lisbon 10:00 shows 07:00, all-day, series); a calendar created in SOGo appears; one created in Outlook (online) is a new SOGo calendar with its name (2026-12-04) |
| 2 Outlook create/edit/delete (single, all-day, series) reaches webmail and phone | ok: create (cached and online), rename and delete of single events reach SOGo; for a series (online, 2026-12-04): rename, a new time (its exceptions go, as Outlook warns), deleting the series or one occurrence, and dragging one occurrence to another day all reach SOGo |
| 3 Webmail/phone create/edit/delete reaches Outlook in about a minute | ok: create, rename and delete from a CalDAV client reach Outlook within about a minute (2026-12-04). Online mode: the open view is read again but Outlook draws the change when the calendar is opened again |
| 4 Weekly series from the phone; one occurrence moved and another deleted in webmail match in Outlook, and the reverse | ok for moved and renamed occurrences both ways; an occurrence deleted in Outlook is an EXDATE in SOGo (2026-12-04) |
| 5 A phone-only alarm and an `X-` property survive an Outlook edit; an invite keeps its attendees after an Outlook reminder change | ok for the alarm and the `X-` line: an Outlook rename keeps both, the alarm shows as the reminder (2026-12-04); the invite case covered by `check-dav-backend` |
| 6 Offline conflicts: move vs. rename keeps both; both move, the later wins and the other time goes to the description; delete offline + webmail edit keeps the event | Pass on 2026-12-04 (cached-mode profile, Work Offline): offline move + server rename kept both; offline delete + server rename kept the event (it comes back to Outlook); both move: an offline Outlook edit counts at its upload (below), so it wins over a server edit made while Outlook was offline, the server's time in the description, the same on every run |
| 7 SOGo stopped: mail and contacts keep working, Calendar errors cleanly | ok: the daemon stays up, Inbox works, the calendar opens empty with no error dialog and is whole again once SOGo is back (2026-12-04) |

Meetings (2026-12-01): an invite from another SOGo user shows in Outlook with its organizer and the
Accept/Tentative/Decline ribbon; Accept reaches the organizer (SOGo shows the attendee ACCEPTED).
Outlook's Accept deletes the item and writes it again as a new one: the backend keeps the deleted
meeting and writes it back with its organizer and attendees, then the answer (two PUTs, since SOGo
passes an attendee's answer on only when it changes an event it has).

Outlook in online mode (Cached Exchange Mode off, 2026-12-01) works: Inbox listed and messages
open, contacts listed, calendar month and list views (series, moved occurrence), a new
appointment reaches SOGo. What it took: table rows carry PidTagInstID/PidTagInstanceNum, table
cursors (SeekRow end, backward QueryRows), search folders at the mailbox root and their criteria,
FindRow and Restrict on native tables, native tables sorted, owner access/rights on DAV folders and
the appointment properties Exchange always gives.

Online answers and restarts (2026-12-04, lab, Outlook online): "Accept, send the response now" on a
meeting reaches the organizer as one message with a `text/calendar; method=REPLY` part and the
organizer's copy shows the attendee ACCEPTED (SOGo's own notice is off for that user, see
[MAPIHTTP.md](MAPIHTTP.md)). Fixed on the way:

- an open online view is read again from the backend when its folder changes: the table applies its
  restriction again, so an answered meeting (new MID, the old one gone) no longer empties the
  calendar view;
- change numbers are kept in the indexing table (`change:<uri>` rows), so a daemon restart no longer
  makes cached-mode Outlook download calendars, contacts and the inbox again;
- a meeting answered online keeps one older MID (`#was`) at most, and none once it is gone;
- a series' ClipStart/ClipEnd use the offset of their own day (a series from summer into winter time
  lost an hour at its end).
- a table read that meets an item replaced since the table was built (Outlook's own open of the
  answered meeting syncs the folder) reloads the table once instead of returning no rows;
- Calendar Properties > OK no longer shows "An error occurred when setting schedule permissions":
  permissions set on an openchangedb folder (the free/busy folder) are accepted and not kept.

Series in Outlook online (2026-12-04, lab):

- a series with exceptions opens (Open Series, Open Occurrence) instead of "Could not open one or
  more attachments": Outlook opens no exception of an attachment table whose rows have no
  PidTagMid, so attachment rows now give their position as one;
- a new series time works: Outlook deletes the exceptions first (RopDeleteAttach, now handled; DAV
  lets the pattern saved next drop their overrides), and the OpenEmbeddedMessage reply of an
  exception with a subject now has the size it takes on the wire (a short one made the server
  refuse the whole request, and Outlook said the item "cannot be saved to this folder");
- a move of items into their own folder succeeds and changes nothing;
- a request the server refuses, or an Execute that fails, is logged at level 1.

Offline conflicts in cached mode (2026-12-04, lab): Outlook replays an offline edit of an
appointment as OpenMessage, SetProperties and SaveChangesMessage, with no
PidTagLastModificationTime (only the appointment's own times), so its edit counts at its upload.
The server's edit time was LAST-MODIFIED (calendar) or REV (contact), else when this process first
saw the ETag; a CalDAV client need not write either, so a server edit made while Outlook was
offline could look as new as the upload and win or lose by timing. The merge now asks the server
for DAV:getlastmodified (SOGo writes a numeric UTC offset there) before falling back to the ETag.

Lab deployment note: `make install` does not install `liboc_emsmdb.so`; copy it from
`mapiproxy/servers/` to the library directory and restart the daemon.


## M6 free/busy: colleagues' availability when scheduling (2026-12-09)

Branch `m6-freebusy`. Outlook asks for free/busy over EWS, not MAPI: `POST /EWS/Exchange.asmx`
`GetUserAvailability` is now served by mapihttpd (`ews.rs`, same Basic login as `/mapi/`). Each
mailbox's busy times come from the CalDAV free/busy of SOGo (a VFREEBUSY request on the
organizer's schedule outbox) through a new mapistore `freebusy` operation; `Detailed` and
`MergedOnly` views, working hours, and suggestions (one result per day) are answered.

What Outlook needs, found in the lab with M365 Outlook 16.0.19127:

- Autodiscover must announce EWS in an EXHTTP protocol block (`<Type>` as an element, a `<Server>`,
  `ASUrl`/`EwsUrl`/`OOFUrl`), as Exchange 2019 answers MAPI/HTTP clients. With EXCH/EXPR blocks only
  the Room Finder asks; the Scheduling Assistant grid shows "No information" without any request;
- the response must use the Exchange namespaces as Exchange writes them (types unprefixed, with
  their own `xmlns`): with a `t:` prefix the Room Finder drops the answer;
- NSPI gives users PidTagAddressBookHomeMessageDatabase and PidTagAddressBookObjectGuid.

Acceptance (lab, Outlook cached mode): a new meeting with a second lab user shows that user busy in
the grid at the time of an event created for them in SOGo webmail. The other calls Outlook makes
around it get fixed answers: no room lists, mail tips off (GetServiceConfiguration) and none per
recipient (GetMailTips), out of office off (GetUserOofSettings; this server keeps no OOF state).
Any other EWS request is a 400, logged with its operation name.

After a daemon restart Outlook needs no restart: the request in flight gets "context not found" (10)
and Outlook binds again (NSPI) or connects again (EMSMDB) by itself. A dialog open at that moment,
such as the address book, can show "The connection to Microsoft Exchange is unavailable" once.
## Status on 2026-10-28

The complete default native build and selected Python components now build/run with modern
Debian dependencies. The complete server and Outlook interoperability are
**not yet validated**. This is a recovery milestone, not a production release.

Validated locally with Debian 13, GCC 14.2.0, Autoconf 2.72, Automake/aclocal
1.17, Samba/PIDL 4.22.10, Python 3.13.5 and MariaDB 11.8.6:

- Autoconf bootstrap and configure complete. Python 3.11+ replaces Python 2 in
  configure, using sysconfig through `AM_PATH_PYTHON`, and the Python embedding
  header/link probe passes.
- `make -j2 all` succeeds in a fresh source-only copy. The standalone tools use
  checked Samba utility declarations, C++ objects wait for generated headers,
  and OCPF/C++ SONAME links are built before their consumers. Ten CLI help
  commands also pass without missing symbols or libraries.
- With reference fixtures installed into a private prefix and a temporary
  profile database, `mapitest --no-server` reports **30 passes, no unexpected
  failures and one known expected LZXpress recompression failure**. Exact
  Outlook compression-byte parity remains unresolved.
- `make check-propsdump` covers capture ownership after parser destruction,
  failed ROP replies, invalid indices and truncated files with generated NDR.
  It passes natively and with ASan/UBSan (local leak detection disabled).
- `libmapi.so.2.3` compiles, links and loads without unresolved symbols.
- `make check-libmapi-modernization` passes: request/reply NDR round trips,
  malformed array rejection, restriction union switches, and the **8 existing
  Check tests** for libmapi properties and IDSETs.
- The current Python validation (2026-10-28) passes **30 Python tooling/socket
  tests** and **25 Python runtime tests**. Socket tests were run outside the
  restricted sandbox; SQL used a fresh private MariaDB directory and a UNIX
  socket with TCP disabled. The daemon was stopped and its data removed.
  Runtime tests exercise disposable LDB files, real SQL schema upgrades and
  rollbacks, Unicode LDIF, failed-import rollback, and administration CLI help.
- Incremental `make -q libmapi` succeeds without rebuilding generated protocols.
- `libmapiproxy.so.2.3`, `libmapistore.so.2.3` and `libmapiserver.so.2.3`
  compile and load together after libmapi.
- The main RPC module, `mapiproxy/dcesrv_mapiproxy.so`, now compiles, links and
  loads with Samba 4.22.10. `make check-mapiproxy-rpc` exercises its registered
  callbacks and real Samba state APIs with synthetic authentication tokens and
  a substituted outgoing connection. This does not start or authenticate a
  network server.
- `mapiproxy/dcesrv_asyncemsmdb.so` now builds, loads and initializes with current
  Samba. `make check-asyncemsmdb` passes its isolated asynchronous lifecycle
  checks. The pack plugin also builds and passes `make check-mpm-pack`.
  The cache plugin also builds and passes `make check-mpm-cache`.
  `make mapiproxy` now also builds the default NSPI, EMSMDB and RFR servers.
  The NSPI and EMSMDB modules load without preloading support libraries;
  `make check-nspi check-emsmdb` passes the focused server/backend checks.
- `make check-mapiproxy-registries` passes for module/server/backend ownership,
  table growth, duplicate backend registration, all three allocation failure
  stages, session identity and destructor/refcount behavior. AddressSanitizer,
  UndefinedBehaviorSanitizer and LeakSanitizer also pass these checks.
- A separate source-only copy under `.build/native-validation` also builds and
  passes the native checks, and its library loads successfully. Generated files
  from the working tree were not copied into that validation build.

CI covers the native build on Debian 13, Python tooling on 3.11 and 3.13,
and runtime tests with distribution Samba bindings and a MariaDB 11.8 service.
All four jobs passed for commit ee10e26e in
[GitHub Actions run 40725147679](https://github.com/R4P0S1T0/openchange-next/actions/runs/40725147679).
Later commits need their own reviewed workflow results.

The complete focused native check set also passes locally with AddressSanitizer,
UndefinedBehaviorSanitizer and LeakSanitizer outside the sandbox. Earlier
per-block notes below record the initial detect_leaks=0 runs; the current
out-of-sandbox run closes that local leak-check restriction for these harnesses,
not for live server workloads.

## What changed

The top-level hand-maintained Makefile no longer initializes Automake's build
rules, which required an unavailable `compile` helper. Bootstrap tool overrides
are supported, obsolete Autoconf macros were replaced, and generated IDL file
dependencies now point to their actual `gen_ndr/` paths.

Samba feature probes select the Kerberos policy names and setter signature,
NDR flag type, array accessor signature and switch token accessors. The custom
NDR parser propagates current accessor errors and allocates reply reference
pointers when requested. Internal-only MAPI memory types no longer create NDR
table entries for serialization functions that never existed. Legacy feature
branches remain in the code but were not validated against Samba 4.1.18.

Provisioning, mailbox/migration modules and the five `setup/openchange_*`
commands now import/run with Python 3. The SQL manager handles an initially
unset version, quotes validated table identifiers, and checks exact table names
rather than LIKE wildcards. Tests opt into a database endpoint explicitly and
create/remove unique `openchange_test_*` databases.

UNIX socket transfer uses Python's public sendmsg/recvmsg APIs, adopts received
descriptors, preserves socket family, and closes descriptors on invalid input.
Tests cover real transfer between processes and repeated transfers without fd
leaks. This utility port does not port the entire RPC-over-HTTP service.

## Run the checks

A read-only prerequisite inventory needs only Python's standard library:

```sh
python3 script/doctor.py
python3 script/doctor.py --json
python3 script/doctor.py --strict
python3 -m unittest discover -s testsuite/modernization -v
```

The doctor installs nothing. Default mode returns 0 even on an unprepared
machine; `--strict` returns 1 for missing, incompatible, unchecked or unverified
prerequisites. Configure still performs the actual header/link checks. The
Samba release is read from `samba/version.h`, because `samba-hostconfig.pc`
reports its library API version (0.0.1), not the Samba distribution release.
The historical full-server baseline remains 4.1.18 in `script/samba4_ver.sh`;
4.22.10 has only been validated for the subset listed above.

For Python runtime tests, install the distribution's Python Samba bindings and
MySQLdb driver, then generate the named-property data:

```sh
libmapi/conf/mparse.pl --parser=mapistore_namedprops_python --outputdir=python/openchange/migration/ libmapi/conf/mapi-named-properties
PYTHONPATH=python /usr/bin/python3 -m unittest discover -s python/openchange/tests -v
```

SQL tests are skipped unless an endpoint is explicitly provided. Against an
isolated test server, set `OPENCHANGE_TEST_MYSQL_SOCKET`, or
`OPENCHANGE_TEST_MYSQL_HOST` and optionally `OPENCHANGE_TEST_MYSQL_PORT`.
Credentials use `OPENCHANGE_TEST_MYSQL_USER` (default root) and
`OPENCHANGE_TEST_MYSQL_PASSWORD`. The account needs permission to create/drop
its disposable `openchange_test_*` databases. No production configuration is
read as a fallback.

For the native library, the full dependency recipe and pinned PIDL archive
checksum are in [.github/workflows/modernization.yml](../.github/workflows/modernization.yml).
With those prerequisites on PATH:

```sh
./autogen.sh
./configure --with-samba=/usr
make -j2 all
make check-propsdump
make check-binary-properties check-property-blobs check-recipient-blobs
make check-libmapi-modernization
make check-ocpf-lexer
make check-mapiadmin
make check-mapiproxy-registries
make check-mapiproxy-rpc
make check-nspi check-emsmdb
make mapiproxy
make check-mpm-pack
make check-mpm-cache
make -q libmapi
```

Use `AUTOCONF`, `AUTOHEADER`, `ACLOCAL`, `ACLOCAL_PATH`, `PYTHON`,
`PYTHON_CONFIG`, `PKG_CONFIG_PATH`, `CPPFLAGS` and `LDFLAGS` for custom prefixes.
Python modules installed outside the interpreter's search path require the
corresponding `PYTHONPATH`.

## Server support recovery

Module, server and storage-backend registration now uses talloc-owned copies
rather than the old realloc/abort allocation helpers. Allocation failures return
an error without losing prior entries or leaking partial copies. Backend name
copies remain valid when the caller's buffer changes, and duplicate backend
registration remains idempotent.

Session identity uses the current `dcesrv_server_id` accessor when available,
with a feature-probed legacy fallback. The session comparator previously had a
misplaced parenthesis, comparing zero bytes and rejecting every session. It now
compares all identifier fields (including unique_id when present) and context
IDs. Tests cover mismatches and reference/destructor behavior.

Module configuration uses Samba's public list API. An explicit
`mapiproxy/samba_compat.h` boundary declares the remaining exported string-list
ABI functions absent from installed headers; their signatures and basic list
operations are checked against Samba 4.22.10. This is a compatibility boundary,
not a claim that all private Samba dependencies have been removed. The native
registry test isolates the storage error setter; it does not load plugins,
execute SQL operations or dispatch RPC requests.

The GCC 14 link failure from `nil_string` being defined in a shared header is
fixed with an extern declaration and one existing definition. Missing system
includes and generated notification integer-format headers are also repaired.
The indexing backend uses the declared multibyte-safe string replacement API.

Run the new native checks after configure:

```sh
make check-mapiproxy-registries
make -W testsuite/modernization/registry_smoke.c check-mapiproxy-registries CC='gcc -fsanitize=address,undefined -fno-omit-frame-pointer'
```

LeakSanitizer required execution outside the tracing sandbox for local
validation. No sanitizer options were disabled to obtain a passing result.

## Main RPC module recovery

The bind callback now uses Samba's connection-context signature. Per-call state
is initialized only after the authentication gate, using Samba's connection
state API, which separates presentation contexts, authentication contexts and
principal SIDs. The state is owned by the presentation context so its Samba
registry entry and outgoing pipe are removed when that context is freed.
NSPI hooks use the same lookup and keep the saved Exchange name under that
state's ownership.

Outgoing connections are opened on the first authenticated request; the old
`delegated_auth` option no longer controls connection timing. Delegated
credentials are borrowed from the current authenticated call rather than
cached from bind. Remote association IDs are kept separately in Samba's
principal/interface association state, reused across connections, and never
written into Samba's local association group. Failed connections remain
retryable; zero or changed remote IDs are rejected.

The module also uses current packet logging, endpoint registration, module
initialization and generated server initialization signatures. Interface
structures are zeroed before callback assignment, the UUID lookup's inverted
comparison is corrected, and a shutdown callback is provided. Configure detects
and links `dcerpc-server-core` for the state APIs. These server changes target
Samba 4.22.10; they have not been tested with historical Samba/PIDL versions.
Enable `mapiproxy` explicitly in `dcerpc endpoint servers`; the obsolete,
inactive configuration-default hook has been removed.

The remaining private client fields (`conn`, `binding` and `last_fault_code`)
are accessed through `SOURCE4_LIBRPC_INTERNALS` in the main module, as Samba's
own `source4/rpc_server/remote/dcesrv_remote.c` does. This is an explicit private
ABI dependency, not a complete move to public APIs.

The new check loads the linked module, registers its interfaces and exercises
bind/unbind, UUID/version selection, anonymous and invalid-opnum rejection,
NDR parsing, state isolation, credential ownership, remote association reuse,
connection failures and retries. The outgoing transport and transport server
ID are substituted; Kerberos/NTLM negotiation and wire-level bind/alter/unbind
remain untested. UndefinedBehaviorSanitizer passes. LeakSanitizer cannot finish
under this session's tracing sandbox (it reports the ptrace restriction), so
no successful address/leak sanitizer result is claimed for this module.
The native checks also pass in a separate source-only build under
`.build/rpc-validation`; no generated files or compiled libraries were copied
from the working tree into that build.

## Asynchronous RPC recovery

The asynchronous module uses current bind/init signatures and the current
`samdb_connect`/`samdb_connect_url` ABI, checked against Samba 4.22.10 source.
The latter remains a private ABI boundary; loading the module does not validate
an actual directory connection. Initialization errors return a failure instead
of aborting, and failed directory initialization releases its temporary context.

Sessions are held in Samba's authenticated connection state, with separate lists
of handles per presentation/authentication context. A session's cached account
name must match the current authenticated account, as recorded by the EMSMDB
producer. A second outstanding wait for the same scoped handle returns busy.
The asynchronous flag is set only after a request and fd handler exist. Each
pending wait uses a cancellable tevent request exposed through the call's
`subreq`, so cancellation, call destruction and unbind release the handler.
Unbind cancels only that presentation context's waits and leaves other calls in
Samba's queue intact. Session teardown closes its nanomsg socket, removes its
resolver registration and releases its storage context, including on failure.

The notification receiver rejects negative/empty reads before NDR parsing,
releases malformed messages, and accepts only the implemented notification
version. Port selection converts the socket's network-order port before
constructing the nanomsg address. A parent-folder helper's uninitialized-value
check is corrected to validate its output pointer. The libmapiserver SONAME
symlink and asynchronous module library dependencies are now built explicitly.
The Samba RPC entrypoint declaration is kept separate from OpenChange's own
no-argument plugin entrypoint contract.

`make check-asyncemsmdb` compiles the real callback code with Samba's state APIs
and tevent, substituting directory/storage backends, nanomsg, RPC reply transport
and the private NDR table registration. Generated debug logging is disabled in
that harness. Checks cover authentication/ownership rejection, missing handles,
directory and setup failures, multiple handles and contexts, busy waits,
malformed reads, completion, cancellation, freeing a pending call, repeat
unbind and resource accounting. Completion is simulated; real notification
delivery, directory/cache connections and network RPC are not exercised.
The actual shared module also loads and initializes without those substitutions.
UndefinedBehaviorSanitizer passes the lifecycle checks; full notification
processing still needs integration tests.
The asynchronous, main RPC, libmapi/NDR and registry checks also pass in the
source-only build under `.build/async-validation`.

## Focused pack/RPC security recovery

The pack plugin now builds without its old raw-payload dump calls. Packing and
unpacking distinguish an absent wrapper from malformed data, check allocation
and NDR failures, and preserve the original request on rejection. Output length
is calculated from serialization with the two-byte header included; it cannot
wrap the 16-bit field. Temporary decoded arrays are bounded by the number of
positions representable by the custom wire format. Calls beyond position 255
remain unpacked, avoiding position truncation.

Unpacking rejects gaps beyond available records, duplicate/decreasing positions,
empty or truncated blobs, multiple/nested wrappers and zero-opnum records.
Decoded arrays must have a terminator within their talloc allocation. Unchanged
payloads retain ownership of their old allocation tree during a transformation.
Configuration accepts complete, distinct opnums and does not load a separate
default Samba configuration. Configuration teardown clears the global pointer.

`make check-mpm-pack` covers serialization round trips, mixed records, 300-call
requests, nested payload ownership, malformed wrappers/positions, length bounds,
bad configuration and allocation failures. The shared plugin loads normally,
and the test also passes with UndefinedBehaviorSanitizer.
Local AddressSanitizer/UndefinedBehaviorSanitizer heap checks also pass with
`ASAN_OPTIONS=detect_leaks=0`: leak detection is explicitly disabled for this
run because of the tracing sandbox. This is not a passing LeakSanitizer check.
CI is configured to run the pack check with address/undefined sanitizers and
the default leak detection, but that CI run has not been executed here.

The RPC parser now respects raw, decoded and output plugin failures and never
invokes decoded hooks after an NDR error. The main RPC smoke test injects hook
failures to verify that processing stops before encoding or dispatch. Native
checks pass in the working tree and the separate source-only validation tree.
This does not complete the review of the underlying NDR parsers, other plugins,
default mailbox servers or dependency security.

## Focused cache recovery

The cache plugin no longer calls removed string-replacement or server-ID
formatting functions. Cache synchronization substitutes the filename in argv
without a shell, exits the child immediately when exec fails, waits for its own
child through EINTR, rejects nonzero/signal exits and marks the stream cached
only after reopening a file of the expected size. The logical stream offset is
preserved so already delivered remote bytes are not repeated after a sync.
Command arguments are no longer printed into the log.

The cache root must be a private directory owned by the service account. File
operations walk relative directory descriptors with `openat` and `O_NOFOLLOW`,
reject parent traversal, directory/file symlinks, hardlinks, FIFOs and mismatched
owners, and set close-on-exec on opened descriptors. New directories use 0700;
new data files and LDB databases use 0600. Cached reopens check file size, and
failed opens do not report success or replace a live FILE pointer. Metadata
database opens reject existing symlinks and hardlinks before LDB connects.

Reads/writes enforce the stream's declared size, validate pointers and offsets,
handle seek/short I/O/flush errors, and support zero-byte operations. Stream
objects are zero initialized. Configuration rejects unsafe roots, missing or
relative sync commands, negative thresholds and incompatible ahead/sync options.
Failed initialization preserves the previous cache, and teardown closes streams
and clears the global cache pointer. It no longer loads an unrelated Samba
default configuration. Selected hook callers now propagate file I/O errors.

Synthetic cache replies are limited to a single bounded ReadStream operation
with a single handle and sufficient output budget. Batches and complex handle
tables are relayed instead. Response arrays are terminated, allocations checked,
and relay is disabled only after a successful local read. Failed remote reads
do not consume their undefined response union. Unknown attachment parents are
left for the server instead of dereferenced by the cache.

`make check-mpm-cache` exercises real temporary files, links, traversal, FIFOs,
permissions, stream bounds, reply serialization, sync success/failure/signals,
exec/fork failure, EINTR, child reaping, literal filename arguments and config
failure/replacement with a disposable LDB. The module loads normally and checks
pass in the separate source-only validation tree. Local address/undefined
sanitizer checks pass with leak detection explicitly disabled for the tracing
sandbox, as described above; a complete LeakSanitizer run remains pending.

The cache is still **not qualified for an enabled integration configuration**.
Request/reply handle mapping and authentication scoping, file namespaces across
accounts/properties, atomic content completion/invalidation and sync-command
timeouts still require review and tests. File hardening alone does not resolve
those protocol and cache-integrity concerns.

## Default address-book and mailbox servers

NSPI and EMSMDB use Samba's current `dcesrv_handle_create/lookup` interfaces.
UUID-only global session lists have been removed. A handle lookup checks the
association, interface, primary user SID and minimum authentication level;
zero wire handles are rejected before lookup because Samba otherwise allocates
a new handle. Backend contexts are owned by their policy handles and released
on disconnect or association teardown. NSPI binds always verify the Exchange
account, including requests with ordinary zero flags.

Both directory providers use the current `samdb_connect`/`samdb_connect_url`
ABI and own their directory connections and event contexts per session.
Directory records used as session owners must contain the authenticated
primary SID. This prevents same-name accounts in trusted domains from being
accepted as local accounts. Disabled, duplicate, missing and malformed account
records fail closed. Connect-as and mailbox delegation are not implemented;
connection DNs and private mailbox logons are restricted to the authenticated
owner. Logon escapes LDAP filters and checks authorization before provisioning.

Mailbox connection replies copy their strings and do not modify the directory
record's legacy DN. Unsupported client versions fail before allocating a
session. Async connection registration walks all endpoint interfaces, cleans up
failed registrations and removes the notification-cache entry and async handle
when the owning mailbox session ends. MAPI handle stores close their temporary
TDB through their own destructor, including partial setup failures.

The custom MAPI NDR parser checks ROP lengths, handle-table alignment and bounds
before subtracting or allocating, checks allocation failures, and retains decoded
arrays and payloads through encoding. Serialization uses buffer-relative byte
counts and checks the declared size. RPC frames validate their version, flags
and encoded/decoded sizes; compressed plus XOR payloads are handled together
without modifying the caller's input. Decompression has a bounded output and
cannot repeat an unconsumed full chunk indefinitely. Property-tag construction
uses unsigned shifts so high IDs remain valid constants with sanitizers.

Mailbox transaction dispatch validates primary and secondary handle indexes,
keeps a reply-owned handle table, returns an explicit unsupported-operation
error and checks response lengths and encoder failures. `EcDoRpcExt2` accepts
one final frame; chained requests remain unsupported. Output capacity is checked
after processing, so a buffer-size failure is not a transaction rollback and
must not be treated as proof that state-changing operations did not run.

`make check-nspi check-emsmdb` uses real Samba policy handles and local LDB/TDB
fixtures. It exercises cross-user/interface/association and authentication-level
rejection, account SID matching, cleanup, setup/registration failures, old
versions, reply encoding, malformed RPC frames and handle indexes, and mailbox
logon authorization before writes. Directory/storage connection factories,
notification-cache transport and selected allocation/process failures are
substituted. This is not an AD, memcached or Outlook integration test.

The default-server, backend, custom NDR and OCPF scanner checks also pass with
AddressSanitizer and UndefinedBehaviorSanitizer in the source-only
`.build/server-validation` copy. The sanitizer build exposed and helped remove
duplicate protocol globals. Local heap/UB checks used `ASAN_OPTIONS=detect_leaks=0`
because LeakSanitizer cannot run under this sandbox's ptrace restriction; this
run does not validate leak detection or the remote CI workflow.

## OCPF reader and shared protocol ownership

The OCPF lexer now builds with current Flex. String tokens belong to the parser
context, have a 16383-byte limit, and reject unterminated strings/comments using
Flex's actual EOF convention. Quoting, Unicode, lifetime, size boundaries and
truncated input have a generated-scanner check in `make check-ocpf-lexer`.
The parser initializes one scanner, checks setup failure and propagates lexical
errors. Other OCPF grammar/numeric/property paths still require review.

RPC modules, pack/cache plugins and libmapiserver link the protocol implementation
from libmapi instead of embedding duplicate copies of NDR tables and routines.
This removes duplicate global definitions exposed by AddressSanitizer. The build
also declares generated headers/version prerequisites for parallel compilation.

## Administration recovery

`libmapiadmin.so.2.3` now builds and loads with the selected Samba baseline.
SAMR calls use the public generic binding-handle API and check both transport
and server status. Connection state, event contexts and policy handles remain
owned by the administration context after individual calls return. Failed
connection setup publishes no partially initialized state.

Creating an existing user returns `MAPI_E_COLLISION` without deleting it.
Metadata strings are copied literally instead of used as format strings, and
passwords are no longer included in debug logs. Password setup uses Samba's AES
SAMR encoder and level 31 with no legacy-cipher fallback. Generated passwords
have at least 32 characters; ordinary account creation no longer disables
password expiry. Session-key copies are wiped before release. Failed creation
rolls back through the exact new account's handle, without resolving a username
again. A rollback RPC can itself fail; the reported account then needs explicit
administrative cleanup rather than being assumed absent.

Configure probes `init_samr_CryptPasswordAES` in the matching Samba private
library. The default private-library directory is Samba's pkg-config libdir
plus `/samba`; split SDK/runtime layouts can set
`--with-samba-private-libdir=DIR`. The encoder declaration was checked against
Samba 4.22.10's `source3/rpc_client/init_samr.h`. This dependency is a private ABI
boundary and must be retested when the Samba package changes. Older controllers
without AES SAMR support are not approved for this administration path.

`make check-mapiadmin` exercises server-error responses, existing-user
preservation, connection ownership, password/metadata failures, literal percent
characters, empty RID replies and exact-handle rollback using substituted RPC
and LDAP transport. A separate check calls the installed Samba AES encoder and
serializes its SAMR request with real NDR code. These checks pass natively and
with ASan/UBSan in the source-only copy (local leak detection remains disabled).
No real directory account has been created or deleted during these checks;
end-to-end administration and LDAP extension still require integration testing.

## Asynchronous notification identity

A new asynchronous wait validates the handle type and nonzero UUID before
using cached state. The cached short account name is then resolved in the local
directory: exactly one enabled Exchange account with an objectSid matching the
authenticated primary SID is required. This prevents a same-named account from
a trusted domain from inheriting the local account's cached session. The real
LDB-backed lifecycle harness covers wrong SID, missing/disabled accounts,
missing account-control attributes, invalid handle type and zero UUID, alongside
completion/cancellation cleanup. Native and ASan/UBSan checks pass; no real
cross-domain authentication has been attempted.

## Packed property and recurrence decoding

The shared property reader now checks every NDR return value and publishes an
offset only after a complete value has been decoded. Multi-value counts are
bounded by the remaining wire bytes before generated code allocates arrays;
string values must contain their one-byte or UTF-16 terminator. Decoded strings,
binary data and nested arrays are owned by the returned value after the parser
is freed. Unsupported types continue to fail rather than guessing their size.

Row assembly uses the same checked path, rejects unknown layout/property flags,
keeps caller column tags immutable and represents absent columns as PT_ERROR /
MAPI_E_NOT_FOUND. A malformed row publishes neither partial properties nor an
advanced cursor. `emsmdb_get_SRowSet` now returns MAPISTATUS and clears cRows on
failure; table, message, recipient and capture-reader callers propagate parser
errors. ModifyRecipients also rejects excess property counts and truncated
layout/error bytes before indexing its property data.

`make check-property-blobs check-recipient-blobs check-propsdump` exercises every
previously supported scalar/array type, every truncated prefix of the fixtures,
large counts, missing columns, invalid flags, allocation failure and real
RPC-capture assembly. The existing recurrence test exposed another lifetime bug:
recurrence dates and exception arrays were copied after their parser had freed
them. Both recurrence readers now allocate nested data under their result,
without the freed-memory copies or additional talloc references. The test checks
nested content and complete result cleanup.

Native and ASan/UBSan checks pass, including the 8 Check tests and EMSMDB boundary
checks; local leak detection is disabled due to sandbox restrictions. The full
source-copy build and 30-case offline client suite also pass (the known expected
LZXpress failure remains). These are local parsing/lifetime checks, not evidence
of live mailbox, recurrence or Outlook interoperability.

## Binary property ownership

The property wrappers for global object IDs, address-book and one-off entry IDs,
folder/message/server IDs, time zones and persistent data now allocate decoded
children under the returned object before freeing the NDR context. Allocation
failure frees the parser as well. SizedXid arrays retain their nested LocalId
blobs across result growth, preserve the old allocation on realloc failure and
clear the output count on failure.

`make check-binary-properties` uses generated binary fixtures, frees the wire
buffer and then reads the decoded nested data. It checks complete result cleanup
and sweeps allocation limits while parsing two XIDs. The existing persistent-data
fixtures also inspect nested elements and cleanup. Native, source-copy and
ASan/UBSan checks pass (local leak detection disabled). This addresses ownership;
all binary property formats still need further semantic and length-limit review.

The fixed-structure binary readers share a small allocation/cleanup path through
Samba's public ndr_pull_struct_blob API. Their exported signatures and talloc
type names remain unchanged. The generated fixture checks also verify those
types, nested ownership and cleanup; calendar and persistent-data fixtures pass
with the shared reader, natively and with ASan/UBSan. This removes roughly 280
lines of duplicated parser setup and error handling.

## Literal recipient directory lookup

ModifyRecipients now escapes the complete legacyExchangeDN before an exact LDB
search. A wildcard, parenthesis or backslash in a supplied name cannot become
filter syntax and select another account. Full and prefix-compressed names are
validated, duplicate matches remain unresolved, and directory errors are
returned rather than treated as successful external-name resolution. Returned
names are copied under the caller before temporary search data is freed.

The real temporary LDB in `make check-recipient-blobs` covers normal and
compressed names, literal filter characters, wildcard attempts, invalid prefixes
and duplicate directory entries. Native/source-copy and ASan/UBSan checks pass,
alongside EMSMDB regression checks. Broader recipient-resolution behavior and
actual directory interoperability remain integration work.

## Property list allocation failures

SPropTagArray_add and SRow_addprop now retain their original pointer and count
when growth fails, reject overflowing counts and return an allocation error.
Row appends no longer copy an uninitialized slot. Message recipient callers
check both appended values and appended column tags and release their unpublished
message if either operation fails. The property-blob harness checks real talloc
allocation limits, unchanged data after failure, replacement without allocation,
invalid array state and count overflow. Native/source-copy and ASan/UBSan checks
pass. Other property-list helpers and callers still need review.

## Persistent property array bounds

The hand-written persistent-data and persistent-element array readers now use
the actual NDR cursor instead of summing untrusted declared sizes. Both enforce
their IDL item-count limits, grow arrays geometrically and publish results only
after complete decoding. Allocation/parse failures release temporary arrays and
restore the caller's memory context and flags. Nested values stay under the
result even when its array moves. Existing sentinel-free arrays remain accepted
at a complete record boundary for compatibility with the historical fixtures.

The binary-property check adds truncated header/payload prefixes, nonzero input
offsets, allocation-limit sweeps and over-limit arrays (100,001 persistent data
records and 10,001 elements). Native/source-copy and ASan/UBSan checks pass,
including the existing 8 Check tests; the complete default build also passes.
This does not validate every binary property's declared-size semantics.

## Organization directory lookup

Organization/group parsing validates nonempty components in protocol order
before subtracting pointers or allocating output strings. Invalid input and
allocation failure leave both outputs empty. Organization lookup requires a
configuration base DN and exactly one matching directory object, handles empty
or duplicate results without indexing them, and copies the actual result DN
instead of trusting an optional distinguishedName attribute.

The EMSMDB backend harness exercises real LDB lookups for missing configuration,
no result, a literal organization containing filter characters, duplicate results,
malformed names and allocation failure. Native and ASan/UBSan checks pass; actual
AD schema/provisioning remains untested.

## Address-book search boundaries

NSPI property searches validate matching property tags and accept only their
supported text/string-array representations before reading the value as text.
Null values and empty arrays fail explicitly; numeric properties are rejected
instead of being reinterpreted as strings. User values and the authenticated
organization name are escaped as LDAP literals. The legacyExchangeDN branch no
longer emits an invalid extra filter clause. Organization filters and temporary
search data are owned by the request, and MID arrays are published only after
all directory records have been mapped successfully.

The real LDB/TDB backend harness covers Unicode/ANSI and multivalue text,
literal wildcard/parenthesis characters, injection attempts, cross-organization
matches, exact legacy DNs, UPN lookup, result limits, malformed restrictions,
TDB-write failures and allocation failure. Native/source-copy and ASan/UBSan
checks pass. Numeric restrictions, additional restriction forms and full
comparison/operator semantics remain protocol work; these tests do not prove
AD's ANR behavior or live Outlook search compatibility.

## Cache RPC table validation

Cache callbacks validate declared handle counts against their allocated tables,
reject missing operation-array terminators and check primary/creation-output
indices before indexing. Replies are matched to requests in order, skipping
Release requests and unsolicited notifications, so repeated opnums no longer
reuse the first request's metadata. The complete correlation is checked before
cache state changes. A changed ReadStream handle bypasses cache writes; read-ahead
rejects malformed reply shapes and stops cleanly on a failed ROP without reading
its absent property union.

`make check-mpm-cache` adds invalid lengths/allocations, missing output slots,
invalid primary/secondary indices, malformed reply arrays and read-ahead failure
cases. A real LDB fixture tracks two OpenMessage operations, checks distinct
returned handles, verifies unchanged state after an invalid second reply and
covers Release/Notify ordering. Native/source-copy and ASan/UBSan checks pass.
Identity/store namespaces, atomic cache publication and sync-command timeouts
remain unqualified; the cache is still not approved for an enabled test setup.

## Cache property file keys

Message and attachment stream paths now include the property tag. Distinct
properties no longer truncate or reuse the same physical file. Reopening a
stored filename requires the exact path computed from its message/attachment
and property metadata; arbitrary or legacy filenames are rejected. These paths
still lack the fully qualified identity/store namespace described above, so
this is not approval to enable the plugin.

The cache harness writes different properties of one message and one attachment,
checks that their bytes remain independent and rejects cross-property filenames.
It also checks a symlink inserted into an expected directory and runs the sync
argv checks with spaces and shell metacharacters in the private root path.
Native/source-copy and ASan/UBSan checks pass. This changes the experimental cache
file layout: an enabled recovery test must start with a fresh disposable cache;
old cache records are not migrated or deleted automatically.

## Build version provenance

The version header depends on Git HEAD and the active branch reference, including
linked worktrees. C/C++ objects depend normally on that header, so moving to a
new commit updates the version compiled into binaries. Unchanged generated
content preserves its timestamp. The generator reads the source checkout's Git
metadata, handles quoted paths and emits escaped string macros; an archive nested
inside another repository no longer inherits its parent's hash.

Eight temporary-repository tests exercise source selection, archives, branches,
detached worktrees, unchanged timestamps, quoting, missing input and the actual
Make rules. The full native build passes in the checkout and source-only copy;
`make -q libmapi` is quiet after the build. Source archives intentionally omit a
Git revision; build/release records must identify their source commit separately.

## Property list copying and deletion

SRow_addprop and SRowSet_propcpy share checked append logic. Row-set copies now
copy the actual property value, preserving string pointers instead of pointing
into the temporary by-value union. Growth failure preserves the affected row's
pointer/count, returns an error and sets GetLastError. Both recipient callers
stop before ModifyRecipients if copying fails. Existing row-set append semantics
(including duplicate tags) remain; earlier rows can already be updated if a later
row fails.

Tag deletion compacts its existing allocation and does not realloc or write past
an exact-sized array when no tag matches. Tests cover deletion under a real
allocation limit, duplicate/removing-all/missing tags, string row-set copies,
append semantics, overflow and allocation failure. Native/source-copy, ASan,
UBSan and LeakSanitizer checks pass, and the offline client suite still reports
30 successes and its one known expected LZXpress failure.

## SQL connection failure and diagnostics

The MySQL connection helper clears failed outputs, validates port digits/range,
checks client/parser/pool allocations and closes a connected client if it cannot
be registered. Closing the pool frees its metadata as well as its connections.
Raw connection strings and password-derived hashes no longer appear in pool or
schema-creation diagnostics. Database creation quotes identifiers by doubling
backticks, as described by
[MariaDB's identifier quoting documentation](https://mariadb.com/docs/server/reference/system-tables/sys-schema/sys-schema-stored-functions/quote_identifier).

`make check-mysql-utils` substitutes only the database driver and selected
allocation/pool failures. It exercises invalid/null URIs, parser allocation,
connection failure, pool reuse/cleanup, quoted identifiers and credential-free
messages. `make check-mysql-live` requires an explicitly selected disposable SQL
host and uses random test database names; it checks real creation/selection,
connection reuse and removal for both normal and backtick-containing names.

Native/source-copy, ASan/UBSan and LeakSanitizer checks pass. The live C check
also passes against a private MariaDB 11.8.6 on a temporary loopback port, with
no fixture databases remaining; the daemon and directory were removed. CI now
includes these checks with its own MariaDB service. Full storage-backend suites,
SQL literal escaping/modes and query-data logging still require review.

## SQL literal encoding and allocation failures

The shared literal escape now protects both apostrophes and backslashes. Pooled
connections explicitly select `utf8mb4` and remove only `NO_BACKSLASH_ESCAPES`
from their session SQL mode. A checked initialization command reapplies that
mode after reconnect, as specified by the [MariaDB Connector/C options API](https://mariadb.com/docs/connectors/mariadb-connector-c/api-functions/mysql_optionsv).
Connection establishment no longer retries `mysql_real_connect` on the same
handle after a missing-database failure: it connects once, then selects or
creates the database. The previous retry lost the initialization command in
the live failure test.

Every current `_sql` call site checks escape allocation failure before formatting
SQL, including list builders, table restrictions and message property writes.
An active message transaction rolls back on that failure. Two previously raw
MAPIStore URI writes now escape their literals, and table usernames are copied
into table-owned storage. The query runner rejects null connections/queries.
This covers the shared escape contract; it is not a complete audit of all SQL,
transaction semantics or database permissions, nor a prepared-statement port.

`make check-mysql-utils` now runs both substituted-driver and actual backend
query-builder checks. The latter injects allocation failures before SQL and
inside a message transaction, checks rollback, and covers mailbox/indexing
builders. Native and ASan/UBSan/LeakSanitizer runs pass. `make all` also passes
in the main and source-only validation trees.

The real C live check covers new/existing databases, quoted identifiers,
connection reuse, apostrophe/backslash/Unicode literal round trips, charset and
SQL mode before/after a forced connection restart. It passes under sanitizers
against a private MariaDB instance whose global mode includes
`NO_BACKSLASH_ESCAPES`; its unique fixture databases and private server directory
are removed afterward. This local database proof does not replace AD or mailbox
server integration. The previous pool commit `bec73a14` also passed all four
[GitHub CI jobs](https://github.com/R4P0S1T0/openchange-next/actions/runs/40731020676).

## Named property queries and SQL result ownership

Named property lookup and creation now escape client-supplied property names
using the configured connection contract. Creation formats a checked key and
INSERT directly instead of assembling a list of unchecked intermediate fields.
It no longer logs the entire inserted record. Invalid kinds, null names and
allocation failures return errors before SQL; mapped IDs outside 16 bits or
invalid numeric results are rejected without overwriting the caller's output.

The shared result readers free driver results on every failure, check row and
copy allocations, and publish only complete results. A single-row, single-column
query now returns its value instead of an empty array. The existing provisioning
layout still skips the first locale column for one-row multi-column results;
its two-column case now returns the actual folder name. Unsigned numeric parsing
accepts decimal digits through `UINT64_MAX`, rejects empty/signed/overflowing or
partially parsed input, and preserves the output on failure. Stored PT_I8 and
timestamps already use unsigned decimal formatting.

Focused tests cover row shapes, missing/failing results, SQL NULL, oversized row
counts, allocation/copy failure, numeric limits, missing properties and invalid
mapped IDs. Native and ASan/UBSan/LeakSanitizer runs pass, as do both full native
build trees. The private MariaDB check exercises the actual named property
lookup/create code with apostrophes, backslashes, accented text and supplementary
Unicode, numeric property IDs, and a literal injection-shaped missing name.
Its real row/scalar checks also verify the repaired result shapes and integer
limits. Fixture databases and the private server directory are removed.

ID allocation/concurrency and the remaining
storage operations still need review; this is not full backend qualification.
The preceding literal-encoding commit `87844f3c` passed all four
[GitHub CI jobs](https://github.com/R4P0S1T0/openchange-next/actions/runs/40734736817).

## SQL diagnostic data exposure

Shared connection/query/result diagnostics and mailbox row-fetch errors no
longer include SQL text or free-form driver error messages, which can repeat
private input values. They retain operation labels, numeric driver error codes
and the five-character SQLSTATE. Slow queries report only elapsed time through
the configured logger; the unconditional SQL dump to stdout is removed. Failed
clock reads skip timing without changing the database operation's result.

The substituted driver test captures stdout and debug messages for failed and
artificially slow queries containing a private payload. It checks that stdout
stays empty, the payload is absent, and error code/SQLSTATE/timing remain useful.
It also injects both initial and final clock-read failures. Native and
ASan/UBSan/LeakSanitizer checks pass; both full build trees and the private real
SQL check pass. This change does not establish a repository-wide logging or
data-retention policy; other storage/debug output still requires review.

## Named property reverse decoding

The MySQL reverse lookup now validates result/row presence, column count, kind,
GUID and 32-bit numeric property ID before publishing output. Driver results and
partially allocated names are released on every failure. Names and strings are
owned by the caller's context; allocation failures leave a null output. Property
type reads use the checked scalar helper and reject values outside 16 bits.

String property names use the project's UTF-8-to-UTF-16 length helper instead of
`strlen * 2 + 2`. Their encoded size must fit the one-byte protocol field before
assignment. Focused tests cover accented text, surrogate pairs, oversized names,
malformed values, failed result/copy/fetch operations and constrained output
allocation. Native and ASan/UBSan/LeakSanitizer checks pass, along with both full
build trees. The real private SQL test now verifies reverse names, GUIDs, numeric
property IDs, property types and independently recorded UTF-16 sizes after a
forced reconnect. The private server and all fixture data are removed afterward.
The LDB reverse-decoding and GetNamesFromIDs follow-up is recorded below under
the 2026-10-30 validation; broader protocol semantics remain separate review work.

## Remaining blockers

Updated 2026-12-10. M1 to M6 are accepted against a real Outlook (classic, MAPI/HTTP, online
and cached mode) on the lab server: Autodiscover and Basic authentication through Dovecot,
the PostfixAdmin directory and GAL, IMAP mail (read, send, move, delete, flags, rules as
Sieve), cached-mode ICS with notifications, and contacts and calendar in SOGo over
CardDAV/CalDAV, including recurring series, free/busy and meetings in both directions.
See the M6 acceptance below.

What blocks a release now:

- **M7 packaging**: no Debian package, single configuration file, example nginx block or
  community installation guide yet; the lab is installed from source with a local script.
- **Scale and time**: one lab server; a 20-account load test (below) but no long-running or
  multi-PC test, no upgrade/rollback path, backup and restore of the indexing data untested.
- **Clients**: only one Outlook build (Office 2019, classic) on one terminal server; other
  Outlook versions, a real phone (a scripted ActiveSync client stood in) and the SOGo account
  with TOTP (M6 open question) untested.
- **Known limits** recorded in the milestone sections (for example: overrides of a recurring
  meeting keep their own attendees; an online delete names the version Outlook was last
  given; the indexing may allocate a second fid for some folders).

Still true from the recovery work: `pyopenchange/` C bindings use Python 2 APIs
(`--enable-pyopenchange` unsupported), some maintenance scripts and web services are not
ported to Python 3, PIDL warnings and historical compiler warnings remain, and these checks
do not certify the server as secure.

## M6 acceptance (2026-12-10)

Recorded against Outlook classic in cached mode on the lab, with a second lab user in SOGo:

- contacts: create, change and delete in both directions, lists, extra address books,
  offline changes and conflicts kept instead of lost (slice 1);
- calendar: appointments, all-day, recurring series with exceptions and deleted
  occurrences, reminders, in both directions (slice 2);
- meetings received from SOGo: accept, tentative, decline, with the iTIP reply sent;
- free/busy: the Scheduling Assistant and Room Finder show a colleague's busy times;
- meetings organized in Outlook: the attendee gets the invitation in her SOGo calendar and
  one e-mail; her accept and decline show in Outlook's tracking without a conflict, even
  when she answers seconds after the invitation was sent.

## Load test and phone (2026-12-15)

- 20 accounts at once through MAPI/HTTP (Autodiscover, Connect, Logon, then the Inbox
  contents table 30 times each): no error or crash. One service process serializes every
  EMSMDB call; four workers behind nginx (doc/MAPIHTTP.md, "Several workers") cut the
  average Logon from 8.1–10.9 s to 3.8–4.6 s on a 2-vCPU VM. The organization's change
  number counter is reserved atomically so that workers never hand out a number twice.
- A scripted ActiveSync 14.1 client on the same account as Outlook (SOGo in between): mail
  read flags, events, contacts and tasks created and deleted on the phone reach Outlook in
  1–2 s, and Outlook's read flags reach the phone; 16 checks, run with one and with four
  workers. It found and fixed: a new account without a Calendar folder, RopSetReadFlags
  missing, mail the phone deleted (\Deleted, not expunged) still listed, and DAV folder
  lookups that mixed up mailboxes (the same `dav://calendar/personal/` in every one).

## Named-property transaction recovery (2026-10-29)

`GetPropertyIdsFromNames` now rejects invalid flags and malformed names, checks
creation failures, and cancels active transactions when lookup, allocation or
commit fails. It returns a protocol error on ID exhaustion instead of aborting
or wrapping the ID. Error replies publish no partial ID array. Both LDB and SQL
backends expose cancellation and bound allocation to 0x8001–0xfffe.

LDB lookup escapes filter literals and distinguishes a missing mapping from
backend errors and duplicate rows. LDB creation constructs messages with escaped
DN components and literal attribute values, replacing interpolated LDIF input.

`make check-namedprops` exercises the actual ROP, interface and LDB backend using
a disposable local database and injected transaction failures. The SQL driver
harness in `make check-mysql-utils` also checks allocation boundaries and
start/commit/rollback commands. The named-property and SQL utility harnesses
pass locally with AddressSanitizer, UndefinedBehaviorSanitizer and default leak
detection; `make check-emsmdb` also passes natively.

SQL named-property transactions now acquire a database-scoped advisory lock
with a five-second acquisition timeout, hold it through commit/rollback and
release it explicitly. Recursive use of the same pooled connection is rejected.
Automatic reconnect is disabled while the transaction holds its lock; a lost
connection cannot silently continue outside that transaction. Failed rollback
keeps a surviving session's lock, while reconnect is restored for a later retry.
The ROP repeats its lookup after acquiring the transaction, so a writer that
waited uses an existing mapping instead of inserting a duplicate.

The live SQL harness passes against a private MariaDB 11.8.6 instance with TCP
disabled. Two independent connections exercise allocation from an empty table,
visibility of the first writer's mapping and distinct subsequent IDs. Killing
a connection during a write verifies rollback, commit failure and later retry.
The live check also passes with address/undefined sanitizers and default leak
detection. The temporary server was shut down after validation.
The test supports `OPENCHANGE_TEST_MYSQL_SOCKET` as well as an explicit host.

These locks coordinate writers using this backend on one SQL server. External
writers must follow the same locking protocol; multi-primary/failover behavior,
threaded sharing of pooled connections, real server/Outlook and complete storage
integration remain unvalidated. Lock ownership and release follow the
[MariaDB advisory-lock contract](https://mariadb.com/docs/server/reference/sql-functions/secondary-functions/miscellaneous-functions/get_lock).

## Staged installation preparation (2026-10-29)

The default installer now creates all seven SONAME links on Linux as well as
other supported platforms, without relying on `ldconfig`. AD templates are
installed beside the other OpenChange setup data rather than in Samba's own
tree. This removes a Python 2-only discovery command from the Makefile and
matches the installed `find_setup_dir()` search. Standalone support-library
install rules create their output directories. Uninstall removes all installed
administrative commands, both RPC modules, generated headers and the Nagios
script.

`script/check_install.py` inventories a trusted DESTDIR tree with SHA-256 hashes
and link targets, validates installed AD/mailbox templates against the source,
loads seven libraries and nine modules and runs four native and five Python
administrative help commands. It verifies installed Python and template lookup
from an empty working directory. Nine tooling tests cover inventory, missing or
duplicate libraries, bad links, special files, altered templates and runtime
failure. Native CI now performs installation, these runtime checks and removal,
and uploads the JSON/report logs. CI needs Python Samba and MySQLdb bindings for
these checks. See [the staged-install guide](TEST_INSTALL.md).

Local validation passes from a fresh source-only copy: bootstrap/configure,
`make -j2 all`, named-property/MySQL/EMSMDB checks, full staged install, all 11
installed runtime checks and uninstall with zero remaining files or symlinks.
The Python tooling suite reports 39 tests, with one environment-dependent skip.
No generated files or compiled libraries were copied into that build.

This does not validate server startup, actual provisioning, network RPC,
Outlook, the Nagios plugin or an operating/deployment configuration. Dependency
security review and storage integration remain required before server testing.

## Named-property review follow-up (2026-10-29)

SQL migration version 3 gives property names `utf8mb4_bin` identity, preserves
GUID case equivalence, normalizes the inactive string-property numeric arm to
NULL, adds three UNIQUE keys and checks property kinds/ID bounds. It rejects
existing ambiguous mappings before changing data. Three conflicting IDs in the
shared default seed are corrected for new databases; existing stores are never
renumbered automatically. Upgrade and recovery details are in
[Named-property schema version 3](NAMED_PROPERTIES_UPGRADE.md).

Duplicate SQL inserts report an existing mapping, and the ROP re-fetches the
winner with a current locking read. A collision involving a different name
fails safely. Failed rollback now logs the retained-lock state and driver status;
closing a borrowed pooled MYSQL pointer without coordinating its users remains
unsafe, so automatic pool-wide invalidation is not claimed.

The new regression checks exercise actual SQL migration, Unicode/case/accent
identity, constraints, ambiguous legacy data, duplicate inserts and seed
uniqueness. These changes do not implement mailbox storage or modern Outlook
transports.

## Failed SQL transaction recovery (2026-10-29)

Named-property cancellation now attempts to terminate the failed server session
when ROLLBACK fails, without freeing the pooled MYSQL handle that other contexts
borrow. Automatic reconnect stays disabled while the full SQL connection ID is
read and that session is terminated. The request still returns a database error;
a later retry can reconnect with the configured charset and SQL mode. If the
session cannot be identified or terminated, its surviving lock is retained with
a diagnostic requiring recovery.

Substituted-driver tests cover successful cleanup, session IDs above 32 bits,
failed session lookup, reconnect-option failure and failed termination. A live
SQL test injects a rollback error while the real transaction remains active,
checks advisory-lock release from another connection, verifies the write was
rolled back and reuses the same pooled handle after reconnect. This avoids
requiring a pool-wide ownership refactor for the successful recovery path;
threaded sharing and failed termination remain outside that guarantee.

## Named-property consolidated validation (2026-10-30)

The LDB reverse getter now validates stored kinds, GUIDs, numeric LIDs and
UTF-16 name sizes before publishing a caller-owned result. Invalid data and
allocation failures leave no partial name. `GetNamesFromIDs` validates its
contexts and input array, handles allocation failure, and owns backend names
under the response array. Valid mixed replies keep their existing wire sizes
and per-property `0xff` failure markers.

SQL initialization now requires exactly migration version 3. It rejects a
failed exact-table lookup and unsupported or missing migration metadata without
migrating an existing table. Existing databases require the offline upgrade and
data assessment in [the upgrade procedure](NAMED_PROPERTIES_UPGRADE.md) before
writers restart. Version metadata alone does not certify physical constraints.

Failed transaction start also checks cleanup after GET_LOCK result-read or
START TRANSACTION errors. If RELEASE_LOCK fails, it attempts to terminate only
its own session while preserving the borrowed MYSQL handle and returning the
original database error. If session identification/termination or reconnect
restoration fails, quiesce users and recover the affected service/connection
pool as documented in the upgrade procedure. Concurrent threaded use of one
MYSQL handle remains unsupported.

The following checks passed locally on the changes committed as `5cab4bdb`
(over `42c5fbc4`), using GCC 14.2.0, Python 3.13.5, Samba/PIDL 4.22.10 and MariaDB 11.8.6
with the existing extracted Debian toolchain:

- `make -j4 all` and a final incremental repeat.
- `make check-namedprops check-mysql-utils check-emsmdb check-ndr-modernization`.
- All 40 tooling tests and all 28 Python runtime tests, with no skips.
- `make check-mysql-live` against an explicitly selected private UNIX socket
  with TCP disabled. SQL runtime tests used that same disposable endpoint.
- The four named-property/MySQL harnesses force-rebuilt with ASan/UBSan and
  default leak detection, including the live check, then force-rebuilt and
  rerun with ordinary compiler flags. Linked dependencies were not instrumented.
- Private DESTDIR install, all 11 installed runtime checks (seven libraries,
  nine modules, CLI help and Python/template discovery), and uninstall with
  zero remaining files or symlinks, following [TEST_INSTALL.md](TEST_INSTALL.md).

The tooling socket tests required execution outside the restricted sandbox
after its socket creation restriction caused five errors. SQL driver failure
injection remains a mock test; the live harness separately checks actual lock
release, reconnect and reuse, while Python tests exercise real v3 migrations
and constraints. Existing Make targets and CI jobs invoke these cases; no
workflow change was needed. The later remote CI result is recorded below.

The private SQL daemon was shut down after validation; its data directory and
one earlier failed-run fixture database remain preserved locally. No AD, Samba
RPC, SMTP, SOGo or Outlook service/client exchange was started. A subsequent
2026-10-30 run passed all 17 non-live focused native Make targets, including
NSPI/RPC/async/pack/cache, against the same committed source contents. These
harnesses use substituted peers and do not establish network interoperability.
The legacy bare `make check` was not rerun. This validation adds no server
readiness acceptance or modernization percentage claim.

After publication, [CI run 41052249892](https://github.com/R4P0S1T0/openchange-next/actions/runs/41052249892)
for `5cab4bdb` completed successfully in all four jobs: native-library, tooling
(Python 3.11 and 3.13) and python-runtime. This is additional remote build/test
evidence for that implementation commit; it does not qualify a deployed server.

## Planning estimate

The requested first test-server milestone is tracked through concrete build,
security and deployment acceptance criteria in
[Test server readiness](TEST_SERVER_READINESS.md). It has not been reached.

As of 2026-10-28, a rough engineering estimate is **20–30% of the modernization
work**, using **25%** as a planning reference. This is a subjective estimate of
remaining work toward a maintained, usable release, not a measured percentage
of working Exchange features or a delivery-date prediction.

| Stage | Evidence-based status |
| --- | --- |
| Reference build | Default native build recovered from a source-only checkout; full test suite pending |
| Python 3 and bindings | Provisioning/migration subset recovered; extensions and services pending |
| Samba/C adaptation | Focused RPC, pack/cache, NSPI and EMSMDB checks pass; full protocol/integration work pending |
| End-to-end server validation | AD provisioning, authentication, mail/calendar and Outlook pending |
| Packaging and operation | Reproducible deployment, backup/restore and upgrades pending |

The estimate must be revised when a feature/protocol acceptance matrix and
end-to-end test results exist. Passing more compilation checks alone does not
establish a corresponding increase in product readiness.

## Delivery stages and acceptance criteria

1. **Recover a reference build.** Capture exact dependency versions and build
   commands in an isolated environment. Build libraries, server modules and
   generated NDR code; run the existing C and Python suites. Record failures
   before changing interfaces. Keep a historical environment for comparisons.
2. **Port Python and bindings.** Migrate provisioning, migrations and services
   to Python 3 alongside the C extension module initialization and string APIs.
   Replace distutils. Test bytes/text round trips, database migrations, and
   provisioning against a disposable directory and database.
3. **Adapt Samba and the C build.** Select and pin a maintained dependency
   baseline after API investigation. Update RPC/IDL integration and compiler
   compatibility. Run C tests and address/undefined-behavior sanitizers;
   compile the server, not just client libraries.
4. **Exercise the server.** Automate disposable directory, database and mailbox
   provisioning. Test authentication, address book, send/receive, folders,
   attachments, calendars and permissions. Record the precise Outlook/client
   versions and protocols tested; define additional protocol work from results.
5. **Package and operate.** Produce reproducible development images and release
   packages, configuration examples, health checks, structured logs, backup and
   restore procedures, and tested upgrade/rollback paths.

Each stage needs executable checks before it is marked complete. A complete
Exchange replacement also requires an agreed feature/protocol matrix; the
historical project goals alone are not evidence of supported functionality.
