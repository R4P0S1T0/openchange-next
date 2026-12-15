/*
   Read-only IMAP mapistore backend against Dovecot's imap binary in PREAUTH mode
   (mapistore:imap_tunnel): a throwaway Maildir, no root, no network.

   Usage: imap-backend-test /usr/lib/dovecot/imap <fixture dir> <smtp_fake.py> [/usr/lib/dovecot/managesieve]

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
 */

#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <libetpan/libetpan.h>

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "libmapi/libmapi_private.h"
#include "gen_ndr/ndr_exchange.h"
#include "imap_backend.h"
#include "mapiproxy/libmapiserver/libmapiserver.h"
#include "mapiproxy/libmapiproxy/backends/openchangedb_backends.h"

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "imap backend check failed at %d: %s\n", __LINE__, #c); \
    return 1; \
} } while (0)

enum mapistore_error mapistore_backend_registered(const char *);

static TALLOC_CTX *root;
struct imap_conn;
static bool subscribed(struct imap_conn *c, const char *name);
static const char *fixture;
static struct imap_settings tunnel;
static const char *managesieve; /* NULL: the Sieve tests are skipped */

static const char plain_message[] =
    "From: Ana <ana@example.invalid>\r\n"
    "To: Alice <alice@example.invalid>\r\n"
    "Subject: Plain hello\r\n"
    "Date: Tue, 03 Nov 2026 10:00:00 -0300\r\n"
    "Message-ID: <plain@example.invalid>\r\n"
    "\r\n"
    "Hello from the fixture.\r\n";

static const char second_message[] =
    "From: Bruno <bruno@example.invalid>\r\n"
    "To: Alice <alice@example.invalid>\r\n"
    "Subject: Second\r\n"
    "Date: Tue, 03 Nov 2026 11:00:00 -0300\r\n"
    "\r\n"
    "Second body.\r\n";

static const char latin1_message[] =
    "From: =?ISO-8859-1?Q?Jos=E9?= <jose@example.invalid>\r\n"
    "To: Alice <alice@example.invalid>, bob@example.invalid\r\n"
    "Cc: Carol <carol@example.invalid>\r\n"
    "Subject: =?ISO-8859-1?Q?Ol=E1?=\r\n"
    "Date: Mon, 02 Nov 2026 09:30:00 +0000\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: text/plain; charset=ISO-8859-1\r\n"
    "Content-Transfer-Encoding: quoted-printable\r\n"
    "\r\n"
    "Ol=E1, tudo bem?\r\n";

static const char attachment_message[] =
    "From: Ana <ana@example.invalid>\r\n"
    "To: Alice <alice@example.invalid>\r\n"
    "Subject: With attachment\r\n"
    "Date: Tue, 03 Nov 2026 12:00:00 -0300\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: multipart/mixed; boundary=\"b1\"\r\n"
    "\r\n"
    "--b1\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "\r\n"
    "<p>See <b>attached</b>.</p>\r\n"
    "--b1\r\n"
    "Content-Type: application/octet-stream; name=\"report.bin\"\r\n"
    "Content-Disposition: attachment; filename=\"report.bin\"\r\n"
    "Content-Transfer-Encoding: base64\r\n"
    "\r\n"
    "AAECAwQ=\r\n"
    "--b1--\r\n";

/* Odd MIME the backend must still open: no closing boundary, an unknown charset, a forwarded
   message, raw 8-bit bytes in the subject. */
static const char odd_messages[][600] = {
    "From: x@example.invalid\r\nSubject: Unclosed\r\nMIME-Version: 1.0\r\n"
    "Content-Type: multipart/mixed; boundary=\"zz\"\r\n\r\n--zz\r\nContent-Type: text/plain\r\n\r\nPart one\r\n",
    "From: x@example.invalid\r\nSubject: Charset\r\nMIME-Version: 1.0\r\n"
    "Content-Type: text/plain; charset=x-no-such-charset\r\n\r\nCaf\xe9 bytes\r\n",
    "From: x@example.invalid\r\nSubject: Forward\r\nMIME-Version: 1.0\r\n"
    "Content-Type: multipart/mixed; boundary=\"f\"\r\n\r\n--f\r\nContent-Type: text/plain\r\n\r\nSee below\r\n"
    "--f\r\nContent-Type: message/rfc822\r\n\r\nFrom: Why <y@example.invalid>\r\nTo: Zed <z@example.invalid>\r\n"
    "Subject: Inner\r\n\r\nInner body\r\n--f--\r\n",
    "From: x@example.invalid\r\nSubject: Raw \xff\xfe bytes\r\n\r\nBody\r\n",
};

static int write_file(const char *path, const char *text, mode_t mode)
{
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    CHECK(fputs(text, f) >= 0);
    CHECK(fclose(f) == 0);
    CHECK(chmod(path, mode) == 0);
    return 0;
}

/* A Dovecot configuration for one user's Maildir under the fixture directory. */
static int setup_fixture(const char *imap_binary)
{
    char *conf = talloc_asprintf(root, "%s/dovecot.conf", fixture);
    /* CI runs the suite as root in a container: Dovecot refuses root on a socket ("started from inetd"),
       so it runs as nobody, owning the fixture. */
    bool as_root = geteuid() == 0;
    char *text = talloc_asprintf(root,
        "dovecot_config_version = 2.4.0\n"
        "dovecot_storage_version = 2.4.0\n"
        "base_dir = %s/run\n"
        "state_dir = %s/state\n"
        "log_path = %s/dovecot.log\n"
        "mail_driver = maildir\n"
        "mail_home = %s/home/%%{user}\n"
        "mail_path = ~/Maildir\n"
        "%s"
        /* Dovecot re-reads its settings and keeps only these variables; without one, a container (CI) has no USER. */
        "import_environment {\n  USER = %%{env:USER}\n}\n"
        "namespace inbox {\n"
        "  inbox = yes\n"
        "  separator = /\n"
        "  mailbox Sent {\n    special_use = \\Sent\n    auto = create\n  }\n"
        "  mailbox Drafts {\n    special_use = \\Drafts\n    auto = create\n  }\n"
        "  mailbox Trash {\n    special_use = \\Trash\n    auto = create\n  }\n"
        "  mailbox Junk {\n    special_use = \\Junk\n    auto = create\n  }\n"
        "}\n", fixture, fixture, fixture, fixture,
        /* Without Pigeonhole these settings are unknown and Dovecot would refuse the whole file. */
        managesieve ? "protocols = imap sieve\n"
                      "sieve_script personal {\n  driver = file\n  path = ~/sieve\n  active_path = ~/.dovecot.sieve\n}\n"
                      "sieve_script outlook {\n  type = before\n  driver = file\n  path = ~/sieve/outlook.sieve\n}\n" : "");
    CHECK(conf && text);
    CHECK(mkdir(fixture, 0700) == 0 || errno == EEXIST);
    if (write_file(conf, text, 0600)) return 1;
    CHECK(!as_root || (chown(fixture, 65534, 65534) == 0 && chown(conf, 65534, 65534) == 0));
    tunnel.host = "127.0.0.1";
    tunnel.port = 143;
    tunnel.master_user = "openchange";
    tunnel.max_message_size = 32 * 1024 * 1024;
    tunnel.tunnel = talloc_asprintf(root, "%s%s -c %s", as_root ? "/usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups " : "",
                                    imap_binary, conf);
    CHECK(tunnel.tunnel != NULL);
    if (managesieve) {
        tunnel.sieve_tunnel = talloc_asprintf(root, "%s%s -c %s", as_root ? "/usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups " : "",
                                              managesieve, conf);
        CHECK(tunnel.sieve_tunnel != NULL);
    }
    return 0;
}

static int append(mailimap *imap, const char *mailbox, const char *message)
{
    CHECK(mailimap_append_simple(imap, mailbox, message, strlen(message)) == MAILIMAP_NO_ERROR);
    return 0;
}

/* INBOX with two messages, and Projects/Sub created as a webmail user would. */
static int populate(void)
{
    struct imap_conn *conn = imap_conn_open(root, &tunnel, "alice@example.invalid");
    mailimap *imap;
    CHECK(conn != NULL);
    imap = imap_conn_session(conn);
    CHECK(mailimap_create(imap, "Projects") == MAILIMAP_NO_ERROR);
    CHECK(mailimap_create(imap, "Projects/Sub") == MAILIMAP_NO_ERROR);
    if (append(imap, "INBOX", plain_message) || append(imap, "INBOX", second_message)) return 1;
    {
        struct mailimap_flag_list *seen = mailimap_flag_list_new_empty();
        CHECK(seen && mailimap_flag_list_add(seen, mailimap_flag_new_seen()) == MAILIMAP_NO_ERROR);
        CHECK(mailimap_append(imap, "Projects", seen, NULL, latin1_message, strlen(latin1_message)) == MAILIMAP_NO_ERROR);
        mailimap_flag_list_free(seen);
    }
    if (append(imap, "Projects", attachment_message)) return 1;
    CHECK(mailimap_create(imap, "Odd") == MAILIMAP_NO_ERROR);
    {
        size_t i;
        for (i = 0; i < sizeof odd_messages / sizeof odd_messages[0]; i++) {
            if (append(imap, "Odd", odd_messages[i])) return 1;
        }
    }
    talloc_free(conn);
    return 0;
}

static const struct imap_mailbox *find(const struct imap_mailbox *list, size_t n, const char *name)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (strcmp(list[i].name, name) == 0) return &list[i];
    }
    return NULL;
}

static int test_list_fixture(void)
{
    struct imap_conn *conn = imap_conn_open(root, &tunnel, "alice@example.invalid");
    struct imap_mailbox *list;
    const struct imap_mailbox *mb;
    size_t n;
    CHECK(conn != NULL);
    CHECK(imap_list(conn, conn, &list, &n) == MAPISTORE_SUCCESS);
    CHECK((mb = find(list, n, "INBOX")) != NULL && mb->delimiter == '/');
    CHECK((mb = find(list, n, "Sent")) != NULL && (mb->flags & IMAP_MB_SENT));
    CHECK((mb = find(list, n, "Drafts")) != NULL && (mb->flags & IMAP_MB_DRAFTS));
    CHECK((mb = find(list, n, "Trash")) != NULL && (mb->flags & IMAP_MB_TRASH));
    CHECK((mb = find(list, n, "Junk")) != NULL && (mb->flags & IMAP_MB_JUNK));
    CHECK((mb = find(list, n, "Projects")) != NULL && (mb->flags & IMAP_MB_HASCHILDREN));
    CHECK(find(list, n, "Projects/Sub") != NULL);
    talloc_free(conn);
    return 0;
}

static int test_examine_counts(void)
{
    struct imap_conn *conn = imap_conn_open(root, &tunnel, "alice@example.invalid");
    struct imap_status st, again;
    CHECK(conn != NULL);
    CHECK(imap_examine(conn, "INBOX", &st) == MAPISTORE_SUCCESS);
    CHECK(st.messages == 2 && st.uidvalidity != 0 && st.uidnext == 3);
    CHECK(imap_status(conn, "INBOX", &again) == MAPISTORE_SUCCESS);
    CHECK(again.messages == 2 && again.unseen == 2 && again.uidvalidity == st.uidvalidity);
    CHECK(imap_examine(conn, "Nonexistent", &st) == MAPISTORE_ERR_NOT_FOUND);
    talloc_free(conn);
    return 0;
}

/* Only the session's own user is ever used, and it cannot smuggle IMAP syntax. */
static int test_username_is_checked(void)
{
    CHECK(imap_conn_open(root, &tunnel, "bob@example.invalid\r\nA LOGOUT") == NULL);
    CHECK(imap_conn_open(root, &tunnel, "") == NULL);
    CHECK(imap_conn_open(root, &tunnel, "a*b@example.invalid") == NULL);
    return 0;
}

static int test_settings_password_file(void)
{
    char *path = talloc_asprintf(root, "%s/master.pw", fixture);
    struct loadparm_context *lp = loadparm_init(root);
    struct imap_settings *s;
    CHECK(path && lp);
    CHECK(imap_settings_load(root, lp) == NULL); /* neither password file nor tunnel */
    CHECK(lpcfg_set_cmdline(lp, "mapistore:imap_master_password_file", path));
    CHECK(imap_settings_load(root, lp) == NULL); /* missing */
    if (write_file(path, "s3cret\n", 0644)) return 1;
    CHECK(imap_settings_load(root, lp) == NULL); /* group/world readable */
    CHECK(chmod(path, 0600) == 0);
    CHECK((s = imap_settings_load(root, lp)) != NULL);
    CHECK(strcmp(s->master_password, "s3cret") == 0 && strcmp(s->host, "127.0.0.1") == 0 && s->port == 143);
    CHECK(strcmp(s->master_user, "openchange") == 0 && s->tunnel == NULL);
    if (write_file(path, "", 0600)) return 1;
    CHECK(imap_settings_load(root, lp) == NULL); /* empty */
    /* STARTTLS does not verify certificates: the master password stays on loopback (M3). */
    if (write_file(path, "s3cret\n", 0600)) return 1;
    CHECK(lpcfg_set_cmdline(lp, "mapistore:imap_host", "192.0.2.1"));
    CHECK(imap_settings_load(root, lp) == NULL);
    CHECK(lpcfg_set_cmdline(lp, "mapistore:imap_host", "::1"));
    CHECK(imap_settings_load(root, lp) != NULL);
    return 0;
}

static int test_mailbox_name_round_trip(void)
{
    static const char *names[] = { "INBOX", "Projects/Sub", "a%b", "Caf&AOk-", "with space", "Quote\"d", "&-and", "x/y/z/w" };
    size_t i;
    char *user, *mailbox, *uri;
    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
        uri = imap_uri(root, "alice@example.invalid", names[i], '/');
        CHECK(uri != NULL && strncmp(uri, "imap://alice%40example.invalid/", 31) == 0 && uri[strlen(uri) - 1] == '/');
        CHECK(imap_uri_parse(root, uri, '/', &user, &mailbox) == 0);
        CHECK(strcmp(user, "alice@example.invalid") == 0 && strcmp(mailbox, names[i]) == 0);
    }
    /* One path segment per hierarchy level: the parent is the URI without its last segment. */
    CHECK(strcmp(imap_uri(root, "u", "Projects/Sub", '/'), "imap://u/Projects/Sub/") == 0);
    CHECK(strcmp(imap_uri(root, "u", "a%b", '/'), "imap://u/a%25b/") == 0);
    CHECK(strcmp(imap_uri(root, "u", "P.Sub", '.'), "imap://u/P/Sub/") == 0);
    CHECK(imap_uri_parse(root, "imap://u/P/Sub/", '.', &user, &mailbox) == 0 && strcmp(mailbox, "P.Sub") == 0);
    CHECK(imap_uri_parse(root, "imap://u/a%2/", '/', &user, &mailbox) != 0);
    CHECK(imap_uri_parse(root, "imap://u/a%00b/", '/', &user, &mailbox) != 0);
    CHECK(imap_uri_parse(root, "imap://u/a%0D%0Ab/", '/', &user, &mailbox) != 0); /* no IMAP line breaks */
    CHECK(imap_uri_parse(root, "imap://u//", '/', &user, &mailbox) != 0);
    CHECK(imap_uri_parse(root, "sogo://u/INBOX/", '/', &user, &mailbox) != 0);
    CHECK(strcmp(imap_display_name(root, "Caf&AOk-", '/'), "Caf\xc3\xa9") == 0);
    CHECK(strcmp(imap_display_name(root, "Projects/Sub", '/'), "Sub") == 0);
    CHECK(strcmp(imap_display_name(root, "&-and", '/'), "&and") == 0);
    CHECK(strcmp(imap_display_name(root, "bad&AOk", '/'), "bad&AOk") == 0);   /* unterminated: shown raw */
    CHECK(strcmp(imap_display_name(root, "&2D3eAA-", '/'), "\xf0\x9f\x98\x80") == 0); /* surrogate pair */
    CHECK(strcmp(imap_display_name(root, "&2D0-", '/'), "&2D0-") == 0);       /* lone surrogate: shown raw */
    return 0;
}

/* In-memory mapistore indexing: fmid <-> URI, as the TDB/MySQL backends keep it. */
struct fake_index { uint64_t fmid[256]; char *uri[256]; size_t n; uint64_t next; };
static struct fake_index fidx;
static struct indexing_context ictx;

static enum mapistore_error fi_get_fmid(struct indexing_context *c, const char *u, const char *uri, bool partial,
                                        uint64_t *fmid, bool *soft)
{
    size_t i;
    for (i = 0; i < fidx.n; i++) {
        if (strcmp(fidx.uri[i], uri) == 0) { *fmid = fidx.fmid[i]; *soft = false; return MAPISTORE_SUCCESS; }
    }
    return MAPISTORE_ERR_NOT_FOUND;
}
static enum mapistore_error fi_get_uri(struct indexing_context *c, const char *u, TALLOC_CTX *mem, uint64_t fmid,
                                       char **uri, bool *soft)
{
    size_t i;
    for (i = 0; i < fidx.n; i++) {
        if (fidx.fmid[i] == fmid) { *uri = talloc_strdup(mem, fidx.uri[i]); *soft = false; return MAPISTORE_SUCCESS; }
    }
    return MAPISTORE_ERR_NOT_FOUND;
}
static enum mapistore_error fi_add_fmid(struct indexing_context *c, const char *u, uint64_t fmid, const char *uri)
{
    if (fidx.n == 256) return MAPISTORE_ERR_NO_MEMORY;
    fidx.fmid[fidx.n] = fmid;
    fidx.uri[fidx.n++] = talloc_strdup(root, uri);
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error fi_allocate(struct indexing_context *c, const char *u, uint64_t *fmid)
{
    *fmid = fidx.next++;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error fi_update_fmid(struct indexing_context *c, const char *u, uint64_t fmid, const char *uri)
{
    size_t i;
    for (i = 0; i < fidx.n; i++) {
        if (fidx.fmid[i] == fmid) { fidx.uri[i] = talloc_strdup(root, uri); return MAPISTORE_SUCCESS; }
    }
    return MAPISTORE_ERR_NOT_FOUND;
}
static enum mapistore_error fi_update_uri_prefix(struct indexing_context *c, const char *u, const char *old_prefix,
                                                const char *new_prefix)
{
    size_t i, len = strlen(old_prefix);
    for (i = 0; i < fidx.n; i++) {
        if (strncmp(fidx.uri[i], old_prefix, len) == 0) {
            fidx.uri[i] = talloc_asprintf(root, "%s%s", new_prefix, fidx.uri[i] + len);
        }
    }
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error fi_del_fmid(struct indexing_context *c, const char *u, uint64_t fmid, uint8_t flags)
{
    size_t i;
    for (i = 0; i < fidx.n; i++) {
        if (fidx.fmid[i] == fmid) {
            fidx.fmid[i] = fidx.fmid[fidx.n - 1];
            fidx.uri[i] = fidx.uri[--fidx.n];
            return MAPISTORE_SUCCESS;
        }
    }
    return MAPISTORE_SUCCESS;
}

static struct mapistore_connection_info conn_info = { .username = "alice@example.invalid",
    .replica_guid = { .time_low = 0x11223344, .time_mid = 0x5566, .time_hi_and_version = 0x7788 } };

static void *context_for(const char *mailbox)
{
    void *folder = NULL;
    char *uri = imap_uri(root, "alice@example.invalid", mailbox, '/');
    if (!uri || imap_create_context(root, &conn_info, &ictx, uri, &folder) != MAPISTORE_SUCCESS) return NULL;
    return folder;
}

static const struct mapistore_contexts_list *entry(const struct mapistore_contexts_list *l, const char *name)
{
    for (; l; l = l->next) {
        if (strcmp(l->name, name) == 0) return l;
    }
    return NULL;
}

static int test_list_contexts_roles(void)
{
    struct mapistore_contexts_list *list = NULL;
    const struct mapistore_contexts_list *e;
    CHECK(imap_list_contexts("alice@example.invalid", &ictx, root, &list) == MAPISTORE_SUCCESS && list);
    CHECK((e = entry(list, "Inbox")) && e->main_folder && e->role == MAPISTORE_MAIL_ROLE);
    CHECK(strcmp(e->url, "imap://alice%40example.invalid/INBOX/") == 0);
    CHECK((e = entry(list, "Sent")) && e->main_folder && e->role == MAPISTORE_SENTITEMS_ROLE);
    CHECK((e = entry(list, "Drafts")) && e->main_folder && e->role == MAPISTORE_DRAFTS_ROLE);
    CHECK((e = entry(list, "Trash")) && e->main_folder && e->role == MAPISTORE_DELETEDITEMS_ROLE);
    CHECK((e = entry(list, "Junk")) && !e->main_folder && e->role == MAPISTORE_MAIL_ROLE);
    CHECK((e = entry(list, "Projects")) && !e->main_folder && e->role == MAPISTORE_MAIL_ROLE);
    CHECK(entry(list, "Sub") == NULL); /* subfolders come from the hierarchy table */
    CHECK(list->prev != NULL);         /* a DLIST head: prev is the tail */
    return 0;
}

/* mapistore_add_context strips "imap://" before calling create_context. */
static int test_create_context_without_namespace(void)
{
    void *folder = NULL;
    CHECK(imap_create_context(root, &conn_info, &ictx, "alice%40example.invalid/INBOX/", &folder) == MAPISTORE_SUCCESS);
    CHECK(folder != NULL && strcmp(((struct imap_folder *) folder)->mailbox, "INBOX") == 0);
    folder = NULL;
    CHECK(imap_create_context(root, &conn_info, &ictx, "bob%40example.invalid/INBOX/", &folder) == MAPISTORE_ERR_DENIED);
    return 0;
}

static int test_uri_user_must_match(void)
{
    void *folder = NULL;
    char *uri = imap_uri(root, "bob@example.invalid", "INBOX", '/');
    CHECK(imap_create_context(root, &conn_info, &ictx, uri, &folder) == MAPISTORE_ERR_DENIED && folder == NULL);
    CHECK(imap_create_context(root, &conn_info, &ictx, "imap://alice%40example.invalid/", &folder) != MAPISTORE_SUCCESS);
    return 0;
}

static enum MAPITAGS hierarchy_columns[] = { PidTagFolderId, PidTagDisplayName, PidTagContentCount,
    PidTagSubfolders, PidTagContainerClass, PidTagParentFolderId };

static int test_hierarchy_table_rows(void)
{
    void *projects = context_for("Projects"), *table = NULL, *sub = NULL;
    struct mapistore_property_data *row = NULL;
    uint32_t count = 99;
    uint64_t fid;
    CHECK(projects != NULL);
    CHECK(imap_folder_get_child_count(projects, MAPISTORE_FOLDER_TABLE, &count) == MAPISTORE_SUCCESS && count == 1);
    CHECK(imap_folder_open_table(projects, root, MAPISTORE_FOLDER_TABLE, 1, &table, &count) == MAPISTORE_SUCCESS);
    CHECK(count == 1);
    CHECK(imap_table_set_columns(table, 6, hierarchy_columns) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &row) == MAPISTORE_SUCCESS);
    CHECK(row[0].error == MAPISTORE_SUCCESS && (fid = *(uint64_t *) row[0].data) != 0);
    CHECK(row[1].error == MAPISTORE_SUCCESS && strcmp(row[1].data, "Sub") == 0);
    CHECK(row[2].error == MAPISTORE_SUCCESS && *(uint32_t *) row[2].data == 0);
    CHECK(row[3].error == MAPISTORE_SUCCESS && *(uint8_t *) row[3].data == 0);
    CHECK(row[4].error == MAPISTORE_SUCCESS && strcmp(row[4].data, "IPF.Note") == 0);
    /* ICS hierarchy sync dereferences it for every row below the top level (oxcfxics_push_folderChange). */
    CHECK(row[5].error == MAPISTORE_SUCCESS && *(uint64_t *) row[5].data == ((struct imap_folder *) projects)->fid);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 1, &row) == MAPISTORE_ERR_NOT_FOUND);
    /* The row's folder ID opens the child; the same ID is returned on the next listing. */
    CHECK(imap_folder_open_folder(projects, root, fid, &sub) == MAPISTORE_SUCCESS && sub);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &row) == MAPISTORE_SUCCESS);
    CHECK(*(uint64_t *) row[0].data == fid);
    CHECK((fid & 0xFFFF) == 0x0001); /* replica ID 1, as mapistore_indexing_get_new_folderID_as_user */
    /* A known folder outside the subtree (INBOX) does not open through Projects. */
    {
        struct imap_folder *inbox = context_for("INBOX");
        void *outside = NULL;
        CHECK(inbox != NULL);
        CHECK(imap_folder_open_folder(projects, root, inbox->fid, &outside) == MAPISTORE_ERR_NOT_FOUND && !outside);
    }
    return 0;
}

static int test_folder_properties(void)
{
    void *inbox = context_for("INBOX"), *other = NULL, *fai = NULL;
    enum MAPITAGS tags[] = { PidTagContentCount, PidTagContentUnreadCount, PidTagSubfolders, PidTagDisplayName,
        PidTagAttachDataBinary };
    struct mapistore_property_data data[5];
    uint32_t count = 99;
    CHECK(inbox != NULL);
    CHECK(imap_properties_get(inbox, root, 5, tags, data) == MAPISTORE_SUCCESS);
    CHECK(data[0].error == MAPISTORE_SUCCESS && *(uint32_t *) data[0].data == 2);
    CHECK(data[1].error == MAPISTORE_SUCCESS && *(uint32_t *) data[1].data == 2);
    CHECK(data[2].error == MAPISTORE_SUCCESS && *(uint8_t *) data[2].data == 0);
    CHECK(data[3].error == MAPISTORE_SUCCESS && strcmp(data[3].data, "Inbox") == 0);
    CHECK(data[4].error == MAPISTORE_ERR_NOT_FOUND);
    CHECK(imap_folder_get_child_count(inbox, MAPISTORE_FAI_TABLE, &count) == MAPISTORE_SUCCESS && count == 0);
    CHECK(imap_folder_open_table(inbox, root, MAPISTORE_FAI_TABLE, 2, &fai, &count) == MAPISTORE_SUCCESS && count == 0);
    /* A folder ID that is not below this folder does not open through it. */
    CHECK(imap_folder_open_folder(inbox, root, 0xDEAD0001, &other) == MAPISTORE_ERR_NOT_FOUND);
    return 0;
}

static int test_create_root_folder_not_found(void)
{
    char *uri = NULL;
    /* NOT_FOUND lets emsmdb create the folder natively (emsmdbp_object_folder_commit_creation):
       non-mail folders, and the folders Outlook creates for itself. */
    CHECK(imap_create_root_folder("alice@example.invalid", MAPISTORE_CALENDAR_ROLE, 0x1234, "Agenda 2", root, &uri)
        == MAPISTORE_ERR_NOT_FOUND && uri == NULL);
    CHECK(imap_create_root_folder("alice@example.invalid", MAPISTORE_MAIL_ROLE, 0x1234, "Sync Issues", root, &uri)
        == MAPISTORE_ERR_NOT_FOUND && uri == NULL);
    CHECK(imap_create_root_folder("alice@example.invalid", MAPISTORE_MAIL_ROLE, 0x1234,
                                  "Problemas de Sincroniza\xc3\xa7\xc3\xa3o", root, &uri) == MAPISTORE_ERR_NOT_FOUND && uri == NULL);
    /* A mail folder the user creates next to the Inbox is an IMAP mailbox, subscribed. */
    CHECK(imap_create_root_folder("alice@example.invalid", MAPISTORE_MAIL_ROLE, 0x1234, "Clientes \xc3\x81", root, &uri)
        == MAPISTORE_SUCCESS && uri && strcmp(uri, "imap://alice%40example.invalid/Clientes%20&AME-/") == 0);
    {
        struct imap_conn *c = imap_conn_open(root, &tunnel, "alice@example.invalid");
        struct imap_mailbox *list;
        size_t n;
        CHECK(c && imap_list(c, c, &list, &n) == MAPISTORE_SUCCESS && find(list, n, "Clientes &AME-"));
        CHECK(subscribed(c, "Clientes &AME-"));
        CHECK(imap_delete_mailbox(c, "Clientes &AME-") == 0);
        talloc_free(c);
    }
    CHECK(imap_create_root_folder("alice@example.invalid", MAPISTORE_MAIL_ROLE, 0x1234, "a/b", root, &uri)
        == MAPISTORE_ERR_INVALID_PARAMETER);
    return 0;
}

/* A server that accepts but never answers (overloaded, stopped) fails the logon in seconds; the
   worker serving every user must not block for libetpan's default five minutes. */
static int test_silent_server_times_out(void)
{
    struct imap_settings silent = { .host = "127.0.0.1", .master_user = "openchange", .master_password = "x" };
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t len = sizeof a;
    time_t start;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s >= 0 && bind(s, (struct sockaddr *) &a, sizeof a) == 0 && listen(s, 1) == 0);
    CHECK(getsockname(s, (struct sockaddr *) &a, &len) == 0);
    silent.port = ntohs(a.sin_port);
    start = time(NULL);
    CHECK(imap_conn_open(root, &silent, "alice@example.invalid") == NULL);
    CHECK(time(NULL) - start < 30);
    close(s);
    return 0;
}

static int test_imap_down_is_an_error(void)
{
    struct imap_settings down = tunnel;
    struct mapistore_contexts_list *list = NULL;
    down.tunnel = "/nonexistent/imap";
    imap_backend_set_state(&down, false);
    CHECK(imap_list_contexts("alice@example.invalid", &ictx, root, &list) == MAPISTORE_ERR_CONN_REFUSED);
    imap_backend_set_state(NULL, false);
    CHECK(imap_list_contexts("alice@example.invalid", &ictx, root, &list) == MAPISTORE_SUCCESS && list == NULL);
    imap_backend_set_state(&tunnel, false);
    return 0;
}

static enum MAPITAGS message_columns[] = { PidTagSubject, PidTagSenderName, PidTagSenderSmtpAddress,
    PidTagDisplayTo, PidTagDisplayCc, PidTagMessageDeliveryTime, PidTagMessageSize, PidTagMessageFlags,
    PidTagHasAttachments, PidTagMessageClass, PidTagMid, PidTagClientSubmitTime, PidTagInternetMessageId };
#define N_MESSAGE_COLUMNS (sizeof message_columns / sizeof message_columns[0])

static int message_rows(const char *mailbox, void **tablep, uint32_t *count)
{
    void *folder = context_for(mailbox);
    CHECK(folder != NULL);
    CHECK(imap_folder_open_table(folder, root, MAPISTORE_MESSAGE_TABLE, 3, tablep, count) == MAPISTORE_SUCCESS);
    CHECK(imap_table_set_columns(*tablep, N_MESSAGE_COLUMNS, message_columns) == MAPISTORE_SUCCESS);
    return 0;
}

/* 2026-11-02 09:30:00 UTC as FILETIME (100 ns since 1601). */
#define NOV2_0930 ((uint64_t) (1793611800LL + 11644473600LL) * 10000000ULL)

static uint64_t filetime(const struct mapistore_property_data *d)
{
    const struct FILETIME *ft = d->data;
    return ((uint64_t) ft->dwHighDateTime << 32) | ft->dwLowDateTime;
}

static int test_message_table_columns(void)
{
    void *table;
    struct mapistore_property_data *r;
    uint32_t count = 0, flags;
    CHECK(!message_rows("Projects", &table, &count) && count == 2);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(r[0].error == 0 && strcmp(r[0].data, "Ol\xc3\xa1") == 0);
    CHECK(r[1].error == 0 && strcmp(r[1].data, "Jos\xc3\xa9") == 0);
    CHECK(r[2].error == 0 && strcmp(r[2].data, "jose@example.invalid") == 0);
    CHECK(r[3].error == 0 && strcmp(r[3].data, "Alice; bob@example.invalid") == 0);
    CHECK(r[4].error == 0 && strcmp(r[4].data, "Carol") == 0);
    CHECK(r[5].error == 0 && filetime(&r[5]) != 0);               /* INTERNALDATE: the time of the APPEND */
    CHECK(r[6].error == 0 && *(uint32_t *) r[6].data == strlen(latin1_message));
    flags = *(uint32_t *) r[7].data;
    CHECK(r[7].error == 0 && (flags & 0x1) && !(flags & 0x10)); /* MSGFLAG_READ, no MSGFLAG_HASATTACH */
    CHECK(r[8].error == 0 && *(uint8_t *) r[8].data == 0);
    CHECK(r[9].error == 0 && strcmp(r[9].data, "IPM.Note") == 0);
    CHECK(r[10].error == 0 && (*(uint64_t *) r[10].data & 0xFFFF) == 1);
    CHECK(r[11].error == 0 && filetime(&r[11]) == NOV2_0930);    /* Date: header */
    CHECK(r[12].error == MAPISTORE_ERR_NOT_FOUND);                /* no Message-ID header */
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 1, &r) == MAPISTORE_SUCCESS);
    CHECK(strcmp(r[0].data, "With attachment") == 0);
    flags = *(uint32_t *) r[7].data;
    CHECK(!(flags & 0x1) && (flags & 0x10) && *(uint8_t *) r[8].data == 1);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 2, &r) == MAPISTORE_ERR_NOT_FOUND);
    return 0;
}

static int test_message_ids_stable(void)
{
    void *table, *again;
    struct mapistore_property_data *r;
    uint32_t count;
    uint64_t mid;
    CHECK(!message_rows("INBOX", &table, &count) && count == 2);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    mid = *(uint64_t *) r[10].data;
    CHECK(r[12].error == 0 && strcmp(r[12].data, "<plain@example.invalid>") == 0);
    CHECK(!message_rows("INBOX", &again, &count));
    CHECK(imap_table_get_row(again, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(*(uint64_t *) r[10].data == mid);
    return 0;
}

/* A mailbox deleted and recreated in webmail has a new UIDVALIDITY: its messages get new MIDs. */
static int test_uidvalidity_change_new_mids(void)
{
    struct imap_conn *conn = imap_conn_open(root, &tunnel, "alice@example.invalid");
    mailimap *imap = imap_conn_session(conn);
    void *table;
    struct mapistore_property_data *r;
    uint32_t count;
    uint64_t before;
    CHECK(conn != NULL);
    CHECK(mailimap_create(imap, "Temp") == MAILIMAP_NO_ERROR);
    if (append(imap, "Temp", plain_message)) return 1;
    CHECK(!message_rows("Temp", &table, &count) && count == 1);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    before = *(uint64_t *) r[10].data;
    CHECK(mailimap_delete(imap, "Temp") == MAILIMAP_NO_ERROR);
    CHECK(mailimap_create(imap, "Temp") == MAILIMAP_NO_ERROR);
    if (append(imap, "Temp", plain_message)) return 1;
    CHECK(!message_rows("Temp", &table, &count) && count == 1);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(*(uint64_t *) r[10].data != before);
    CHECK(mailimap_delete(imap, "Temp") == MAILIMAP_NO_ERROR);
    talloc_free(conn);
    return 0;
}

/* The message ID of row `row` of `mailbox`'s message table. */
static uint64_t row_mid(const char *mailbox, uint32_t row, void **folderp)
{
    void *table;
    struct mapistore_property_data *r;
    uint32_t count;
    *folderp = context_for(mailbox);
    if (!*folderp || imap_folder_open_table(*folderp, root, MAPISTORE_MESSAGE_TABLE, 9, &table, &count) != MAPISTORE_SUCCESS ||
        imap_table_set_columns(table, N_MESSAGE_COLUMNS, message_columns) != MAPISTORE_SUCCESS ||
        imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, row, &r) != MAPISTORE_SUCCESS || r[10].error) {
        return 0;
    }
    return *(uint64_t *) r[10].data;
}

static enum MAPITAGS body_tags[] = { PidTagBody, PidTagHtml, PidTagNativeBody, PidTagSubject, PidTagInternetCodepage,
    PidTagMessageFlags };

static int open_message(const char *mailbox, uint32_t row, void **msgp, struct mapistore_property_data *data)
{
    void *folder;
    uint64_t mid = row_mid(mailbox, row, &folder);
    CHECK(mid != 0);
    CHECK(imap_folder_open_message(folder, root, mid, false, msgp) == MAPISTORE_SUCCESS && *msgp);
    CHECK(imap_properties_get(*msgp, root, 6, body_tags, data) == MAPISTORE_SUCCESS);
    return 0;
}

static int recipient(struct mapistore_message *m, uint32_t i, const char *column_name, uint32_t tag, const char **value)
{
    uint32_t c;
    for (c = 0; c < m->columns->cValues; c++) {
        if (m->columns->aulPropTag[c] == tag) {
            *value = m->recipients[i].data[c];
            return 0;
        }
    }
    fprintf(stderr, "no recipient column %s\n", column_name);
    return 1;
}

static int test_open_plain_message_body(void)
{
    void *msg;
    struct mapistore_property_data d[6];
    struct mapistore_message *m;
    const char *v;
    if (open_message("INBOX", 0, &msg, d)) return 1;
    CHECK(d[0].error == 0 && strcmp(d[0].data, "Hello from the fixture.\r\n") == 0);
    CHECK(d[1].error == MAPISTORE_ERR_NOT_FOUND);
    CHECK(d[2].error == 0 && *(uint32_t *) d[2].data == 1); /* plain text */
    CHECK(d[3].error == 0 && strcmp(d[3].data, "Plain hello") == 0);
    CHECK(imap_message_get_data(msg, root, &m) == MAPISTORE_SUCCESS);
    CHECK(strcmp(m->normalized_subject, "Plain hello") == 0 && m->recipients_count == 1);
    CHECK(m->recipients[0].type == MAPI_TO && m->recipients[0].username == NULL); /* SMTP, no directory lookup */
    if (recipient(m, 0, "PidTagDisplayName", PidTagDisplayName, &v)) return 1;
    CHECK(v && strcmp(v, "Alice") == 0);
    if (recipient(m, 0, "PidTagEmailAddress", PidTagEmailAddress, &v)) return 1;
    CHECK(v && strcmp(v, "alice@example.invalid") == 0);
    if (recipient(m, 0, "PidTagAddressType", PidTagAddressType, &v)) return 1;
    CHECK(v && strcmp(v, "SMTP") == 0);
    return 0;
}

static int test_charset_and_recipients(void)
{
    void *msg;
    struct mapistore_property_data d[6];
    struct mapistore_message *m;
    if (open_message("Projects", 0, &msg, d)) return 1;
    CHECK(d[0].error == 0 && strcmp(d[0].data, "Ol\xc3\xa1, tudo bem?\r\n") == 0); /* QP + ISO-8859-1 */
    CHECK(imap_message_get_data(msg, root, &m) == MAPISTORE_SUCCESS && m->recipients_count == 3);
    CHECK(m->recipients[0].type == MAPI_TO && m->recipients[1].type == MAPI_TO && m->recipients[2].type == MAPI_CC);
    return 0;
}

static int test_open_html_message_and_attachment(void)
{
    void *msg, *table, *att;
    struct mapistore_property_data d[6], *r, a[2];
    const struct Binary_r *bin;
    enum MAPITAGS att_columns[] = { PidTagAttachNumber, PidTagAttachLongFilename, PidTagAttachSize,
        PidTagAttachMimeTag, PidTagAttachMethod };
    enum MAPITAGS att_data[] = { PidTagAttachDataBinary, PidTagAttachLongFilename };
    uint32_t count = 0;
    if (open_message("Projects", 1, &msg, d)) return 1;
    bin = d[1].data;
    /* RFC 2046: the CRLF before a boundary belongs to the boundary, not to the part. */
    CHECK(d[1].error == 0 && bin->cb == strlen("<p>See <b>attached</b>.</p>"));
    CHECK(memcmp(bin->lpb, "<p>See <b>attached</b>.</p>", 27) == 0);
    CHECK(d[0].error == 0 && strcmp(d[0].data, "See attached.") == 0); /* text from the HTML */
    CHECK(*(uint32_t *) d[2].data == 3 && *(uint32_t *) d[4].data == 65001); /* HTML, UTF-8 */
    CHECK(imap_message_get_attachment_table(msg, root, &table, &count) == MAPISTORE_SUCCESS && count == 1);
    CHECK(imap_table_set_columns(table, 5, att_columns) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(*(uint32_t *) r[0].data == 0 && strcmp(r[1].data, "report.bin") == 0 && *(uint32_t *) r[2].data == 5);
    CHECK(strcmp(r[3].data, "application/octet-stream") == 0 && *(uint32_t *) r[4].data == 1); /* by value */
    CHECK(imap_message_open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
    CHECK(imap_properties_get(att, root, 2, att_data, a) == MAPISTORE_SUCCESS && a[0].error == 0);
    bin = a[0].data;
    CHECK(bin->cb == 5 && memcmp(bin->lpb, "\0\1\2\3\4", 5) == 0);
    CHECK(imap_message_open_attachment(msg, root, 1, &att) == MAPISTORE_ERR_NOT_FOUND);
    return 0;
}

static int test_malformed_mime_opens(void)
{
    void *msg, *table;
    struct mapistore_property_data d[6];
    uint32_t i, count;
    for (i = 0; i < sizeof odd_messages / sizeof odd_messages[0]; i++) {
        if (open_message("Odd", i, &msg, d)) return 1;
        CHECK(d[0].error == 0 && d[0].data && d[3].error == 0); /* some body text, a subject */
        CHECK(imap_message_get_attachment_table(msg, root, &table, &count) == MAPISTORE_SUCCESS);
        if (i == 2) CHECK(count == 1); /* the forwarded message */
    }
    CHECK(open_message("Odd", 3, &msg, d) == 0 && strcmp(d[3].data, "Raw \xef\xbf\xbd\xef\xbf\xbd bytes") == 0);
    /* the forwarded message opens as a message of its own (afEmbeddedMessage, RopOpenEmbeddedMessage) */
    {
        static enum MAPITAGS at[] = { PidTagAttachMethod };
        static enum MAPITAGS it[] = { PidTagSubject, PidTagBody, PidTagDisplayTo, PidTagSenderName };
        struct mapistore_property_data ad[1], idd[4];
        struct mapistore_message *im = NULL;
        const char *addr = NULL;
        void *att, *inner = NULL;
        uint64_t imid = 1;
        CHECK(open_message("Odd", 2, &msg, d) == 0);
        CHECK(imap_message_open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
        CHECK(imap_properties_get(att, root, 1, at, ad) == MAPISTORE_SUCCESS && ad[0].error == 0 && *(uint32_t *) ad[0].data == 5);
        CHECK(imap_message_open_embedded(att, root, &inner, &imid, &im) == MAPISTORE_SUCCESS && inner && imid == 0);
        CHECK(imap_properties_get(inner, root, 4, it, idd) == MAPISTORE_SUCCESS);
        CHECK(idd[0].error == 0 && strcmp(idd[0].data, "Inner") == 0);
        CHECK(idd[1].error == 0 && strstr(idd[1].data, "Inner body"));
        CHECK(idd[2].error == 0 && strcmp(idd[2].data, "Zed") == 0);
        CHECK(idd[3].error == 0 && strcmp(idd[3].data, "Why") == 0);
        CHECK(im && im->recipients_count == 1 && recipient(im, 0, "smtp", PidTagSmtpAddress, &addr) == 0 &&
              addr && strcmp(addr, "z@example.invalid") == 0);
        /* a plain attachment is not a message */
        CHECK(open_message("Projects", 1, &msg, d) == 0 && imap_message_open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
        CHECK(imap_message_open_embedded(att, root, &inner, &imid, NULL) == MAPISTORE_ERR_NOT_FOUND);
    }
    return 0;
}

/* Deleted in webmail (\Deleted + EXPUNGE) while Outlook keeps the ID: NOT_FOUND, not another message. */
static int test_expunged_mid_not_found(void)
{
    struct imap_conn *conn = imap_conn_open(root, &tunnel, "alice@example.invalid");
    mailimap *imap = imap_conn_session(conn);
    struct mailimap_flag_list *deleted;
    struct mailimap_store_att_flags *store;
    struct mailimap_set *set;
    void *folder, *msg = NULL;
    uint64_t gone;
    CHECK(conn != NULL);
    CHECK(mailimap_create(imap, "Gone") == MAILIMAP_NO_ERROR);
    if (append(imap, "Gone", plain_message) || append(imap, "Gone", second_message)) return 1;
    gone = row_mid("Gone", 0, &folder);
    CHECK(gone != 0);
    CHECK(mailimap_select(imap, "Gone") == MAILIMAP_NO_ERROR);
    deleted = mailimap_flag_list_new_empty();
    CHECK(deleted && mailimap_flag_list_add(deleted, mailimap_flag_new_deleted()) == MAILIMAP_NO_ERROR);
    store = mailimap_store_att_flags_new_add_flags_silent(deleted);
    set = mailimap_set_new_single(1);
    CHECK(store && set && mailimap_store(imap, set, store) == MAILIMAP_NO_ERROR);
    mailimap_set_free(set);
    mailimap_store_att_flags_free(store);
    CHECK(mailimap_expunge(imap) == MAILIMAP_NO_ERROR);
    CHECK(imap_folder_open_message(folder, root, gone, false, &msg) == MAPISTORE_ERR_NOT_FOUND && msg == NULL);
    /* ICS reports it as deleted (a move out of the folder in webmail), and only it. */
    {
        struct mapistore_backend b;
        struct UI8Array_r *ids = NULL;
        uint64_t cn = 0;
        memset(&b, 0, sizeof b);
        CHECK(mapistore_backend_init_defaults(&b) == MAPISTORE_SUCCESS);
        imap_backend_fill(&b);
        CHECK(b.folder.get_deleted_fmids(folder, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &cn) == MAPISTORE_SUCCESS);
        CHECK(ids && ids->cValues == 1 && ids->lpui8[0] == gone && cn != 0);
        CHECK(b.folder.get_deleted_fmids(folder, root, MAPISTORE_FOLDER_TABLE, 0, &ids, &cn) == MAPISTORE_SUCCESS);
        CHECK(ids && ids->cValues == 0);
    }
    CHECK(mailimap_delete(imap, "Gone") == MAILIMAP_NO_ERROR);
    talloc_free(conn);
    return 0;
}

/* SOGo's ActiveSync deletes by flagging \Deleted without expunging: gone from the table and reported deleted to ICS. */
static int test_flagged_deleted_hidden(void)
{
    struct imap_conn *conn = imap_conn_open(root, &tunnel, "alice@example.invalid");
    mailimap *imap = imap_conn_session(conn);
    struct mailimap_flag_list *deleted;
    struct mailimap_store_att_flags *store;
    struct mailimap_set *set;
    struct mapistore_backend b;
    struct UI8Array_r *ids = NULL;
    void *folder, *table;
    uint64_t gone, kept, cn = 0;
    uint32_t n = 0;
    CHECK(conn != NULL);
    CHECK(mailimap_create(imap, "Flagged") == MAILIMAP_NO_ERROR);
    if (append(imap, "Flagged", plain_message) || append(imap, "Flagged", second_message)) return 1;
    gone = row_mid("Flagged", 0, &folder);
    kept = row_mid("Flagged", 1, &folder);
    CHECK(gone != 0 && kept != 0);
    CHECK(mailimap_select(imap, "Flagged") == MAILIMAP_NO_ERROR);
    deleted = mailimap_flag_list_new_empty();
    CHECK(deleted && mailimap_flag_list_add(deleted, mailimap_flag_new_deleted()) == MAILIMAP_NO_ERROR);
    store = mailimap_store_att_flags_new_add_flags_silent(deleted);
    set = mailimap_set_new_single(1);
    CHECK(store && set && mailimap_store(imap, set, store) == MAILIMAP_NO_ERROR);
    mailimap_set_free(set);
    mailimap_store_att_flags_free(store);
    CHECK(imap_folder_open_table(folder, root, MAPISTORE_MESSAGE_TABLE, 1, &table, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(row_mid("Flagged", 0, &folder) == kept);
    memset(&b, 0, sizeof b);
    CHECK(mapistore_backend_init_defaults(&b) == MAPISTORE_SUCCESS);
    imap_backend_fill(&b);
    CHECK(b.folder.get_deleted_fmids(folder, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &cn) == MAPISTORE_SUCCESS);
    CHECK(ids && ids->cValues == 1 && ids->lpui8[0] == gone);
    CHECK(mailimap_delete(imap, "Flagged") == MAILIMAP_NO_ERROR);
    talloc_free(conn);
    return 0;
}

static int test_oversize_message_notice(void)
{
    struct imap_settings small = tunnel;
    void *msg, *table;
    struct mapistore_property_data d[6];
    uint32_t count = 9;
    small.max_message_size = 100;
    imap_backend_set_state(&small, false);
    if (open_message("Projects", 1, &msg, d)) return 1;
    CHECK(d[0].error == 0 && strstr(d[0].data, "too large") != NULL && d[1].error == MAPISTORE_ERR_NOT_FOUND);
    CHECK(imap_message_get_attachment_table(msg, root, &table, &count) == MAPISTORE_SUCCESS && count == 0);
    imap_backend_set_state(&tunnel, false);
    return 0;
}

/* Configured but unusable (password file mode, typo): an error, never an empty list that would
   make provisioning drop every IMAP folder. */
static int test_broken_config_is_an_error(void)
{
    struct mapistore_contexts_list *list = NULL;
    imap_backend_set_state(NULL, true);
    CHECK(imap_list_contexts("alice@example.invalid", &ictx, root, &list) == MAPISTORE_ERR_CONN_REFUSED);
    imap_backend_set_state(&tunnel, false);
    return 0;
}

/* Bodies are not cut at the header limit. */
static int test_large_body_complete(void)
{
    struct imap_conn *conn = imap_conn_open(root, &tunnel, "alice@example.invalid");
    char *big = talloc_asprintf(root, "From: x@example.invalid\r\nSubject: Big\r\n\r\n");
    void *msg;
    struct mapistore_property_data d[6];
    size_t i;
    CHECK(conn && big);
    for (i = 0; i < 2000; i++) big = talloc_asprintf_append_buffer(big, "line %04zu of a long body\r\n", i);
    CHECK(mailimap_create(imap_conn_session(conn), "Big") == MAILIMAP_NO_ERROR);
    if (append(imap_conn_session(conn), "Big", big)) return 1;
    if (open_message("Big", 0, &msg, d)) return 1;
    CHECK(d[0].error == 0 && strlen(d[0].data) == 2000 * strlen("line 0000 of a long body\r\n"));
    CHECK(mailimap_delete(imap_conn_session(conn), "Big") == MAILIMAP_NO_ERROR);
    talloc_free(conn);
    return 0;
}

/* Dovecot restarted under a live session: the next call reconnects instead of failing for good. */
static int test_reconnect_after_drop(void)
{
    struct imap_folder *inbox = context_for("INBOX");
    struct imap_conn *conn;
    uint32_t count = 0;
    CHECK(inbox != NULL && (conn = imap_context_conn(inbox->ctx)) != NULL);
    CHECK(imap_conn_pid(conn) > 0 && kill(imap_conn_pid(conn), SIGKILL) == 0);
    waitpid(imap_conn_pid(conn), NULL, 0);
    /* The first call already works: Outlook's first write after a night idle failed (lab, item 11). */
    CHECK(imap_folder_get_child_count(inbox, MAPISTORE_MESSAGE_TABLE, &count) == MAPISTORE_SUCCESS && count == 2);
    return 0;
}

/* Outlook sorts (by delivery time) and restricts (unread only, ICS change numbers) before
   QueryRows; without them the table answered nothing. */
static int test_sort_and_restrict(void)
{
    enum MAPITAGS cols[] = { PidTagSubject };
    struct SSortOrder asc = { PidTagSubject, TABLE_SORT_ASCEND }, desc = { PidTagSubject, TABLE_SORT_DESCEND };
    struct SSortOrderSet by_subject = { .cSorts = 1, .aSort = &asc };
    struct mapi_SRestriction unread = { .rt = RES_BITMASK };
    struct mapi_SRestriction has_id = { .rt = RES_EXIST };
    struct mapi_SRestriction prefix = { .rt = RES_CONTENT };
    struct mapistore_property_data *r;
    void *table;
    uint32_t count;
    uint8_t status = 0xFF;
    CHECK(imap_folder_open_table(context_for("Projects"), root, MAPISTORE_MESSAGE_TABLE, 6, &table, &count) == MAPISTORE_SUCCESS && count == 2);
    CHECK(imap_table_set_columns(table, 1, cols) == MAPISTORE_SUCCESS);
    CHECK(imap_table_set_sort_order(table, &by_subject, &status) == MAPISTORE_SUCCESS && status == 0);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(strcmp(r[0].data, "Ol\xc3\xa1") == 0);
    by_subject.aSort = &desc;
    CHECK(imap_table_set_sort_order(table, &by_subject, &status) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(strcmp(r[0].data, "With attachment") == 0);
    /* "Unread": MSGFLAG_READ clear. */
    unread.res.resBitmask.relMBR = BMR_EQZ;
    unread.res.resBitmask.ulPropTag = PidTagMessageFlags;
    unread.res.resBitmask.ulMask = 0x1;
    CHECK(imap_table_set_restrictions(table, &unread, &status) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row_count(table, MAPISTORE_PREFILTERED_QUERY, &count) == MAPISTORE_SUCCESS && count == 1);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(strcmp(r[0].data, "With attachment") == 0);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 1, &r) == MAPISTORE_ERR_NOT_FOUND);
    has_id.res.resExist.ulPropTag = PidTagInternetMessageId;
    CHECK(imap_table_set_restrictions(table, &has_id, &status) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row_count(table, MAPISTORE_PREFILTERED_QUERY, &count) == MAPISTORE_SUCCESS && count == 0);
    prefix.res.resContent.fuzzy = 0x00010002; /* FL_PREFIX | FL_IGNORECASE */
    prefix.res.resContent.ulPropTag = PidTagSubject;
    prefix.res.resContent.lpProp.ulPropTag = PidTagSubject;
    prefix.res.resContent.lpProp.value.lpszW = "with";
    CHECK(imap_table_set_restrictions(table, &prefix, &status) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row_count(table, MAPISTORE_PREFILTERED_QUERY, &count) == MAPISTORE_SUCCESS && count == 1);
    CHECK(imap_table_set_restrictions(table, NULL, &status) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row_count(table, MAPISTORE_PREFILTERED_QUERY, &count) == MAPISTORE_SUCCESS && count == 2);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(strcmp(r[0].data, "With attachment") == 0); /* the sort order stays */
    return 0;
}

/* A client restriction whose value type disagrees with its tag, or a string restriction on a
   binary column, is unsupported (rows pass), never a read through the wrong union member. */
static int test_mistyped_restriction_ignored(void)
{
    struct mapi_SRestriction r = { .rt = RES_PROPERTY };
    void *table;
    uint32_t count;
    uint8_t status = 0xFF;
    CHECK(imap_folder_open_table(context_for("Projects"), root, MAPISTORE_MESSAGE_TABLE, 7, &table, &count) == MAPISTORE_SUCCESS && count == 2);
    r.res.resProperty.relop = 4; /* RELOP_EQ */
    r.res.resProperty.ulPropTag = PidTagChangeKey;
    r.res.resProperty.lpProp.ulPropTag = PidTagMessageFlags;
    r.res.resProperty.lpProp.value.l = 5;
    CHECK(imap_table_set_restrictions(table, &r, &status) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row_count(table, MAPISTORE_PREFILTERED_QUERY, &count) == MAPISTORE_SUCCESS && count == 2);
    r.rt = RES_CONTENT;
    r.res.resContent.fuzzy = 1; /* FL_SUBSTRING */
    r.res.resContent.ulPropTag = PidTagChangeKey;
    r.res.resContent.lpProp.ulPropTag = PidTagSubject;
    r.res.resContent.lpProp.value.lpszW = "x";
    CHECK(imap_table_set_restrictions(table, &r, &status) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row_count(table, MAPISTORE_PREFILTERED_QUERY, &count) == MAPISTORE_SUCCESS && count == 2);
    r.res.resContent.ulPropTag = PidTagSubject;
    r.res.resContent.lpProp.value.lpszW = NULL;
    CHECK(imap_table_set_restrictions(table, &r, &status) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row_count(table, MAPISTORE_PREFILTERED_QUERY, &count) == MAPISTORE_SUCCESS && count == 2);
    return 0;
}

static uint64_t next_cn = 0x5000;
static enum mapistore_error fake_cn(struct imap_context *ctx, uint64_t *cn)
{
    *cn = (exchange_globcnt(next_cn++) << 16) | 0x0001;
    return MAPISTORE_SUCCESS;
}

/* ICS (cached mode) aborts without PidTagChangeNumber on folders, and without the change number,
   change key and predecessor list on messages (oxcfxics.c). */
static int test_change_numbers(void)
{
    enum MAPITAGS tags[] = { PidTagChangeNumber, PidTagChangeKey, PidTagPredecessorChangeList, PidTagLastModificationTime };
    struct mapistore_property_data d[6], again[4], *r; /* open_message fills 6 */
    struct imap_folder *folder;
    void *table, *msg;
    const struct Binary_r *key, *pcl;
    uint64_t folder_cn, message_cn;
    uint32_t count;
    imap_backend_set_cn_source(fake_cn);
    CHECK((folder = context_for("Projects")) != NULL);
    CHECK(imap_properties_get(folder, root, 4, tags, d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == 0 && d[1].error == 0 && d[2].error == 0 && d[3].error == 0);
    folder_cn = *(uint64_t *) d[0].data;
    key = d[1].data;
    pcl = d[2].data;
    CHECK((folder_cn & 0xFFFF) == 1 && key->cb == 22 && pcl->cb == 23 && pcl->lpb[0] == 22);
    CHECK(memcmp(key->lpb, "\x44\x33\x22\x11\x66\x55\x88\x77", 8) == 0); /* replica GUID, NDR */
    CHECK(memcmp(pcl->lpb + 1, key->lpb, 22) == 0);
    CHECK(imap_properties_get(context_for("Projects"), root, 4, tags, again) == MAPISTORE_SUCCESS);
    CHECK(*(uint64_t *) again[0].data == folder_cn); /* unchanged folder, same change number */
    /* Messages carry their own, stable while their flags do not change. */
    CHECK(imap_folder_open_table(folder, root, MAPISTORE_MESSAGE_TABLE, 4, &table, &count) == MAPISTORE_SUCCESS && count == 2);
    CHECK(imap_table_set_columns(table, 4, tags) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &r) == MAPISTORE_SUCCESS);
    CHECK(r[0].error == 0 && r[1].error == 0 && r[2].error == 0);
    message_cn = *(uint64_t *) r[0].data;
    CHECK(message_cn != folder_cn && ((const struct Binary_r *) r[1].data)->cb == 22);
    CHECK(open_message("Projects", 0, &msg, d) == 0);
    CHECK(imap_properties_get(msg, root, 4, tags, again) == MAPISTORE_SUCCESS);
    CHECK(again[0].error == 0 && *(uint64_t *) again[0].data == message_cn);
    /* New mail in the folder changes the folder's change number. */
    {
        struct imap_conn *conn = imap_conn_open(root, &tunnel, "alice@example.invalid");
        CHECK(conn && !append(imap_conn_session(conn), "Projects", second_message));
        CHECK(imap_properties_get(context_for("Projects"), root, 4, tags, again) == MAPISTORE_SUCCESS);
        CHECK(*(uint64_t *) again[0].data != folder_cn);
        talloc_free(conn);
    }
    return 0;
}

/* M5: cached-mode Outlook resyncs a folder when its hierarchy row brings a newer commit time. */
static int test_folder_commit_time_present(void)
{
    enum MAPITAGS tags[] = { PidTagLocalCommitTimeMax, PidTagLastModificationTime };
    struct mapistore_property_data d[2];
    const struct FILETIME *a, *b;
    CHECK(imap_properties_get(context_for("Projects"), root, 2, tags, d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == MAPISTORE_SUCCESS && d[1].error == MAPISTORE_SUCCESS);
    a = d[0].data; b = d[1].data;
    CHECK(a->dwHighDateTime == b->dwHighDateTime && a->dwLowDateTime == b->dwLowDateTime);
    return 0;
}

static uint64_t commit_time(const char *mailbox)
{
    enum MAPITAGS tag = PidTagLocalCommitTimeMax;
    struct mapistore_property_data d;
    const struct FILETIME *ft;
    if (imap_properties_get(context_for(mailbox), root, 1, &tag, &d) != MAPISTORE_SUCCESS || d.error) return 0;
    ft = d.data;
    return ((uint64_t) ft->dwHighDateTime << 32) | ft->dwLowDateTime;
}

/* A flag-only change (\Flagged from SOGo) moves no count, yet Outlook must see the folder changed. */
static int test_folder_commit_time_on_flag_change(void)
{
    struct imap_conn *c = imap_conn_open(root, &tunnel, "alice@example.invalid");
    struct imap_status st;
    uint64_t before, after;
    CHECK(c && imap_status(c, "Projects", &st) == MAPISTORE_SUCCESS && st.uidnext > 1);
    before = commit_time("Projects");
    CHECK(before != 0);
    sleep(1);
    CHECK(imap_uid_set_flags(c, "Projects", st.uidnext - 1, IMAP_FLAG_FLAGGED, 0) == 0);
    after = commit_time("Projects");
    CHECK(after > before);
    CHECK(imap_uid_set_flags(c, "Projects", st.uidnext - 1, 0, IMAP_FLAG_FLAGGED) == 0);
    talloc_free(c);
    return 0;
}

/* Every operation gets a default: emsmdb calls preload_message_bodies during cached-mode sync,
   and an unset pointer in a stack-allocated backend crashed the daemon. */
static int test_defaults_cover_every_operation(void)
{
    struct mapistore_backend b;
    memset(&b, 0xA5, sizeof b);
    CHECK(mapistore_backend_init_defaults(&b) == MAPISTORE_SUCCESS);
    CHECK((void *) b.folder.preload_message_bodies != (void *) 0xA5A5A5A5A5A5A5A5ULL);
    CHECK((void *) b.folder.move_folder != (void *) 0xA5A5A5A5A5A5A5A5ULL);
    CHECK((void *) b.folder.copy_folder != (void *) 0xA5A5A5A5A5A5A5A5ULL);
    CHECK((void *) b.message.create_embedded_message != (void *) 0xA5A5A5A5A5A5A5A5ULL);
    CHECK((void *) b.message.purge != (void *) 0xA5A5A5A5A5A5A5A5ULL);
    CHECK(b.folder.preload_message_bodies(NULL, MAPISTORE_MESSAGE_TABLE, NULL) == MAPISTORE_SUCCESS);
    return 0;
}

static bool has_tag(const struct SPropTagArray *a, enum MAPITAGS tag)
{
    uint32_t i;
    for (i = 0; a && i < a->cValues; i++) {
        if (a->aulPropTag[i] == tag) return true;
    }
    return false;
}

/* ICS full sync and GetPropertiesAll send what get_available_properties lists: without it,
   cached-mode Outlook receives messages with no subject, sender or body and hides them. */
static int test_available_properties(void)
{
    struct SPropTagArray *props = NULL;
    void *msg, *att;
    struct mapistore_property_data d[6];
    CHECK(imap_properties_available(context_for("INBOX"), root, &props) == MAPISTORE_SUCCESS);
    CHECK(has_tag(props, PidTagDisplayName) && has_tag(props, PidTagContentCount) && has_tag(props, PidTagChangeNumber));
    CHECK(open_message("Projects", 1, &msg, d) == 0);
    CHECK(imap_properties_available(msg, root, &props) == MAPISTORE_SUCCESS);
    CHECK(has_tag(props, PidTagSubject) && has_tag(props, PidTagSenderName) && has_tag(props, PidTagMessageClass));
    CHECK(has_tag(props, PidTagBody) && has_tag(props, PidTagHtml) && has_tag(props, PidTagMessageDeliveryTime));
    CHECK(has_tag(props, PidTagChangeNumber) && has_tag(props, PidTagChangeKey) && has_tag(props, PidTagPredecessorChangeList));
    CHECK(!has_tag(props, PidTagInternetMessageId)); /* this message has no Message-ID header */
    CHECK(imap_message_open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
    CHECK(imap_properties_available(att, root, &props) == MAPISTORE_SUCCESS);
    CHECK(has_tag(props, PidTagAttachDataBinary) && has_tag(props, PidTagAttachLongFilename));
    /* ICS contents sync takes the message properties from the message table (RopSyncConfigure). */
    {
        void *table;
        uint32_t count;
        CHECK(imap_folder_open_table(context_for("INBOX"), root, MAPISTORE_MESSAGE_TABLE, 5, &table, &count) == MAPISTORE_SUCCESS);
        CHECK(imap_table_available(table, root, &props) == MAPISTORE_SUCCESS);
        CHECK(has_tag(props, PidTagSubject) && has_tag(props, PidTagBody) && has_tag(props, PidTagMessageClass));
    }
    return 0;
}

/* emsmdb knows a context root by the folder ID it provisioned, not by the one the indexing
   holds for the URI: children must name that ID as parent, or Outlook orphans them. */
static int test_root_folder_takes_core_fid(void)
{
    struct mapistore_backend b;
    void *inbox = context_for("Projects"), *rootf = NULL, *table = NULL;
    struct mapistore_property_data *row = NULL;
    enum MAPITAGS tags[] = { PidTagFolderId, PidTagParentFolderId };
    struct mapistore_property_data d[1];
    uint32_t count = 0;
    const uint64_t core_fid = 0xf503000000000001ULL;
    memset(&b, 0, sizeof b);
    CHECK(inbox != NULL && mapistore_backend_init_defaults(&b) == MAPISTORE_SUCCESS);
    imap_backend_fill(&b);
    CHECK(b.context.get_root_folder(inbox, root, core_fid, &rootf) == MAPISTORE_SUCCESS && rootf);
    CHECK(imap_properties_get(rootf, root, 1, tags, d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == MAPISTORE_SUCCESS && *(uint64_t *) d[0].data == core_fid);
    CHECK(imap_folder_open_table(rootf, root, MAPISTORE_FOLDER_TABLE, 1, &table, &count) == MAPISTORE_SUCCESS && count >= 1);
    CHECK(imap_table_set_columns(table, 2, tags) == MAPISTORE_SUCCESS);
    CHECK(imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &row) == MAPISTORE_SUCCESS);
    CHECK(row[1].error == MAPISTORE_SUCCESS && *(uint64_t *) row[1].data == core_fid);
    return 0;
}

/* M4: wire-level checks of the writes, each on mailboxes it creates. */

static struct imap_conn *wconn(void)
{
    return imap_conn_open(root, &tunnel, "alice@example.invalid");
}

static uint32_t count_of(struct imap_conn *c, const char *mailbox)
{
    struct imap_status st;
    return imap_status(c, mailbox, &st) == MAPISTORE_SUCCESS ? st.messages : 0xffffffff;
}

/* FLAGS (space-joined) and Message-ID of one UID; false when the UID is gone. */
static bool uid_info(struct imap_conn *c, const char *mailbox, uint32_t uid, char **flags, char **msgid)
{
    mailimap *imap = imap_conn_session(c);
    struct mailimap_set *set = mailimap_set_new_single(uid);
    struct mailimap_fetch_type *ft = mailimap_fetch_type_new_fetch_att_list_empty();
    clist *result = NULL;
    clistiter *it, *a, *f;
    bool found = false;

    *flags = talloc_strdup(root, "");
    if (msgid) *msgid = NULL;
    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_flags());
    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_envelope());
    if (mailimap_select(imap, mailbox) == MAILIMAP_NO_ERROR &&
        mailimap_uid_fetch(imap, set, ft, &result) == MAILIMAP_NO_ERROR) {
        for (it = clist_begin(result); it; it = clist_next(it)) {
            struct mailimap_msg_att *m = clist_content(it);
            for (a = clist_begin(m->att_list); a; a = clist_next(a)) {
                struct mailimap_msg_att_item *item = clist_content(a);
                if (item->att_type == MAILIMAP_MSG_ATT_ITEM_STATIC &&
                    item->att_data.att_static->att_type == MAILIMAP_MSG_ATT_UID) {
                    found = found || item->att_data.att_static->att_data.att_uid == uid;
                } else if (item->att_type == MAILIMAP_MSG_ATT_ITEM_STATIC &&
                           item->att_data.att_static->att_type == MAILIMAP_MSG_ATT_ENVELOPE && msgid) {
                    const char *id = item->att_data.att_static->att_data.att_env->env_message_id;
                    *msgid = id ? talloc_strdup(root, id) : NULL;
                } else if (item->att_type == MAILIMAP_MSG_ATT_ITEM_DYNAMIC && item->att_data.att_dyn->att_list) {
                    for (f = clist_begin(item->att_data.att_dyn->att_list); f; f = clist_next(f)) {
                        struct mailimap_flag_fetch *ff = clist_content(f);
                        const struct mailimap_flag *fl = ff->fl_flag;
                        const char *name = NULL;
                        if (ff->fl_type != MAILIMAP_FLAG_FETCH_OTHER || !fl) continue;
                        switch (fl->fl_type) {
                        case MAILIMAP_FLAG_SEEN: name = "\\Seen"; break;
                        case MAILIMAP_FLAG_FLAGGED: name = "\\Flagged"; break;
                        case MAILIMAP_FLAG_ANSWERED: name = "\\Answered"; break;
                        case MAILIMAP_FLAG_DELETED: name = "\\Deleted"; break;
                        case MAILIMAP_FLAG_DRAFT: name = "\\Draft"; break;
                        case MAILIMAP_FLAG_KEYWORD: name = fl->fl_data.fl_keyword; break;
                        default: break;
                        }
                        if (name) *flags = talloc_asprintf_append(*flags, " %s", name);
                    }
                }
            }
        }
    }
    if (result) mailimap_fetch_list_free(result);
    mailimap_fetch_type_free(ft);
    mailimap_set_free(set);
    return found;
}

static bool has_flag(const char *flags, const char *flag)
{
    char *padded = talloc_asprintf(root, "%s ", flags), *needle = talloc_asprintf(root, " %s ", flag);
    return strstr(padded, needle) != NULL;
}

static const char w_msg1[] = "From: a@example.invalid\r\nSubject: one\r\nMessage-ID: <m1@example.invalid>\r\n\r\none\r\n";
static const char w_msg2[] = "From: a@example.invalid\r\nSubject: two\r\nMessage-ID: <m2@example.invalid>\r\n\r\ntwo\r\n";

static int test_uid_move_copy(void)
{
    struct imap_conn *c = wconn();
    mailimap *imap;
    uint32_t uids[2] = { 2, 1 }, dest[2] = { 0, 0 }, validity = 0;
    char *flags, *id;
    CHECK(c != NULL);
    imap = imap_conn_session(c);
    CHECK(mailimap_create(imap, "W1") == MAILIMAP_NO_ERROR);
    mailimap_create(imap, "Archive");
    if (append(imap, "W1", w_msg1) || append(imap, "W1", w_msg2)) return 1;
    /* Copy, UIDs out of order: each dest UID belongs to its own source UID. */
    CHECK(imap_uid_move(c, "W1", uids, 2, "Archive", true, &validity, dest) == 0);
    CHECK(validity != 0 && dest[0] && dest[1] && dest[0] != dest[1]);
    CHECK(count_of(c, "W1") == 2 && count_of(c, "Archive") == 2);
    CHECK(uid_info(c, "Archive", dest[0], &flags, &id) && id && strstr(id, "m2@example.invalid"));
    CHECK(uid_info(c, "Archive", dest[1], &flags, &id) && id && strstr(id, "m1@example.invalid"));
    /* Move one: the source loses it. */
    CHECK(imap_uid_move(c, "W1", uids, 1, "Archive", false, &validity, dest) == 0);
    CHECK(count_of(c, "W1") == 1 && count_of(c, "Archive") == 3);
    CHECK(uid_info(c, "Archive", dest[0], &flags, &id) && id && strstr(id, "m2@example.invalid"));
    CHECK(!uid_info(c, "W1", 2, &flags, NULL));
    /* A refused move (no such mailbox) is an error. */
    CHECK(imap_uid_move(c, "W1", uids + 1, 1, "NoSuchBox", false, &validity, dest) == -1);
    CHECK(count_of(c, "W1") == 1);
    talloc_free(c);
    return 0;
}

static int test_expunge_only_given_uid(void)
{
    struct imap_conn *c = wconn();
    mailimap *imap;
    uint32_t one = 1;
    char *flags;
    CHECK(c != NULL);
    imap = imap_conn_session(c);
    CHECK(mailimap_create(imap, "W2") == MAILIMAP_NO_ERROR);
    if (append(imap, "W2", w_msg1) || append(imap, "W2", w_msg2)) return 1;
    /* UID 2 stands for a message webmail marked \Deleted but did not expunge. */
    CHECK(imap_uid_set_flags(c, "W2", 1, IMAP_FLAG_DELETED, 0) == 0);
    CHECK(imap_uid_set_flags(c, "W2", 2, IMAP_FLAG_DELETED, 0) == 0);
    CHECK(imap_uid_expunge(c, "W2", &one, 1) == 0);
    CHECK(count_of(c, "W2") == 1);
    CHECK(!uid_info(c, "W2", 1, &flags, NULL));
    CHECK(uid_info(c, "W2", 2, &flags, NULL) && has_flag(flags, "\\Deleted"));
    talloc_free(c);
    return 0;
}

static int test_append_and_flags(void)
{
    static const char msg[] = "From: a@example.invalid\r\nSubject: draft\r\n\r\nbody\r\n";
    struct imap_conn *c = wconn();
    uint32_t validity = 0, uid = 0;
    char *flags;
    CHECK(c != NULL);
    CHECK(mailimap_create(imap_conn_session(c), "W3") == MAILIMAP_NO_ERROR);
    CHECK(imap_append(c, "W3", msg, strlen(msg), IMAP_FLAG_SEEN | IMAP_FLAG_DRAFT, &validity, &uid) == 0);
    CHECK(validity != 0 && uid != 0);
    CHECK(uid_info(c, "W3", uid, &flags, NULL) && has_flag(flags, "\\Seen") && has_flag(flags, "\\Draft"));
    CHECK(imap_uid_set_flags(c, "W3", uid, IMAP_FLAG_FLAGGED | IMAP_FLAG_FORWARDED, IMAP_FLAG_SEEN) == 0);
    CHECK(uid_info(c, "W3", uid, &flags, NULL));
    CHECK(has_flag(flags, "\\Flagged") && has_flag(flags, "$Forwarded") && !has_flag(flags, "\\Seen"));
    CHECK(imap_append(c, "NoSuchBox", msg, strlen(msg), 0, &validity, &uid) == -1);
    talloc_free(c);
    return 0;
}

static bool subscribed(struct imap_conn *c, const char *name)
{
    clist *res = NULL;
    clistiter *it;
    bool found = false;
    if (mailimap_lsub(imap_conn_session(c), "", "*", &res) != MAILIMAP_NO_ERROR) return false;
    for (it = clist_begin(res); it; it = clist_next(it)) {
        const struct mailimap_mailbox_list *mb = clist_content(it);
        found = found || (mb->mb_name && strcmp(mb->mb_name, name) == 0);
    }
    mailimap_list_result_free(res);
    return found;
}

static int test_mailbox_lifecycle(void)
{
    struct imap_conn *c = wconn();
    struct imap_mailbox *list;
    size_t n;
    CHECK(c != NULL);
    CHECK(imap_create_mailbox(c, "Tmp", true) == 0 && subscribed(c, "Tmp"));
    CHECK(imap_create_mailbox(c, "Tmp3", false) == 0 && !subscribed(c, "Tmp3"));
    CHECK(imap_create_mailbox(c, "Tmp/Kid", true) == 0);
    CHECK(imap_create_mailbox(c, "Tmp", true) == -1);
    CHECK(imap_rename_mailbox(c, "Tmp", "Tmp2") == 0);
    CHECK(subscribed(c, "Tmp2") && subscribed(c, "Tmp2/Kid") && !subscribed(c, "Tmp") && !subscribed(c, "Tmp/Kid"));
    CHECK(imap_delete_mailbox(c, "Tmp2/Kid") == 0);
    CHECK(imap_delete_mailbox(c, "Tmp2") == 0 && imap_delete_mailbox(c, "Tmp3") == 0);
    CHECK(!subscribed(c, "Tmp2"));
    CHECK(imap_delete_mailbox(c, "Tmp2") == -1);
    CHECK(imap_list(c, c, &list, &n) == MAPISTORE_SUCCESS);
    CHECK(!find(list, n, "Tmp") && !find(list, n, "Tmp2") && !find(list, n, "Tmp3"));
    talloc_free(c);
    return 0;
}

/* M4 Task 3: message writes through the backend operations. */

static struct mapistore_backend *ops(void)
{
    static struct mapistore_backend b;
    static bool filled;
    if (!filled) {
        memset(&b, 0, sizeof b);
        if (mapistore_backend_init_defaults(&b) != MAPISTORE_SUCCESS) return NULL;
        imap_backend_fill(&b);
        imap_message_fill(&b);
        filled = true;
    }
    return &b;
}

/* The mid of the message with this subject in `mailbox`'s message table (0 if none). */
static uint64_t mid_by_subject(const char *mailbox, const char *subject, void **folderp)
{
    void *table;
    struct mapistore_property_data *r;
    uint32_t count, i;
    *folderp = context_for(mailbox);
    if (!*folderp || imap_folder_open_table(*folderp, root, MAPISTORE_MESSAGE_TABLE, 9, &table, &count) != MAPISTORE_SUCCESS ||
        imap_table_set_columns(table, N_MESSAGE_COLUMNS, message_columns) != MAPISTORE_SUCCESS) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (imap_table_get_row(table, root, MAPISTORE_PREFILTERED_QUERY, i, &r) == MAPISTORE_SUCCESS &&
            !r[0].error && !r[10].error && strcmp(r[0].data, subject) == 0) {
            return *(uint64_t *) r[10].data;
        }
    }
    return 0;
}

static const char *subject_of(void *folder, uint64_t mid)
{
    void *msg;
    enum MAPITAGS tag = PidTagSubject;
    struct mapistore_property_data d;
    if (imap_folder_open_message(folder, root, mid, false, &msg) != MAPISTORE_SUCCESS ||
        imap_properties_get(msg, root, 1, &tag, &d) != MAPISTORE_SUCCESS || d.error) return NULL;
    return d.data;
}

static int test_backend_move_binds_target_mid(void)
{
    struct imap_conn *c = wconn();
    void *projects, *archive, *msg;
    uint64_t mid, copy_mid = 0x9002, move_mid = 0x9001;
    uint32_t before;
    CHECK(c != NULL && ops());
    mid = mid_by_subject("Projects", "With attachment", &projects);
    archive = context_for("Archive");
    CHECK(mid && projects && archive);
    before = count_of(c, "Archive");
    /* Copy: both open. */
    CHECK(ops()->folder.move_copy_messages(archive, projects, root, 1, &mid, &copy_mid, NULL, NULL, 1) == MAPISTORE_SUCCESS);
    CHECK(subject_of(archive, copy_mid) && strcmp(subject_of(archive, copy_mid), "With attachment") == 0);
    CHECK(subject_of(projects, mid) != NULL);
    /* Move: the target mid opens in Archive, the old one is gone. */
    CHECK(ops()->folder.move_copy_messages(archive, projects, root, 1, &mid, &move_mid, NULL, NULL, 0) == MAPISTORE_SUCCESS);
    CHECK(subject_of(archive, move_mid) && strcmp(subject_of(archive, move_mid), "With attachment") == 0);
    CHECK(imap_folder_open_message(projects, root, mid, false, &msg) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(count_of(c, "Archive") == before + 2);
    /* A folder of another backend (not an IMAP folder object) is refused. */
    {
        uint32_t not_a_folder = 0;
        CHECK(ops()->folder.move_copy_messages(&not_a_folder, archive, root, 1, &move_mid, &copy_mid, NULL, NULL, 0) == MAPISTORE_ERR_DENIED);
    }
    talloc_free(c);
    return 0;
}

static int test_backend_hard_delete(void)
{
    struct imap_conn *c = wconn();
    void *folder, *msg;
    uint64_t mid;
    CHECK(c != NULL && ops());
    CHECK(mailimap_create(imap_conn_session(c), "W4") == MAILIMAP_NO_ERROR);
    if (append(imap_conn_session(c), "W4", w_msg1) || append(imap_conn_session(c), "W4", w_msg2)) return 1;
    mid = mid_by_subject("W4", "one", &folder);
    CHECK(mid && folder);
    CHECK(ops()->folder.delete_message(folder, mid, MAPISTORE_SOFT_DELETE) == MAPISTORE_SUCCESS);
    CHECK(imap_folder_open_message(folder, root, mid, false, &msg) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(count_of(c, "W4") == 1);
    {
        char *uri; bool soft;
        CHECK(fi_get_uri(&ictx, "alice@example.invalid", root, mid, &uri, &soft) == MAPISTORE_ERR_NOT_FOUND);
    }
    talloc_free(c);
    return 0;
}

static int set_long(void *object, uint32_t tag, uint32_t value)
{
    struct SPropValue v;
    struct SRow row = { .cValues = 1, .lpProps = &v };
    memset(&v, 0, sizeof v);
    v.ulPropTag = tag;
    v.value.l = value;
    CHECK(ops()->properties.set_properties(object, &row) == MAPISTORE_SUCCESS);
    return 0;
}

static int test_read_and_follow_up_flags(void)
{
    struct imap_conn *c = wconn();
    void *folder, *msg;
    uint64_t mid;
    uint32_t uid = 1;
    char *flags;
    CHECK(c != NULL && ops());
    CHECK(mailimap_create(imap_conn_session(c), "W5") == MAILIMAP_NO_ERROR);
    CHECK(imap_append(c, "W5", w_msg1, strlen(w_msg1), IMAP_FLAG_SEEN, NULL, &uid) == 0);
    mid = mid_by_subject("W5", "one", &folder);
    CHECK(mid && imap_folder_open_message(folder, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(ops()->message.set_read_flag(msg, CLEAR_READ_FLAG) == MAPISTORE_SUCCESS);
    CHECK(uid_info(c, "W5", uid, &flags, NULL) && !has_flag(flags, "\\Seen"));
    CHECK(ops()->message.set_read_flag(msg, 0) == MAPISTORE_SUCCESS);
    CHECK(uid_info(c, "W5", uid, &flags, NULL) && has_flag(flags, "\\Seen"));
    /* Follow-up and reply on received mail: flags only; the subject edit is dropped. */
    if (set_long(msg, PidTagFlagStatus, 2) || set_long(msg, PidTagLastVerbExecuted, 102)) return 1;
    {
        struct SPropValue v;
        struct SRow row = { .cValues = 1, .lpProps = &v };
        memset(&v, 0, sizeof v);
        v.ulPropTag = PidTagSubject;
        v.value.lpszW = "changed";
        CHECK(ops()->properties.set_properties(msg, &row) == MAPISTORE_SUCCESS);
    }
    CHECK(uid_info(c, "W5", uid, &flags, NULL) && !has_flag(flags, "\\Flagged")); /* nothing before save */
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(uid_info(c, "W5", uid, &flags, NULL) && has_flag(flags, "\\Flagged") && has_flag(flags, "\\Answered"));
    CHECK(has_flag(flags, "\\Seen") && count_of(c, "W5") == 1);
    CHECK(subject_of(folder, mid) && strcmp(subject_of(folder, mid), "one") == 0);
    if (set_long(msg, PidTagFlagStatus, 0) || set_long(msg, PidTagLastVerbExecuted, 104)) return 1;
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(uid_info(c, "W5", uid, &flags, NULL) && !has_flag(flags, "\\Flagged") && has_flag(flags, "$Forwarded"));
    talloc_free(c);
    return 0;
}

static int test_refused_move_keeps_index(void)
{
    struct imap_conn *c = wconn();
    void *src, *dst;
    uint64_t mid, target = 0x9003;
    char *before, *after;
    bool soft;
    CHECK(c != NULL && ops());
    CHECK(mailimap_create(imap_conn_session(c), "W6") == MAILIMAP_NO_ERROR);
    CHECK(mailimap_create(imap_conn_session(c), "W7") == MAILIMAP_NO_ERROR);
    if (append(imap_conn_session(c), "W6", w_msg1)) return 1;
    mid = mid_by_subject("W6", "one", &src);
    dst = context_for("W7");
    CHECK(mid && src && dst);
    CHECK(fi_get_uri(&ictx, "alice@example.invalid", root, mid, &before, &soft) == MAPISTORE_SUCCESS);
    CHECK(mailimap_delete(imap_conn_session(c), "W7") == MAILIMAP_NO_ERROR); /* behind the backend's back */
    CHECK(ops()->folder.move_copy_messages(dst, src, root, 1, &mid, &target, NULL, NULL, 0) != MAPISTORE_SUCCESS);
    CHECK(fi_get_uri(&ictx, "alice@example.invalid", root, mid, &after, &soft) == MAPISTORE_SUCCESS);
    CHECK(strcmp(before, after) == 0);
    CHECK(fi_get_uri(&ictx, "alice@example.invalid", root, target, &after, &soft) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(count_of(c, "W6") == 1);
    talloc_free(c);
    return 0;
}

/* M4 Task 4: folder writes. */

static struct SRow *name_row(const char *name, const char *container_class)
{
    struct SRow *row = talloc_zero(root, struct SRow);
    row->lpProps = talloc_zero_array(row, struct SPropValue, 2);
    row->lpProps[0].ulPropTag = PidTagDisplayName;
    row->lpProps[0].value.lpszW = name;
    row->cValues = 1;
    if (container_class) {
        row->lpProps[1].ulPropTag = PidTagContainerClass;
        row->lpProps[1].value.lpszW = container_class;
        row->cValues = 2;
    }
    return row;
}

static const char *folder_name(void *folder)
{
    enum MAPITAGS tag = PidTagDisplayName;
    struct mapistore_property_data d;
    if (imap_properties_get(folder, root, 1, &tag, &d) != MAPISTORE_SUCCESS || d.error) return NULL;
    return d.data;
}

static int test_create_folder_named_utf8(void)
{
    struct imap_conn *c = wconn();
    struct imap_mailbox *list;
    void *parent, *child = NULL, *again = NULL;
    size_t n;
    CHECK(c != NULL && ops());
    CHECK(mailimap_create(imap_conn_session(c), "F1") == MAILIMAP_NO_ERROR);
    parent = context_for("F1");
    CHECK(parent != NULL);
    CHECK(ops()->folder.create_folder(parent, root, 0x7001, name_row("Relat\xc3\xb3rios", "IPF.Note"), &child) == MAPISTORE_SUCCESS);
    CHECK(child && ((struct imap_folder *) child)->fid == 0x7001);
    CHECK(imap_list(c, c, &list, &n) == MAPISTORE_SUCCESS && find(list, n, "F1/Relat&APM-rios"));
    CHECK(subscribed(c, "F1/Relat&APM-rios"));
    CHECK(imap_folder_open_folder(parent, root, 0x7001, &again) == MAPISTORE_SUCCESS);
    CHECK(folder_name(again) && strcmp(folder_name(again), "Relat\xc3\xb3rios") == 0);
    /* Names IMAP cannot hold as one level, and non-mail folders, are refused. */
    CHECK(ops()->folder.create_folder(parent, root, 0x7002, name_row("a/b", NULL), &child) == MAPISTORE_ERR_INVALID_PARAMETER);
    CHECK(ops()->folder.create_folder(parent, root, 0x7002, name_row("a*", NULL), &child) == MAPISTORE_ERR_INVALID_PARAMETER);
    CHECK(ops()->folder.create_folder(parent, root, 0x7002, name_row("", NULL), &child) == MAPISTORE_ERR_INVALID_PARAMETER);
    CHECK(ops()->folder.create_folder(parent, root, 0x7002, name_row("Agenda", "IPF.Appointment"), &child) == MAPISTORE_ERR_DENIED);
    CHECK(strcmp(imap_mailbox_name(root, "a&b \xf0\x9f\x98\x80", '/'), "a&-b &2D3eAA-") == 0);
    CHECK(imap_mailbox_name(root, "bad \xc3", '/') == NULL);
    CHECK(imap_mailbox_name(root, "v1.2", '.') == NULL && strcmp(imap_mailbox_name(root, "v1.2", '/'), "v1.2") == 0);
    talloc_free(c);
    return 0;
}

static int test_rename_keeps_mids(void)
{
    struct imap_conn *c = wconn();
    void *top, *mid_folder = NULL, *kid = NULL, *msg, *target;
    struct imap_folder *mf;
    uint64_t msg_mid, kid_fid, next;
    mailimap *imap;
    CHECK(c != NULL && ops());
    imap = imap_conn_session(c);
    CHECK(mailimap_create(imap, "F2") == MAILIMAP_NO_ERROR && mailimap_create(imap, "F2/Mid") == MAILIMAP_NO_ERROR);
    CHECK(mailimap_create(imap, "F2/Mid/Kid") == MAILIMAP_NO_ERROR && mailimap_create(imap, "F3") == MAILIMAP_NO_ERROR);
    CHECK(mailimap_subscribe(imap, "F2/Mid") == MAILIMAP_NO_ERROR);
    if (append(imap, "F2/Mid", w_msg1)) return 1;
    msg_mid = mid_by_subject("F2/Mid", "one", &mid_folder);
    kid = context_for("F2/Mid/Kid");
    top = context_for("F2");
    target = context_for("F3");
    CHECK(msg_mid && mid_folder && kid && top && target);
    kid_fid = ((struct imap_folder *) kid)->fid;
    mf = mid_folder;
    next = fidx.next;
    /* Rename in place. */
    CHECK(ops()->properties.set_properties(mid_folder, name_row("Renomeada", NULL)) == MAPISTORE_SUCCESS);
    CHECK(strcmp(mf->mailbox, "F2/Renomeada") == 0 && subscribed(c, "F2/Renomeada"));
    CHECK(folder_name(mid_folder) && strcmp(folder_name(mid_folder), "Renomeada") == 0);
    CHECK(imap_folder_open_message(mid_folder, root, msg_mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(imap_folder_open_folder(mid_folder, root, kid_fid, &kid) == MAPISTORE_SUCCESS);
    CHECK(fidx.next == next);
    /* Move below another folder, with a new name. */
    CHECK(ops()->folder.move_folder(mid_folder, target, root, "Movida") == MAPISTORE_SUCCESS);
    CHECK(strcmp(mf->mailbox, "F3/Movida") == 0);
    CHECK(imap_folder_open_message(mid_folder, root, msg_mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(imap_folder_open_folder(target, root, kid_fid, &kid) == MAPISTORE_SUCCESS);
    CHECK(fidx.next == next);
    /* A name clash is refused and changes nothing. */
    CHECK(mailimap_create(imap, "F3/Taken") == MAILIMAP_NO_ERROR);
    CHECK(ops()->properties.set_properties(mid_folder, name_row("Taken", NULL)) == MAPISTORE_ERR_DENIED);
    CHECK(strcmp(mf->mailbox, "F3/Movida") == 0);
    CHECK(imap_folder_open_message(mid_folder, root, msg_mid, false, &msg) == MAPISTORE_SUCCESS);
    talloc_free(c);
    return 0;
}

static int test_delete_folder_rules(void)
{
    struct imap_conn *c = wconn();
    struct imap_mailbox *list;
    void *full, *empty, *parent, *inbox, *sent;
    mailimap *imap;
    size_t n;
    CHECK(c != NULL && ops());
    imap = imap_conn_session(c);
    CHECK(mailimap_create(imap, "F4") == MAILIMAP_NO_ERROR && mailimap_create(imap, "F4/Full") == MAILIMAP_NO_ERROR);
    CHECK(mailimap_create(imap, "F4/Empty") == MAILIMAP_NO_ERROR);
    if (append(imap, "F4/Full", w_msg1)) return 1;
    full = context_for("F4/Full");
    empty = context_for("F4/Empty");
    parent = context_for("F4");
    inbox = context_for("INBOX");
    sent = context_for("Sent");
    CHECK(full && empty && parent && inbox && sent);
    CHECK(ops()->folder.delete(full) == MAPISTORE_ERR_EXIST);
    CHECK(ops()->folder.delete(parent) == MAPISTORE_ERR_EXIST); /* has children */
    CHECK(ops()->folder.delete(empty) == MAPISTORE_SUCCESS);
    CHECK(imap_list(c, c, &list, &n) == MAPISTORE_SUCCESS && !find(list, n, "F4/Empty") && find(list, n, "F4/Full"));
    CHECK(ops()->folder.delete(inbox) == MAPISTORE_ERR_DENIED);
    CHECK(ops()->folder.delete(sent) == MAPISTORE_ERR_DENIED);
    CHECK(ops()->properties.set_properties(sent, name_row("Enviados", NULL)) == MAPISTORE_ERR_DENIED);
    CHECK(ops()->folder.move_folder(inbox, parent, root, NULL) == MAPISTORE_ERR_DENIED);
    CHECK(ops()->properties.set_properties(full, name_row("a/b", NULL)) == MAPISTORE_ERR_INVALID_PARAMETER);
    talloc_free(c);
    return 0;
}

/* M4 Task 5: MAPI -> MIME. */

static struct imap_draft *sample_draft(void)
{
    struct imap_draft *d = talloc_zero(root, struct imap_draft);
    static uint8_t bytes[256];
    size_t i;
    for (i = 0; i < sizeof bytes; i++) bytes[i] = (uint8_t) i;
    d->subject = talloc_strdup(d, "Relat\xc3\xb3rio de mar\xc3\xa7o \xe2\x9c\x93");
    d->body = talloc_strdup(d, "Ol\xc3\xa1\r\n");
    d->html = (uint8_t *) talloc_strdup(d, "<p>Ol\xc3\xa1</p>");
    d->html_len = strlen((char *) d->html);
    d->recipient_count = 4;
    d->recipients = talloc_zero_array(d, struct imap_recipient, 4);
    d->recipients[0] = (struct imap_recipient) { MAPI_TO, "Ana Souza", "ana@example.invalid" };
    d->recipients[1] = (struct imap_recipient) { MAPI_CC, "Bruno", "bruno@example.invalid" };
    d->recipients[2] = (struct imap_recipient) { MAPI_BCC, "Hidden", "x@example.invalid" };
    d->recipients[3] = (struct imap_recipient) { MAPI_CC, NULL, "ANA@example.invalid" }; /* same as To */
    d->attachment_count = 1;
    d->attachments = talloc_zero_array(d, struct imap_attachment, 1);
    d->attachments[0].type = IMAP_OBJ_ATTACHMENT;
    d->attachments[0].filename = talloc_strdup(d, "relat\xc3\xb3rio.pdf");
    d->attachments[0].mime_type = talloc_strdup(d, "application/pdf");
    d->attachments[0].data = bytes;
    d->attachments[0].size = sizeof bytes;
    return d;
}

static int test_compose_round_trip(void)
{
    struct imap_conn *c = wconn();
    struct imap_draft *d = sample_draft(), *t;
    struct imap_attachment *att;
    struct mapistore_message *data;
    enum MAPITAGS tags[] = { PidTagBody, PidTagHtml, PidTagDisplayTo, PidTagDisplayCc, PidTagSenderName };
    struct mapistore_property_data v[5];
    const char **rcpts;
    void *folder, *msg;
    char *raw;
    size_t len = 0;
    uint64_t mid;
    uint32_t i;
    CHECK(c != NULL);
    raw = imap_compose(root, d, "alice@example.invalid", "Alice \xc3\x81vila", 1793000000, false, &len);
    CHECK(raw && len == strlen(raw));
    CHECK(strstr(raw, "x@example.invalid") == NULL && strstr(raw, "Hidden") == NULL);   /* Bcc: envelope only */
    CHECK(strstr(raw, "\r\nMessage-ID: <") && strstr(raw, "@example.invalid>\r\n"));
    CHECK(strstr(raw, "\r\nDate: Mon, 26 Oct 2026 07:33:20 +0000\r\n"));
    CHECK(strstr(raw, "multipart/mixed") && strstr(raw, "multipart/alternative"));
    for (i = 0; i < len; i++) CHECK((unsigned char) raw[i] < 0x80);                      /* 7-bit on the wire */
    CHECK(imap_draft_envelope(d, root, &rcpts) == 3);
    CHECK(strcmp(rcpts[0], "ana@example.invalid") == 0 && strcmp(rcpts[2], "x@example.invalid") == 0);
    /* Through Dovecot and the read path Outlook uses. */
    CHECK(mailimap_create(imap_conn_session(c), "C1") == MAILIMAP_NO_ERROR);
    CHECK(imap_append(c, "C1", raw, len, 0, NULL, NULL) == 0);
    mid = mid_by_subject("C1", d->subject, &folder);
    CHECK(mid && imap_folder_open_message(folder, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(imap_properties_get(msg, root, 5, tags, v) == MAPISTORE_SUCCESS);
    CHECK(!v[0].error && strstr(v[0].data, "Ol\xc3\xa1"));
    CHECK(!v[1].error && ((struct Binary_r *) v[1].data)->cb >= 11 &&
          memmem(((struct Binary_r *) v[1].data)->lpb, ((struct Binary_r *) v[1].data)->cb, "<p>Ol\xc3\xa1</p>", 11));
    CHECK(!v[2].error && strcmp(v[2].data, "Ana Souza") == 0);
    CHECK(!v[3].error && strstr(v[3].data, "Bruno"));
    CHECK(!v[4].error && strcmp(v[4].data, "Alice \xc3\x81vila") == 0);
    CHECK(imap_message_open_attachment(msg, root, 0, (void **) &att) == MAPISTORE_SUCCESS);
    CHECK(att->filename && strcmp(att->filename, "relat\xc3\xb3rio.pdf") == 0);
    CHECK(att->size == 256 && memcmp(att->data, d->attachments[0].data, 256) == 0);
    CHECK(imap_message_get_data(msg, root, &data) == MAPISTORE_SUCCESS && data->recipients_count == 3);
    /* Text only: one text/plain part. */
    t = talloc_zero(root, struct imap_draft);
    t->subject = talloc_strdup(t, "Plain");
    t->body = talloc_strdup(t, "Just text\r\n");
    raw = imap_compose(root, t, "alice@example.invalid", NULL, 1793000000, false, &len);
    CHECK(raw && strstr(raw, "Content-Type: text/plain; charset=\"utf-8\"") && !strstr(raw, "multipart"));
    CHECK(strstr(raw, "From: alice@example.invalid\r\n") || strstr(raw, "From: <alice@example.invalid>\r\n"));
    /* A header line break smuggled into a field never reaches the wire as a header. */
    t->subject = talloc_strdup(t, "Hi\r\nBcc: evil@example.invalid");
    raw = imap_compose(root, t, "alice@example.invalid", NULL, 1793000000, false, &len);
    CHECK(raw && !strstr(raw, "\nBcc:"));
    t->recipient_count = 1;
    t->recipients = talloc_zero_array(t, struct imap_recipient, 1);
    t->recipients[0] = (struct imap_recipient) { MAPI_TO, NULL, "a@example.invalid>\r\nX: y" };
    CHECK(imap_compose(root, t, "alice@example.invalid", NULL, 1793000000, false, &len) == NULL);
    talloc_free(c);
    return 0;
}

/* An accepted meeting answered from Outlook goes out as an iTIP REPLY (RFC 5546): the organizer's client
   updates the attendee's status from it. The UID comes back out of the GlobalObjectId Outlook copied. */
static int test_meeting_reply(void)
{
    static const uint8_t head[40] = { 0x04, 0x00, 0x00, 0x00, 0x82, 0x00, 0xE0, 0x00, 0x74, 0xC5, 0xB7, 0x10,
                                      0x1A, 0x82, 0xE0, 0x08, 0, 0, 0, 0 };
    uint32_t tags[IMAP_MT_COUNT] = { 0x80010102, 0x80020040, 0x80030040, 0x80040003, 0x80050040 };
    struct imap_draft *d = talloc_zero(root, struct imap_draft);
    struct SPropValue *p;
    uint8_t *goid;
    char *ics, *raw;
    size_t len = 0;
    const char uid[] = "m17-reuniao";
    uint64_t start = 11644473600ULL * 10000000ULL + 1797530400ULL * 10000000ULL;	/* 2026-12-17 18:00 UTC */
    CHECK(d != NULL);
    d->subject = talloc_strdup(d, "Accepted: M17 Reuni\xc3\xa3o, sala 4");
    d->normalized_subject = talloc_strdup(d, "M17 Reuni\xc3\xa3o, sala 4");
    d->from_name = talloc_strdup(d, "Teste \"T\"");
    d->body = talloc_strdup(d, "");
    d->recipient_count = 1;
    d->recipients = talloc_zero_array(d, struct imap_recipient, 1);
    d->recipients[0] = (struct imap_recipient) { MAPI_TO, "Bruno", "bruno@example.invalid" };
    d->props = talloc_zero(d, struct SRow);
    d->props->lpProps = p = talloc_zero_array(d->props, struct SPropValue, 4);
    d->props->cValues = 4;
    goid = talloc_zero_array(d, uint8_t, 52 + sizeof uid);
    memcpy(goid, head, 40);
    goid[36] = 12 + sizeof uid;
    memcpy(goid + 40, "vCal-Uid\x01\x00\x00\x00", 12);
    memcpy(goid + 52, uid, sizeof uid);
    p[0].ulPropTag = PidTagMessageClass; p[0].value.lpszW = "IPM.Schedule.Meeting.Resp.Pos";
    p[1].ulPropTag = tags[IMAP_MT_GOID]; p[1].value.bin.cb = 52 + sizeof uid; p[1].value.bin.lpb = goid;
    p[2].ulPropTag = tags[IMAP_MT_START];
    p[2].value.ft.dwLowDateTime = (uint32_t)start; p[2].value.ft.dwHighDateTime = start >> 32;
    p[3].ulPropTag = tags[IMAP_MT_SEQUENCE]; p[3].value.l = 2;
    ics = imap_meeting_reply(root, d, tags, "teste@example.invalid", 1793000000);
    CHECK(ics && strstr(ics, "METHOD:REPLY\r\n") && strstr(ics, "\r\nUID:m17-reuniao\r\n"));
    CHECK(strstr(ics, "\r\nSEQUENCE:2\r\n") && strstr(ics, "\r\nDTSTART:20261217T180000Z\r\n"));
    CHECK(strstr(ics, "\r\nORGANIZER:mailto:bruno@example.invalid\r\n"));
    CHECK(strstr(ics, "ATTENDEE;PARTSTAT=ACCEPTED;CN=\"Teste T\":mailto:teste@example.invalid\r\n"));
    CHECK(strstr(ics, "SUMMARY:M17 Reuni\xc3\xa3o\\, sala 4\r\n") && !strstr(ics, "RECURRENCE-ID"));
    /* in the message: the last alternative, text/calendar; method=REPLY */
    d->ical = ics;
    raw = imap_compose(root, d, "teste@example.invalid", NULL, 1793000000, false, &len);
    CHECK(raw && strstr(raw, "multipart/alternative") && strstr(raw, "text/calendar") && strstr(raw, "method=\"REPLY\""));
    /* one occurrence: RECURRENCE-ID; an Outlook-made UID: the hex object id with the instance date cleared */
    goid = talloc_memdup(d, head, 40);
    goid[16] = 0x07; goid[17] = 0xEA; goid[18] = 12; goid[19] = 17; goid[39] = 0xAB;
    p[1].value.bin.cb = 40; p[1].value.bin.lpb = goid;
    p[0].value.lpszW = "IPM.Schedule.Meeting.Resp.Neg";
    ics = imap_meeting_reply(root, d, tags, "teste@example.invalid", 1793000000);
    CHECK(ics && strstr(ics, "PARTSTAT=DECLINED") && strstr(ics, "\r\nRECURRENCE-ID:20261217T180000Z\r\n"));
    {   /* folded at 75 octets (RFC 5545 3.1): unfold to compare */
        char *u = talloc_strdup(d, ics), *r, *w;
        for (r = w = u; *r; r++) { if (r[0] == '\r' && r[1] == '\n' && r[2] == ' ') { r += 2; continue; } *w++ = *r; }
        *w = 0;
        CHECK(strstr(u, "\r\nUID:040000008200E00074C5B7101A82E0080000000000000000000000000000000000000000000000AB\r\n"));
        for (r = ics; (w = strstr(r, "\r\n")); r = w + 2) CHECK(w - r <= 75);
    }
    /* anything else gets none */
    p[0].value.lpszW = "IPM.Note";
    CHECK(imap_meeting_reply(root, d, tags, "teste@example.invalid", 1793000000) == NULL);
    talloc_free(d);
    return 0;
}

/* The organizer's own request or cancellation is SOGo's to mail when the calendar is on SOGo; a forward and
   every other class go out. */
static int test_meeting_by_calendar(void)
{
    struct imap_draft *d = talloc_zero(root, struct imap_draft);
    struct SPropValue *p;
    CHECK(d != NULL);
    d->props = talloc_zero(d, struct SRow);
    d->props->lpProps = p = talloc_zero_array(d->props, struct SPropValue, 1);
    d->props->cValues = 1;
    p[0].ulPropTag = PidTagMessageClass; p[0].value.lpszW = "IPM.Schedule.Meeting.Request";
    CHECK(imap_meeting_by_calendar(d));
    d->subject_prefix = "ENC: ";	/* forwarded */
    CHECK(!imap_meeting_by_calendar(d));
    p[0].value.lpszW = "IPM.Schedule.Meeting.Canceled";
    CHECK(imap_meeting_by_calendar(d));
    d->subject_prefix = NULL;
    p[0].value.lpszW = "IPM.Schedule.Meeting.Resp.Pos";
    CHECK(!imap_meeting_by_calendar(d));
    p[0].value.lpszW = "IPM.Note";
    CHECK(!imap_meeting_by_calendar(d));
    d->props->cValues = 0;
    CHECK(!imap_meeting_by_calendar(d) && !imap_meeting_by_calendar(NULL));
    talloc_free(d);
    return 0;
}

/* M4 Task 6: drafts and Outbox. */

static int set_string(void *object, uint32_t tag, const char *value)
{
    struct SPropValue v;
    struct SRow row = { .cValues = 1, .lpProps = &v };
    memset(&v, 0, sizeof v);
    v.ulPropTag = tag;
    v.value.lpszW = value;
    CHECK(ops()->properties.set_properties(object, &row) == MAPISTORE_SUCCESS);
    return 0;
}

static int add_recipient(void *msg, enum ulRecipClass type, const char *name, const char *smtp)
{
    enum MAPITAGS tags[] = { PR_DISPLAY_NAME_UNICODE, PR_EMAIL_ADDRESS_UNICODE, PidTagSmtpAddress };
    struct SPropTagArray columns = { .cValues = 3, .aulPropTag = tags };
    struct mapistore_message_recipient r;
    void *data[3] = { (void *) name, (void *) smtp, (void *) smtp };
    memset(&r, 0, sizeof r);
    r.type = type;
    r.data = data;
    CHECK(ops()->message.modify_recipients(msg, &columns, 1, &r) == MAPISTORE_SUCCESS);
    return 0;
}

static int add_attachment(void *msg, const char *name, const char *bytes)
{
    void *att = NULL;
    uint32_t aid = 99;
    struct SPropValue v[3];
    struct SRow row = { .cValues = 3, .lpProps = v };
    memset(v, 0, sizeof v);
    v[0].ulPropTag = PidTagAttachLongFilename; v[0].value.lpszW = name;
    v[1].ulPropTag = PidTagAttachMimeTag; v[1].value.lpszW = "text/plain";
    v[2].ulPropTag = PidTagAttachDataBinary; v[2].value.bin.cb = strlen(bytes); v[2].value.bin.lpb = (uint8_t *) bytes;
    CHECK(ops()->message.create_attachment(msg, root, &att, &aid) == MAPISTORE_SUCCESS && att);
    CHECK(ops()->properties.set_properties(att, &row) == MAPISTORE_SUCCESS);
    return 0;
}

static int test_draft_save_and_edit(void)
{
    struct imap_conn *c = wconn();
    void *drafts, *msg, *again, *att;
    struct mapistore_message *data;
    enum MAPITAGS tags[] = { PidTagSubject, PidTagMessageFlags };
    struct mapistore_property_data v[2];
    uint32_t before;
    uint64_t mid;
    CHECK(c != NULL && ops());
    drafts = context_for("Drafts");
    CHECK(drafts);
    before = count_of(c, "Drafts");
    CHECK(ops()->folder.create_message(drafts, root, 0x9101, 0, &msg) == MAPISTORE_SUCCESS && msg);
    if (set_string(msg, PidTagSubject, "v1") || set_string(msg, PidTagBody, "corpo v1\r\n") ||
        add_recipient(msg, MAPI_TO, "Ana", "ana@example.invalid") || add_attachment(msg, "a.txt", "hello")) return 1;
    CHECK(count_of(c, "Drafts") == before);                 /* nothing in IMAP before save */
    CHECK(imap_properties_get(msg, root, 2, tags, v) == MAPISTORE_SUCCESS);
    CHECK(!v[0].error && strcmp(v[0].data, "v1") == 0 && !v[1].error && (*(uint32_t *) v[1].data & MSGFLAG_UNSENT));
    {   /* what Outlook set and the draft does not render reads back: a meeting response's search key
           ("An object could not be found" without it) and its named properties */
        static uint8_t key[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        struct SPropValue p[2] = { { .ulPropTag = PidTagSearchKey }, { .ulPropTag = 0x91900003 } };
        struct SRow row = { .cValues = 2, .lpProps = p };
        enum MAPITAGS t[2] = { PidTagSearchKey, 0x91900003 };
        struct mapistore_property_data d[2];
        p[0].value.bin.cb = sizeof key; p[0].value.bin.lpb = key; p[1].value.l = 3;
        CHECK(ops()->properties.set_properties(msg, &row) == MAPISTORE_SUCCESS);
        key[0] = 0xFF; p[1].value.l = 0;   /* a copy, not Outlook's buffer */
        CHECK(imap_properties_get(msg, root, 2, t, d) == MAPISTORE_SUCCESS && !d[0].error && !d[1].error);
        CHECK(((struct Binary_r *) d[0].data)->cb == 16 && ((struct Binary_r *) d[0].data)->lpb[0] == 1);
        CHECK(*(uint32_t *) d[1].data == 3);
    }
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(count_of(c, "Drafts") == before + 1);
    mid = mid_by_subject("Drafts", "v1", &drafts);
    CHECK(mid == 0x9101);
    /* Edit: one version in IMAP, under the same mid. */
    CHECK(imap_folder_open_message(drafts, root, 0x9101, true, &again) == MAPISTORE_SUCCESS);
    if (set_string(again, PidTagSubject, "v2")) return 1;
    CHECK(ops()->message.save(again, root) == MAPISTORE_SUCCESS);
    CHECK(count_of(c, "Drafts") == before + 1);
    CHECK(subject_of(drafts, 0x9101) && strcmp(subject_of(drafts, 0x9101), "v2") == 0);
    CHECK(imap_folder_open_message(drafts, root, 0x9101, false, &again) == MAPISTORE_SUCCESS);
    CHECK(((struct imap_message *) again)->attachment_count == 1);   /* an edit keeps one copy */
    CHECK(imap_message_open_attachment(again, root, 0, &att) == MAPISTORE_SUCCESS);
    {
        enum MAPITAGS tag = PidTagAttachLongFilename;
        struct mapistore_property_data d;
        CHECK(imap_properties_get(att, root, 1, &tag, &d) == MAPISTORE_SUCCESS && !d.error && strcmp(d.data, "a.txt") == 0);
    }
    CHECK(imap_message_get_data(again, root, &data) == MAPISTORE_SUCCESS && data->recipients_count == 1);
    {
        char *flags;
        struct imap_message *m = again;
        CHECK(uid_info(c, "Drafts", m->row.uid, &flags, NULL) && has_flag(flags, "\\Draft") && has_flag(flags, "\\Seen"));
    }
    /* APPEND refused (mailbox gone): an error, and the mid stays unbound. */
    {
        void *gone, *m;
        char *uri; bool soft;
        CHECK(mailimap_create(imap_conn_session(c), "W8") == MAILIMAP_NO_ERROR);
        gone = context_for("W8");
        CHECK(gone && ops()->folder.create_message(gone, root, 0x9102, 0, &m) == MAPISTORE_SUCCESS);
        if (set_string(m, PidTagSubject, "lost")) return 1;
        CHECK(mailimap_delete(imap_conn_session(c), "W8") == MAILIMAP_NO_ERROR);
        CHECK(ops()->message.save(m, root) != MAPISTORE_SUCCESS);
        CHECK(fi_get_uri(&ictx, "alice@example.invalid", root, 0x9102, &uri, &soft) == MAPISTORE_ERR_NOT_FOUND);
    }
    talloc_free(c);
    return 0;
}

static int test_fai_create_denied(void)
{
    void *drafts = context_for("Drafts"), *msg = NULL;
    CHECK(drafts && ops());
    CHECK(ops()->folder.create_message(drafts, root, 0x9103, 1, &msg) == MAPISTORE_ERR_DENIED);
    return 0;
}

static int test_outbox_provisioned(void)
{
    struct mapistore_contexts_list *list = NULL;
    const struct mapistore_contexts_list *e;
    struct imap_conn *c = wconn();
    struct imap_mailbox *mbs;
    size_t n;
    CHECK(c != NULL);
    mailimap_delete(imap_conn_session(c), "Outbox"); /* earlier tests listed the contexts already */
    CHECK(imap_list(c, c, &mbs, &n) == MAPISTORE_SUCCESS && !find(mbs, n, "Outbox"));
    CHECK(imap_list_contexts("alice@example.invalid", &ictx, root, &list) == MAPISTORE_SUCCESS && list);
    CHECK((e = entry(list, "Outbox")) && e->main_folder && e->role == MAPISTORE_OUTBOX_ROLE);
    CHECK(strcmp(e->url, "imap://alice%40example.invalid/Outbox/") == 0);
    CHECK(imap_list(c, c, &mbs, &n) == MAPISTORE_SUCCESS && find(mbs, n, "Outbox"));
    CHECK(!subscribed(c, "Outbox"));
    /* Next logon: offered again, not created twice. */
    CHECK(imap_list_contexts("alice@example.invalid", &ictx, root, &list) == MAPISTORE_SUCCESS && list);
    CHECK((e = entry(list, "Outbox")) && e->main_folder && e->role == MAPISTORE_OUTBOX_ROLE);
    talloc_free(c);
    return 0;
}

/* M4 Task 7: submission through a scripted SMTP server on stdio. */

static const char *smtp_fake;

static char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    char *buf;
    long n;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = talloc_array(root, char, n + 1);
    if (buf && fread(buf, 1, n, f) != (size_t) n) buf = NULL;
    fclose(f);
    if (buf) { buf[n] = '\0'; if (len) *len = n; }
    return buf;
}

/* The backend's settings with SMTP going to the fake in `mode`; logs reset. */
static struct imap_settings smtp_conf;
static char *smtp_log, *smtp_data;
static void use_smtp(const char *mode)
{
    smtp_conf = tunnel;
    smtp_conf.master_password = "master-secret";
    smtp_log = talloc_asprintf(root, "%s/smtp.log", fixture);
    smtp_data = talloc_asprintf(root, "%s/smtp.data", fixture);
    unlink(smtp_log);
    unlink(smtp_data);
    smtp_conf.smtp_tunnel = talloc_asprintf(root, "/usr/bin/python3 -I %s %s %s %s", smtp_fake, smtp_log, smtp_data, mode);
    imap_backend_set_state(&smtp_conf, false);
}

static void *outbox_draft(uint64_t mid, const char *subject)
{
    void *outbox = context_for("Outbox"), *msg = NULL;
    if (!outbox || ops()->folder.create_message(outbox, root, mid, 0, &msg) != MAPISTORE_SUCCESS) return NULL;
    if (set_string(msg, PidTagSubject, subject) || set_string(msg, PidTagBody, "Segue.\r\n") ||
        add_recipient(msg, MAPI_TO, "Ana", "ana@example.invalid")) return NULL;
    {
        enum MAPITAGS tags[] = { PR_DISPLAY_NAME_UNICODE, PR_EMAIL_ADDRESS_UNICODE, PidTagSmtpAddress };
        struct SPropTagArray columns = { .cValues = 3, .aulPropTag = tags };
        struct mapistore_message_recipient r[3];
        void *d0[3] = { "Ana", "ana@example.invalid", "ana@example.invalid" };
        void *d1[3] = { "Bruno", "bruno@example.invalid", "bruno@example.invalid" };
        void *d2[3] = { "Oculto", "x@example.invalid", "x@example.invalid" };
        memset(r, 0, sizeof r);
        r[0].type = MAPI_TO; r[0].data = d0;
        r[1].type = MAPI_CC; r[1].data = d1;
        r[2].type = MAPI_BCC; r[2].data = d2;
        if (ops()->message.modify_recipients(msg, &columns, 3, r) != MAPISTORE_SUCCESS) return NULL;
    }
    return ops()->message.save(msg, root) == MAPISTORE_SUCCESS ? msg : NULL;
}

/* BODY[] of `uid` in `mailbox`. */
static char *raw_of(struct imap_conn *c, const char *mailbox, uint32_t uid, size_t *len)
{
    mailimap *imap = imap_conn_session(c);
    struct mailimap_set *set = mailimap_set_new_single(uid);
    struct mailimap_fetch_type *ft = mailimap_fetch_type_new_fetch_att(
        mailimap_fetch_att_new_body_peek_section(mailimap_section_new(NULL)));
    clist *result = NULL;
    char *out = NULL;
    if (mailimap_select(imap, mailbox) == MAILIMAP_NO_ERROR && mailimap_uid_fetch(imap, set, ft, &result) == MAILIMAP_NO_ERROR) {
        clistiter *it, *a;
        for (it = clist_begin(result); it; it = clist_next(it)) {
            struct mailimap_msg_att *m = clist_content(it);
            for (a = clist_begin(m->att_list); a; a = clist_next(a)) {
                struct mailimap_msg_att_item *item = clist_content(a);
                if (item->att_type == MAILIMAP_MSG_ATT_ITEM_STATIC &&
                    item->att_data.att_static->att_type == MAILIMAP_MSG_ATT_BODY_SECTION) {
                    struct mailimap_msg_att_body_section *b = item->att_data.att_static->att_data.att_body_section;
                    out = talloc_memdup(root, b->sec_body_part, b->sec_length + 1);
                    out[b->sec_length] = '\0';
                    *len = b->sec_length;
                }
            }
        }
    }
    if (result) mailimap_fetch_list_free(result);
    mailimap_fetch_type_free(ft);
    mailimap_set_free(set);
    return out;
}

static int test_submit_sends_and_files(void)
{
    struct imap_conn *c = wconn();
    void *msg, *sent, *again;
    struct imap_message *sm;
    char *log, *data, *auth, *stored, *flags;
    size_t dlen = 0, slen = 0;
    uint32_t outbox_before, sent_before;
    enum MAPITAGS tags[] = { PidTagTargetEntryId, PidTagSentMailSvrEID };
    struct mapistore_property_data v[2];
    CHECK(c != NULL && ops());
    msg = outbox_draft(0x9201, "Envio");
    CHECK(msg);
    {
        struct SPropValue p[2];
        struct SRow row = { .cValues = 2, .lpProps = p };
        static uint8_t eid[] = { 1, 2, 3, 4 };
        memset(p, 0, sizeof p);
        p[0].ulPropTag = PidTagTargetEntryId; p[0].value.bin.cb = 4; p[0].value.bin.lpb = eid;
        p[1].ulPropTag = PidTagSentMailSvrEID; p[1].value.bin.cb = 4; p[1].value.bin.lpb = eid;
        CHECK(ops()->properties.set_properties(msg, &row) == MAPISTORE_SUCCESS);
    }
    outbox_before = count_of(c, "Outbox");
    sent_before = count_of(c, "Sent");
    use_smtp("ok");
    CHECK(ops()->message.submit(msg, 0) == MAPISTORE_SUCCESS);
    CHECK((log = read_file(smtp_log, NULL)) != NULL);
    CHECK(strstr(log, "MAIL FROM:<alice@example.invalid>"));
    CHECK(strstr(log, "RCPT TO:<ana@example.invalid>") && strstr(log, "RCPT TO:<bruno@example.invalid>") &&
          strstr(log, "RCPT TO:<x@example.invalid>"));
    CHECK((auth = strstr(log, "AUTHDATA ")) != NULL);
    {
        char b64[256];
        size_t idx = 0, n;
        char *decoded = NULL;
        sscanf(auth, "AUTHDATA %255s", b64);
        n = strlen(b64);
        CHECK(mailmime_base64_body_parse(b64, n, &idx, &decoded, &n) == MAILIMF_NO_ERROR && decoded);
        CHECK(memmem(decoded, n, "alice@example.invalid*openchange", 32) && memmem(decoded, n, "master-secret", 13));
        mailmime_decoded_part_free(decoded);
    }
    CHECK((data = read_file(smtp_data, &dlen)) != NULL);
    CHECK(strstr(data, "Subject: Envio\r\n") && !strstr(data, "Bcc:") && !strstr(data, "x@example.invalid"));
    CHECK(count_of(c, "Outbox") == outbox_before - 1 && count_of(c, "Sent") == sent_before + 1);
    /* The mid now opens in Sent: the exact bytes sent, \Seen, not \Draft. */
    sent = context_for("Sent");
    CHECK(sent && imap_folder_open_message(sent, root, 0x9201, false, &again) == MAPISTORE_SUCCESS);
    sm = again;
    CHECK(uid_info(c, "Sent", sm->row.uid, &flags, NULL) && has_flag(flags, "\\Seen") && !has_flag(flags, "\\Draft"));
    CHECK((stored = raw_of(c, "Sent", sm->row.uid, &slen)) != NULL);
    CHECK(slen == dlen && memcmp(stored, data, dlen) == 0);
    CHECK(imap_properties_get(msg, root, 2, tags, v) == MAPISTORE_SUCCESS);
    CHECK(v[0].error == MAPISTORE_ERR_NOT_FOUND && v[1].error == MAPISTORE_ERR_NOT_FOUND);
    imap_backend_set_state(&tunnel, false);
    talloc_free(c);
    return 0;
}

static int test_submit_refusal_keeps_outbox(void)
{
    struct imap_conn *c = wconn();
    void *msg;
    uint32_t outbox_before;
    char *log;
    CHECK(c != NULL && ops());
    msg = outbox_draft(0x9202, "Recusada");
    CHECK(msg);
    outbox_before = count_of(c, "Outbox");
    use_smtp("rcpt553");
    CHECK(ops()->message.submit(msg, 0) == MAPISTORE_ERR_DENIED);
    CHECK(count_of(c, "Outbox") == outbox_before);
    CHECK(read_file(smtp_data, NULL) == NULL);
    CHECK((log = read_file(smtp_log, NULL)) && !strstr(log, "\nDATA\n"));
    imap_backend_set_state(&tunnel, false);
    talloc_free(c);
    return 0;
}

static int test_submit_delete_after(void)
{
    struct imap_conn *c = wconn();
    void *msg;
    uint32_t outbox_before, sent_before;
    CHECK(c != NULL && ops());
    msg = outbox_draft(0x9203, "Sem copia");
    CHECK(msg);
    {
        struct SPropValue p;
        struct SRow row = { .cValues = 1, .lpProps = &p };
        memset(&p, 0, sizeof p);
        p.ulPropTag = PidTagDeleteAfterSubmit;
        p.value.b = 1;
        CHECK(ops()->properties.set_properties(msg, &row) == MAPISTORE_SUCCESS);
    }
    outbox_before = count_of(c, "Outbox");
    sent_before = count_of(c, "Sent");
    use_smtp("ok");
    CHECK(ops()->message.submit(msg, 0) == MAPISTORE_SUCCESS);
    CHECK(read_file(smtp_data, NULL) != NULL);
    /* Saved before sending (the edit above), then gone; nothing filed. */
    CHECK(count_of(c, "Outbox") == outbox_before - 1 && count_of(c, "Sent") == sent_before);
    imap_backend_set_state(&tunnel, false);
    talloc_free(c);
    return 0;
}

static int test_submit_size_refused(void)
{
    struct imap_conn *c = wconn();
    void *msg;
    uint32_t outbox_before;
    char *log;
    CHECK(c != NULL && ops());
    msg = outbox_draft(0x9204, "Grande demais");
    CHECK(msg);
    outbox_before = count_of(c, "Outbox");
    use_smtp("size100");
    CHECK(ops()->message.submit(msg, 0) == MAPISTORE_ERR_DENIED);
    CHECK((log = read_file(smtp_log, NULL)) && !strstr(log, "MAIL FROM"));
    CHECK(count_of(c, "Outbox") == outbox_before);
    imap_backend_set_state(&tunnel, false);
    talloc_free(c);
    return 0;
}

/* Final review fixes. */

/* An attachment opened on a draft reopened from IMAP stays valid while more are added (#2), and
   received mail takes CreateAttach as an ignored edit (#1). */
static int test_reopened_draft_attachments(void)
{
    struct imap_conn *c = wconn();
    void *drafts, *msg, *first, *second, *received, *ignored;
    uint32_t aid = 0, before;
    uint64_t mid;
    enum MAPITAGS tag = PidTagAttachLongFilename;
    struct mapistore_property_data d;
    CHECK(c != NULL && ops());
    drafts = context_for("Drafts");
    CHECK(drafts && imap_folder_open_message(drafts, root, 0x9101, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(imap_message_open_attachment(msg, root, 0, &first) == MAPISTORE_SUCCESS);
    CHECK(*(uint32_t *) first == IMAP_OBJ_DRAFT_ATTACHMENT);
    if (set_string(first, PidTagAttachMimeTag, "text/csv")) return 1;      /* editable */
    CHECK(ops()->message.create_attachment(msg, root, &second, &aid) == MAPISTORE_SUCCESS && aid == 1);
    CHECK(imap_properties_get(first, root, 1, &tag, &d) == MAPISTORE_SUCCESS && !d.error && strcmp(d.data, "a.txt") == 0);
    /* Received mail: accepted and dropped, nothing rewritten. */
    mid = mid_by_subject("W5", "one", &received);
    CHECK(mid && imap_folder_open_message(received, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    before = count_of(c, "W5");
    CHECK(ops()->message.create_attachment(msg, root, &ignored, &aid) == MAPISTORE_SUCCESS);
    if (set_string(ignored, PidTagAttachLongFilename, "x.bin")) return 1;
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS && count_of(c, "W5") == before);
    talloc_free(c);
    return 0;
}

/* Forward as attachment: Outlook writes the message into a new attachment of a draft; it goes as
   message/rfc822 and reads back as a message. */
static int test_forward_as_attachment(void)
{
    static enum MAPITAGS it[] = { PidTagSubject, PidTagBody };
    struct mapistore_property_data idd[2];
    struct mapistore_message *im = NULL;
    void *drafts, *msg, *att, *inner, *again;
    uint32_t aid = 0;
    size_t len = 0;
    char *raw;
    CHECK(ops());
    drafts = context_for("Drafts");
    CHECK(drafts && ops()->folder.create_message(drafts, root, 0x9a01, 0, &msg) == MAPISTORE_SUCCESS && msg);
    if (set_string(msg, PidTagSubject, "Fw: Inner2")) return 1;
    CHECK(ops()->message.create_attachment(msg, root, &att, &aid) == MAPISTORE_SUCCESS);
    CHECK(ops()->message.create_embedded_message(att, root, &inner, &im) == MAPISTORE_SUCCESS && inner && im);
    if (set_string(inner, PidTagSubject, "Inner2") || set_string(inner, PidTagBody, "Forwarded body")) return 1;
    /* the forwarded mail's own recipients are history: an address that is no SMTP one drops only itself */
    {
        enum MAPITAGS tags[] = { PR_DISPLAY_NAME_UNICODE, PR_EMAIL_ADDRESS_UNICODE };
        struct SPropTagArray columns = { .cValues = 2, .aulPropTag = tags };
        struct mapistore_message_recipient r[2];
        void *d0[2] = { "Zed", "z@example.invalid" };
        void *d1[2] = { "Carlos", "/o=First Organization/ou=Exchange/cn=Recipients/cn=carlos" };
        memset(r, 0, sizeof r);
        r[0].type = MAPI_TO; r[0].data = d0;
        r[1].type = MAPI_CC; r[1].data = d1;
        CHECK(ops()->message.modify_recipients(inner, &columns, 2, r) == MAPISTORE_SUCCESS);
    }
    CHECK(ops()->message.save(inner, root) == MAPISTORE_SUCCESS);
    raw = imap_compose(root, ((struct imap_message *) msg)->draft, "alice@example.invalid", NULL, 1793000000, false, &len);
    CHECK(raw && strstr(raw, "Content-Type: message/rfc822") && strstr(raw, "Subject: Inner2"));
    CHECK(strstr(raw, "z@example.invalid") && !strstr(raw, "cn=carlos") && strstr(raw, "Content-Transfer-Encoding: 8bit"));
    CHECK(imap_message_open_embedded(att, root, &again, NULL, NULL) == MAPISTORE_SUCCESS);
    CHECK(imap_properties_get(again, root, 2, it, idd) == MAPISTORE_SUCCESS);
    CHECK(!idd[0].error && strcmp(idd[0].data, "Inner2") == 0 && !idd[1].error && strstr(idd[1].data, "Forwarded body"));
    /* an attached message has no IMAP UID: a flag Outlook sets on it saves as a no-op */
    if (set_long(again, PidTagFlagStatus, 2)) return 1;
    CHECK(ops()->message.save(again, root) == MAPISTORE_SUCCESS);

    /* bytes with bare LF and a Message-ID that is no UTF-8: headers end at the empty line, the ID is cleaned,
       and the part goes base64, not 8bit */
    {
        static enum MAPITAGS ht[] = { PidTagTransportMessageHeaders, PidTagInternetMessageId };
        static const char lf[] = "Message-ID: <\xff@example.invalid>\nSubject: LF\n\nbody line\n";
        struct imap_attachment *a = imap_draft_attachment_get(att);
        struct mapistore_property_data hd[2];
        CHECK(a);
        a->data = (uint8_t *) talloc_memdup(root, lf, sizeof lf - 1); a->size = sizeof lf - 1;
        CHECK(imap_message_open_embedded(att, root, &again, NULL, NULL) == MAPISTORE_SUCCESS);
        CHECK(imap_properties_get(again, root, 2, ht, hd) == MAPISTORE_SUCCESS);
        CHECK(!hd[0].error && !strstr(hd[0].data, "body line"));
        CHECK(!hd[1].error && !strchr(hd[1].data, '\xff'));
        raw = imap_compose(root, ((struct imap_message *) msg)->draft, "alice@example.invalid", NULL, 1793000000, false, &len);
        CHECK(raw && strstr(raw, "Content-Type: message/rfc822") && !strstr(raw, "Subject: LF"));
    }
    return 0;
}

/* A long non-ASCII filename survives (#5). */
static int test_long_attachment_name(void)
{
    static const char *name = "Relat\xc3\xb3rio financeiro trimestral \xe2\x80\x93 vers\xc3\xa3o final.pdf";
    struct imap_conn *c = wconn();
    struct imap_draft *d = sample_draft();
    struct imap_attachment *att;
    void *folder, *msg;
    char *raw;
    size_t len;
    uint64_t mid;
    CHECK(c != NULL);
    d->subject = talloc_strdup(d, "Nome longo");
    d->attachments[0].filename = talloc_strdup(d, name);
    raw = imap_compose(root, d, "alice@example.invalid", NULL, 1793000000, false, &len);
    CHECK(raw && imap_append(c, "C1", raw, len, 0, NULL, NULL) == 0);
    mid = mid_by_subject("C1", "Nome longo", &folder);
    CHECK(mid && imap_folder_open_message(folder, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(imap_message_open_attachment(msg, root, 0, (void **) &att) == MAPISTORE_SUCCESS);
    CHECK(att->filename && strcmp(att->filename, name) == 0);
    talloc_free(c);
    return 0;
}

/* A recipient without an SMTP address fails the send instead of vanishing (#6). */
static int test_submit_unresolved_recipient(void)
{
    void *msg;
    enum MAPITAGS tags[] = { PR_DISPLAY_NAME_UNICODE, PR_EMAIL_ADDRESS_UNICODE };
    struct SPropTagArray columns = { .cValues = 2, .aulPropTag = tags };
    struct mapistore_message_recipient r[2];
    void *d0[2] = { "Ana", "ana@example.invalid" };
    void *d1[2] = { "Carlos", "/o=First Organization/ou=Exchange/cn=Recipients/cn=carlos" };
    CHECK(ops());
    msg = outbox_draft(0x9205, "Sem SMTP");
    CHECK(msg);
    memset(r, 0, sizeof r);
    r[0].type = MAPI_TO; r[0].data = d0;
    r[1].type = MAPI_TO; r[1].data = d1;
    CHECK(ops()->message.modify_recipients(msg, &columns, 2, r) == MAPISTORE_SUCCESS);
    use_smtp("ok");
    CHECK(ops()->message.submit(msg, 0) == MAPISTORE_ERR_INVALID_PARAMETER);
    CHECK(read_file(smtp_log, NULL) == NULL);
    imap_backend_set_state(&tunnel, false);
    return 0;
}

/* Change numbers come from the indexing ID counter, the one GetLocalReplicaIds reserves Outlook's
   ranges from: a webmail change after an Outlook upload must number above what Outlook used. */
static int test_change_numbers_from_id_counter(void)
{
    struct imap_folder *inbox = context_for("INBOX");
    uint64_t cn = 0, next;
    time_t when;
    CHECK(inbox);
    imap_backend_set_cn_source(NULL);
    next = fidx.next;
    CHECK(imap_change_number(inbox->ctx, "imap://alice%40example.invalid/INBOX/1_999", "state-a", &cn, &when) == MAPISTORE_SUCCESS);
    CHECK(fidx.next == next + 1 && cn == ((exchange_globcnt(next) << 16) | 0x0001));
    imap_backend_set_cn_source(fake_cn);
    return 0;
}

/* Reply and reply-all need the sender and each recipient as a one-off EntryID (name + SMTP), or
   Outlook looks the display name up in the address book and asks "Check Names". */
static int check_one_off(const struct Binary_r *bin, const char *name, const char *address)
{
    struct OneOffEntryId *e;
    CHECK(bin && bin->cb > 24);
    CHECK((e = get_OneOffEntryId(root, (struct Binary_r *) bin)) != NULL);
    CHECK(e->OneOffEntryIdFlags & 0x8000);
    CHECK(strcmp(e->DisplayName.lpszW, name) == 0 && strcmp(e->AddressType.lpszW, "SMTP") == 0);
    CHECK(strcmp(e->EmailAddress.lpszW, address) == 0);
    return 0;
}

static int test_one_off_entry_ids(void)
{
    void *msg;
    struct mapistore_property_data d[6], e[2];
    enum MAPITAGS tags[] = { PidTagSenderEntryId, PidTagSentRepresentingEntryId };
    struct mapistore_message *m;
    const char *v;
    struct SPropTagArray *avail;
    if (open_message("INBOX", 0, &msg, d)) return 1;
    CHECK(imap_properties_get(msg, root, 2, tags, e) == MAPISTORE_SUCCESS && !e[0].error && !e[1].error);
    if (check_one_off(e[0].data, "Ana", "ana@example.invalid") || check_one_off(e[1].data, "Ana", "ana@example.invalid")) return 1;
    CHECK(imap_message_get_data(msg, root, &m) == MAPISTORE_SUCCESS);
    if (recipient(m, 0, "PidTagEntryId", PidTagEntryId, &v)) return 1;
    if (check_one_off((const struct Binary_r *) v, "Alice", "alice@example.invalid")) return 1;
    /* ICS full sync sends what the message offers. */
    CHECK(imap_properties_available(msg, root, &avail) == MAPISTORE_SUCCESS);
    CHECK(has_tag(avail, PidTagSenderEntryId) && has_tag(avail, PidTagSentRepresentingEntryId));
    return 0;
}

/* A reply carries its subject as prefix + normalized subject, without PidTagSubject. */
static int test_reply_subject_prefix(void)
{
    void *drafts = context_for("Drafts"), *msg = NULL;
    enum MAPITAGS tag = PidTagSubject;
    struct mapistore_property_data d;
    CHECK(drafts && ops());
    CHECK(ops()->folder.create_message(drafts, root, 0x9301, 0, &msg) == MAPISTORE_SUCCESS);
    if (set_string(msg, PidTagSubjectPrefix, "RES: ") || set_string(msg, PidTagNormalizedSubject, "Teste 5")) return 1;
    CHECK(imap_properties_get(msg, root, 1, &tag, &d) == MAPISTORE_SUCCESS && !d.error && strcmp(d.data, "RES: Teste 5") == 0);
    /* An explicit subject still wins. */
    if (set_string(msg, PidTagSubject, "Outro")) return 1;
    CHECK(imap_properties_get(msg, root, 1, &tag, &d) == MAPISTORE_SUCCESS && strcmp(d.data, "Outro") == 0);
    return 0;
}

/* After a send, Outlook moves its Outbox item to Sent Items; the server already filed it there.
   The move succeeds onto the filed copy, so Outlook does not upload a second one. */
static int test_move_already_filed(void)
{
    struct imap_conn *c = wconn();
    void *msg, *outbox, *sent, *again;
    uint64_t target = 0x9402;
    uint32_t sent_before;
    CHECK(c != NULL && ops());
    msg = outbox_draft(0x9401, "Ja enviada");
    CHECK(msg);
    use_smtp("ok");
    CHECK(ops()->message.submit(msg, 0) == MAPISTORE_SUCCESS);
    imap_backend_set_state(&tunnel, false);
    sent_before = count_of(c, "Sent");
    outbox = context_for("Outbox");
    sent = context_for("Sent");
    CHECK(outbox && sent);
    uint64_t src = 0x9401;
    CHECK(ops()->folder.move_copy_messages(sent, outbox, root, 1, &src, &target, NULL, NULL, 0) == MAPISTORE_SUCCESS);
    CHECK(count_of(c, "Sent") == sent_before);
    CHECK(imap_folder_open_message(sent, root, target, false, &again) == MAPISTORE_SUCCESS);
    CHECK(subject_of(sent, target) && strcmp(subject_of(sent, target), "Ja enviada") == 0);
    talloc_free(c);
    return 0;
}

/* A message created already sent (a sent item, one dragged from a PST) is not stored as a draft. */
static int test_created_sent_item_not_draft(void)
{
    struct imap_conn *c = wconn();
    void *folder, *msg;
    struct imap_message *m;
    char *flags;
    CHECK(c != NULL && ops());
    CHECK(mailimap_create(imap_conn_session(c), "W9") == MAILIMAP_NO_ERROR);
    folder = context_for("W9");
    CHECK(folder && ops()->folder.create_message(folder, root, 0x9403, 0, &msg) == MAPISTORE_SUCCESS);
    if (set_string(msg, PidTagSubject, "Item enviado") || set_long(msg, PidTagMessageFlags, MSGFLAG_READ) ||
        add_recipient(msg, MAPI_TO, "Ana", "ana@example.invalid")) return 1;
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS);
    m = msg;
    CHECK(uid_info(c, "W9", m->row.uid, &flags, NULL) && has_flag(flags, "\\Seen") && !has_flag(flags, "\\Draft"));
    talloc_free(c);
    return 0;
}

/* A message Outlook moves itself (a client rule, an offline move) arrives as a new upload in the target plus a
   delete in the source: rebuilt from its MAPI properties, it lost its sender, date and attachments. The server
   copies the original, found by Message-ID, instead. */
static int test_uploaded_received_message_copies_original(void)
{
    static const char original[] = "From: Carla <carla@example.invalid>\r\nTo: alice@example.invalid\r\n"
        "Subject: Mover pelo Outlook\r\nMessage-ID: <moved-by-outlook@example.invalid>\r\n\r\nCorpo original\r\n";
    /* Message-IDs repeat (broken clients, spam, the lab's seed): another message with the same one comes first. */
    static const char other[] = "From: Bruno <bruno@example.invalid>\r\nTo: alice@example.invalid\r\n"
        "Subject: Outra mensagem\r\nMessage-ID: <moved-by-outlook@example.invalid>\r\n\r\nOutro corpo\r\n";
    struct imap_conn *c = wconn();
    void *folder, *msg;
    struct imap_message *m;
    uint32_t validity = 0, uid = 0;
    char *flags, *msgid;
    CHECK(c != NULL && ops());
    CHECK(mailimap_create(imap_conn_session(c), "W10") == MAILIMAP_NO_ERROR);
    CHECK(mailimap_create(imap_conn_session(c), "W11") == MAILIMAP_NO_ERROR);
    CHECK(imap_append(c, "W10", other, strlen(other), IMAP_FLAG_SEEN, &validity, &uid) == 0);
    CHECK(imap_append(c, "W10", original, strlen(original), IMAP_FLAG_SEEN | IMAP_FLAG_ANSWERED, &validity, &uid) == 0);
    folder = context_for("W11");
    CHECK(folder && ops()->folder.create_message(folder, root, 0x9601, 0, &msg) == MAPISTORE_SUCCESS);
    if (set_string(msg, PidTagSubject, "Mover pelo Outlook") ||
        set_string(msg, PidTagInternetMessageId, "<moved-by-outlook@example.invalid>") ||
        set_long(msg, PidTagMessageFlags, MSGFLAG_READ)) return 1;
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS);
    m = msg;
    CHECK(m->row.uid && uid_info(c, "W11", m->row.uid, &flags, &msgid));
    CHECK(has_flag(flags, "\\Answered") && !has_flag(flags, "\\Draft"));
    CHECK(msgid && strcmp(msgid, "<moved-by-outlook@example.invalid>") == 0);
    /* The source stays until Outlook's delete arrives. */
    CHECK(uid_info(c, "W10", uid, &flags, NULL));
    talloc_free(c);
    return 0;
}

/* Outlook may send the source's delete before the upload (a client rule at 16:07): the original is then only in
   Dovecot's lazy_expunge mailbox (mapistore:imap_expunged_mailbox). Its newest match is the one just deleted;
   older ones there may be copies rebuilt before this fix. */
static int test_uploaded_message_copies_original_from_expunged(void)
{
    static const char rebuilt[] = "From: \"Ana\" <alice@example.invalid>\r\nTo: alice@example.invalid\r\n"
        "Subject: Apagada antes\r\nMessage-ID: <deleted-first@example.invalid>\r\n\r\nReconstruida\r\n";
    static const char original[] = "From: Ana <ana@example.invalid>\r\nTo: alice@example.invalid\r\n"
        "Subject: Apagada antes\r\nMessage-ID: <deleted-first@example.invalid>\r\n\r\nOriginal\r\n";
    struct imap_conn *c = wconn();
    void *folder, *msg;
    struct imap_message *m;
    uint32_t validity = 0, uid = 0;
    char *flags;
    CHECK(c != NULL && ops());
    CHECK(mailimap_create(imap_conn_session(c), "W13") == MAILIMAP_NO_ERROR);
    CHECK(mailimap_create(imap_conn_session(c), "W14") == MAILIMAP_NO_ERROR);
    CHECK(imap_append(c, "W13", rebuilt, strlen(rebuilt), IMAP_FLAG_SEEN, &validity, &uid) == 0);
    CHECK(imap_append(c, "W13", original, strlen(original), IMAP_FLAG_SEEN | IMAP_FLAG_ANSWERED, &validity, &uid) == 0);
    tunnel.expunged_mailbox = "W13";
    folder = context_for("W14");
    CHECK(folder && ops()->folder.create_message(folder, root, 0x9602, 0, &msg) == MAPISTORE_SUCCESS);
    if (set_string(msg, PidTagSubject, "Apagada antes") ||
        set_string(msg, PidTagInternetMessageId, "<deleted-first@example.invalid>") ||
        set_long(msg, PidTagMessageFlags, MSGFLAG_READ)) return 1;
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS);
    tunnel.expunged_mailbox = NULL;
    m = msg;
    CHECK(m->row.uid && uid_info(c, "W14", m->row.uid, &flags, NULL));
    CHECK(has_flag(flags, "\\Answered") && !has_flag(flags, "\\Draft"));
    talloc_free(c);
    return 0;
}

/* Outlook's own upload keeps Outlook's change key, or its next edit opens a conflict and re-sends
   the whole message (attachments doubled). A later server-side change gets the server's key. */
static int test_client_change_key_kept(void)
{
    struct imap_conn *c = wconn();
    void *drafts, *msg, *again;
    static uint8_t ck[22] = { 0xAA, 0xBB, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0x31, 0x32, 0x33, 0x34 };
    static uint8_t pcl[23] = { 22, 0xAA, 0xBB, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0x31, 0x32, 0x33, 0x34 };
    enum MAPITAGS tags[] = { PidTagChangeKey, PidTagPredecessorChangeList };
    struct mapistore_property_data v[2];
    struct SPropValue p[3];
    struct SRow row = { .cValues = 3, .lpProps = p };
    CHECK(c && ops());
    drafts = context_for("Drafts");
    CHECK(drafts && ops()->folder.create_message(drafts, root, 0x9501, 0, &msg) == MAPISTORE_SUCCESS);
    memset(p, 0, sizeof p);
    p[0].ulPropTag = PidTagSubject; p[0].value.lpszW = "Chave do Outlook";
    p[1].ulPropTag = PidTagChangeKey; p[1].value.bin.cb = sizeof ck; p[1].value.bin.lpb = ck;
    p[2].ulPropTag = PidTagPredecessorChangeList; p[2].value.bin.cb = sizeof pcl; p[2].value.bin.lpb = pcl;
    CHECK(ops()->properties.set_properties(msg, &row) == MAPISTORE_SUCCESS);
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(imap_folder_open_message(drafts, root, 0x9501, false, &again) == MAPISTORE_SUCCESS);
    CHECK(imap_properties_get(again, root, 2, tags, v) == MAPISTORE_SUCCESS && !v[0].error && !v[1].error);
    CHECK(((struct Binary_r *) v[0].data)->cb == sizeof ck && memcmp(((struct Binary_r *) v[0].data)->lpb, ck, sizeof ck) == 0);
    CHECK(((struct Binary_r *) v[1].data)->cb == sizeof pcl && memcmp(((struct Binary_r *) v[1].data)->lpb, pcl, sizeof pcl) == 0);
    /* Changed on the server (webmail flags it): the server's own key again. */
    CHECK(imap_uid_set_flags(c, "Drafts", ((struct imap_message *) again)->row.uid, IMAP_FLAG_FLAGGED, 0) == 0);
    CHECK(imap_folder_open_message(drafts, root, 0x9501, false, &again) == MAPISTORE_SUCCESS);
    CHECK(imap_properties_get(again, root, 1, tags, v) == MAPISTORE_SUCCESS && !v[0].error);
    CHECK(memcmp(((struct Binary_r *) v[0].data)->lpb, ck, 2) != 0);
    talloc_free(c);
    return 0;
}

/* RopTransportSend: cached-mode Outlook files its own copy in Sent Items, so the server sends and
   drops the Outbox copy without filing a second one. */
static int test_transport_send_no_sent_copy(void)
{
    struct imap_conn *c = wconn();
    void *msg;
    uint32_t outbox_before, sent_before;
    CHECK(c != NULL && ops());
    msg = outbox_draft(0x9601, "Via TransportSend");
    CHECK(msg);
    outbox_before = count_of(c, "Outbox");
    sent_before = count_of(c, "Sent");
    use_smtp("ok");
    CHECK(ops()->message.submit(msg, MAPISTORE_SUBMIT_CLIENT_FILES_SENT) == MAPISTORE_SUCCESS);
    imap_backend_set_state(&tunnel, false);
    CHECK(read_file(smtp_data, NULL) != NULL);
    CHECK(count_of(c, "Outbox") == outbox_before - 1 && count_of(c, "Sent") == sent_before);
    talloc_free(c);
    return 0;
}

#define U16(c) c, 0
static const uint8_t one_off_bruno[] = {
    0, 0, 0, 0, 0x81, 0x2B, 0x1F, 0xA4, 0xBE, 0xA3, 0x10, 0x19, 0x9D, 0x6E, 0x00, 0xDD, 0x01, 0x0F, 0x54, 0x02,
    0x00, 0x00, 0x00, 0x90,
    U16('b'), U16('r'), U16('u'), U16('n'), U16('o'), 0, 0,
    U16('S'), U16('M'), U16('T'), U16('P'), 0, 0,
    U16('b'), U16('r'), U16('u'), U16('n'), U16('o'), U16('@'), U16('e'), U16('x'), U16('a'), U16('m'), U16('p'),
    U16('l'), U16('e'), U16('.'), U16('i'), U16('n'), U16('v'), U16('a'), U16('l'), U16('i'), U16('d'), 0, 0,
};
/* An address book EntryID (MS-OXCDATA 2.2.5.2): Outlook's own-account sender, not a one-off. */
static const uint8_t ab_alice[] = {
    0, 0, 0, 0, 0xDC, 0xA7, 0x40, 0xC8, 0xC0, 0x42, 0x10, 0x1A, 0xB4, 0xB9, 0x08, 0x00, 0x2B, 0x2F, 0xE1, 0x82,
    1, 0, 0, 0, 0, 0, 0, 0, '/', 'o', '=', 'F', '/', 'c', 'n', '=', 'a', 'l', 'i', 'c', 'e', 0,
};

static int set_binary(void *object, uint32_t tag, const uint8_t *data, uint32_t len)
{
    struct SPropValue v;
    struct SRow row = { .cValues = 1, .lpProps = &v };
    memset(&v, 0, sizeof v);
    v.ulPropTag = tag;
    v.value.bin.cb = len;
    v.value.bin.lpb = (uint8_t *) data;
    CHECK(ops()->properties.set_properties(object, &row) == MAPISTORE_SUCCESS);
    return 0;
}

/* Outlook's "From: other address" must not send as the session user under another name (lab item 11). */
static int test_foreign_from_refused(void)
{
    struct imap_conn *c = wconn();
    void *msg;
    uint32_t outbox_before;
    CHECK(c != NULL && ops());
    msg = outbox_draft(0x9701, "From bruno");
    /* What Outlook 365 sent in the lab: a name and a Unicode one-off EntryID, no address property. */
    CHECK(msg && set_string(msg, PidTagSentRepresentingName, "bruno@example.invalid") == 0 &&
          set_binary(msg, PidTagSentRepresentingEntryId, one_off_bruno, sizeof one_off_bruno) == 0);
    outbox_before = count_of(c, "Outbox");
    use_smtp("ok");
    CHECK(ops()->message.submit(msg, 0) == MAPISTORE_ERR_DENIED);
    CHECK(read_file(smtp_log, NULL) == NULL && count_of(c, "Outbox") == outbox_before);
    /* The user's own address, as a directory entry with its SMTP address, still sends. */
    msg = outbox_draft(0x9702, "From alice");
    CHECK(msg && set_binary(msg, PidTagSentRepresentingEntryId, ab_alice, sizeof ab_alice) == 0 &&
          set_string(msg, PidTagSentRepresentingEmailAddress, "/o=First Organization/cn=alice") == 0 &&
          set_string(msg, PidTagSentRepresentingSmtpAddress, "ALICE@example.invalid") == 0);
    use_smtp("ok");
    CHECK(ops()->message.submit(msg, 0) == MAPISTORE_SUCCESS);
    imap_backend_set_state(&tunnel, false);
    talloc_free(c);
    return 0;
}

/* Cached-mode Outlook uploads an edited draft whole (ImportMessageChange) and the server starts
   from an empty message: attachments removed in Outlook stayed on the server (lab 2026-11-06). */
static int test_purge_before_import(void)
{
    void *drafts = context_for("Drafts"), *msg, *table, *received;
    enum MAPITAGS tag = PidTagSubject;
    struct mapistore_property_data d;
    uint32_t count = 0;
    uint64_t mid;
    CHECK(drafts && ops());
    CHECK(imap_folder_open_message(drafts, root, 0x9101, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(ops()->message.get_attachment_table(msg, root, &table, &count) == MAPISTORE_SUCCESS && count > 0);
    CHECK(ops()->message.purge(msg) == MAPISTORE_SUCCESS);
    if (set_string(msg, PidTagSubject, "sem anexos")) return 1;
    CHECK(ops()->message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(imap_folder_open_message(drafts, root, 0x9101, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(ops()->message.get_attachment_table(msg, root, &table, &count) == MAPISTORE_SUCCESS && count == 0);
    CHECK(imap_properties_get(msg, root, 1, &tag, &d) == MAPISTORE_SUCCESS && !d.error && strcmp(d.data, "sem anexos") == 0);
    /* Received mail is not rewritten: nothing to purge. */
    mid = mid_by_subject("W5", "one", &received);
    CHECK(mid && imap_folder_open_message(received, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(ops()->message.purge(msg) == MAPISTORE_SUCCESS);
    return 0;
}

static int test_backend_registers(void)
{
    CHECK(mapistore_init_backend() == MAPISTORE_SUCCESS);
    CHECK(mapistore_backend_registered("imap") == MAPISTORE_SUCCESS);
    return 0;
}

/* Stage B: the "outlook" Sieve script through ManageSieve (PREAUTH tunnel). */
static int test_sieve_roundtrip(void)
{
    static const char text[] = "require \"fileinto\";\r\nkeep;\r\n";
    char *got = (char *)"x";
    if (!managesieve) return 0;
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &got) == 0 && got == NULL);
    CHECK(imap_sieve_put(&tunnel, "alice@example.invalid", text) == 0);
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &got) == 0 && got && strcmp(got, text) == 0);
    CHECK(imap_sieve_put(&tunnel, "alice@example.invalid", NULL) == 0);
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &got) == 0 && got == NULL);
    CHECK(imap_sieve_put(&tunnel, "alice@example.invalid", NULL) == 0); /* already gone */
    return 0;
}

static int test_sieve_refused(void)
{
    struct imap_settings down = tunnel;
    char *got = NULL;
    if (!managesieve) return 0;
    CHECK(imap_sieve_put(&tunnel, "alice@example.invalid", "if {") == -2);
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &got) == 0 && got == NULL);
    CHECK(imap_sieve_put(&tunnel, "alice@example.invalid\r\nLOGOUT", "keep;") == -1);
    down.sieve_tunnel = "/nonexistent/managesieve";
    CHECK(imap_sieve_put(&down, "alice@example.invalid", "keep;") == -1);
    CHECK(imap_sieve_get(&down, "alice@example.invalid", root, &got) == -1);
    return 0;
}

/* A tunnel that is gone before the request is written: the session ends, it never waits on the dead socket. */
static int test_sieve_tunnel_gone(void)
{
    struct imap_settings gone = tunnel;
    char *got = NULL;
    int i;
    if (!managesieve) return 0;
    gone.sieve_tunnel = "/bin/true";
    alarm(60);  /* a hang fails the suite instead of stalling it */
    for (i = 0; i < 30; i++) {
        CHECK(imap_sieve_get(&gone, "alice@example.invalid", root, &got) == -1);
        CHECK(imap_sieve_put(&gone, "alice@example.invalid", "keep;") == -1);
    }
    alarm(0);
    return 0;
}

static int test_sieve_settings(void)
{
    char *path = talloc_asprintf(root, "%s/master-sieve.pw", fixture);
    struct loadparm_context *lp = loadparm_init(root);
    struct imap_settings *s;
    CHECK(path && lp);
    if (write_file(path, "s3cret\n", 0600)) return 1;
    CHECK(lpcfg_set_cmdline(lp, "mapistore:imap_master_password_file", path));
    CHECK((s = imap_settings_load(root, lp)) != NULL);
    CHECK(strcmp(s->sieve_host, "127.0.0.1") == 0 && s->sieve_port == 4190 && s->sieve_tunnel == NULL);
    CHECK(lpcfg_set_cmdline(lp, "mapistore:sieve_host", "10.0.0.1"));
    CHECK(imap_settings_load(root, lp) == NULL); /* the master password stays on loopback */
    return 0;
}

/* Stage B: Outlook rules -> Sieve (imap_rules.c). */
static const char *rules_mailbox(void *private_data, TALLOC_CTX *mem_ctx, const struct SBinary_short *eid, bool in_store)
{
    (void)private_data;
    if (!eid) return "Trash";
    return in_store ? talloc_strdup(mem_ctx, "INBOX/R1") : NULL;
}

static struct mapi_SRestriction *res_content(uint32_t fuzzy, uint32_t tag, const char *text)
{
    struct mapi_SRestriction *r = talloc_zero(root, struct mapi_SRestriction);
    r->rt = RES_CONTENT;
    r->res.resContent.fuzzy = fuzzy;
    r->res.resContent.ulPropTag = tag;
    r->res.resContent.lpProp.ulPropTag = tag;
    r->res.resContent.lpProp.value.lpszW = text;
    return r;
}

static struct mapi_SRestriction *res_search_key(uint32_t tag, const char *key)
{
    struct mapi_SRestriction *r = talloc_zero(root, struct mapi_SRestriction);
    r->rt = RES_PROPERTY;
    r->res.resProperty.relop = RELOP_EQ;
    r->res.resProperty.ulPropTag = tag;
    r->res.resProperty.lpProp.ulPropTag = tag;
    r->res.resProperty.lpProp.value.bin.cb = strlen(key) + 1;
    r->res.resProperty.lpProp.value.bin.lpb = (uint8_t *)talloc_strdup(root, key);
    return r;
}

static struct ActionBlockData *act(uint8_t type)
{
    struct ActionBlockData *a = talloc_zero(root, struct ActionBlockData);
    a->ActionType = type;
    if (type == ActionType_OP_MOVE || type == ActionType_OP_COPY) {
        struct MoveCopy_Action *m = type == ActionType_OP_MOVE ? &a->ActionDataBuffer.MoveAction : &a->ActionDataBuffer.CopyAction;
        static uint8_t eid[21] = { 0x01, 0x01, 0, 0, 0, 0, 0, 0x30, 0 };
        m->FolderInThisStore = 1;
        m->FolderEID.cb = sizeof(eid);
        m->FolderEID.lpb = eid;
    }
    return a;
}

/* A rule as Outlook sends it: id, sequence, state, condition (or none) and actions. */
static struct mapi_SPropValue_array *mk_rule(uint64_t id, uint32_t seq, uint32_t state, struct mapi_SRestriction *c,
                                             struct ActionBlockData **acts, uint16_t nacts)
{
    struct mapi_SPropValue_array *r = talloc_zero(root, struct mapi_SPropValue_array);
    struct RuleAction *ra;
    DATA_BLOB blob;
    uint16_t i;
    r->lpProps = talloc_zero_array(r, struct mapi_SPropValue, 5);
    r->lpProps[r->cValues].ulPropTag = PidTagRuleId; r->lpProps[r->cValues++].value.d = id;
    r->lpProps[r->cValues].ulPropTag = PidTagRuleSequence; r->lpProps[r->cValues++].value.l = seq;
    r->lpProps[r->cValues].ulPropTag = PidTagRuleState; r->lpProps[r->cValues++].value.l = state;
    if (c) {
        r->lpProps[r->cValues].ulPropTag = PidTagRuleCondition;
        memcpy(&r->lpProps[r->cValues++].value.Restrictions, c, sizeof(*c));
    }
    r->lpProps[r->cValues].ulPropTag = PidTagRuleActions;
    ra = &r->lpProps[r->cValues++].value.RuleAction;
    ra->count = nacts;
    ra->ActionBlock = talloc_zero_array(r, struct ActionBlock, nacts);
    for (i = 0; i < nacts; i++) {
        ra->ActionBlock[i].ActionBlockData = *acts[i];
        /* the subcontext size NDR checks on push, as Outlook sends it (MS-OXORULE 2.2.5.1) */
        ra->ActionBlock[i].ActionLength = 9;
        switch (acts[i]->ActionType) {
        case ActionType_OP_MOVE:
        case ActionType_OP_COPY:
            ra->ActionBlock[i].ActionLength += 1 + 2 + 2 + acts[i]->ActionDataBuffer.MoveAction.FolderEID.cb;
            break;
        case ActionType_OP_REPLY:
            ra->ActionBlock[i].ActionLength += 32;
            break;
        case ActionType_OP_TAG:
            ra->ActionBlock[i].ActionLength += 8;
            break;
        case ActionType_OP_FORWARD: {
            struct ForwardDelegate_Action *f = &acts[i]->ActionDataBuffer.ForwardAction;
            uint16_t j;
            ra->ActionBlock[i].ActionLength += 2;
            for (j = 0; j < f->RecipientCount; j++) {
                if (!NDR_ERR_CODE_IS_SUCCESS(ndr_push_struct_blob(&blob, root, &f->RecipientBlock[j].PropertyValue,
                        (ndr_push_flags_fn_t)ndr_push_mapi_SPropValue_array))) return NULL;
                ra->ActionBlock[i].ActionLength += 1 + blob.length;
            }
            break;
        }
        default:
            break;
        }
    }
    return r;
}

static const char *rule_script(struct mapi_SPropValue_array *r)
{
    return imap_rules_encode(root, r, 1, rules_mailbox, NULL);
}

static uint32_t rule_state(struct mapi_SPropValue_array *r)
{
    const uint32_t *st = find_mapi_SPropValue_data(r, PidTagRuleState);
    return st ? *st : 0xffffffff;
}

#define ON (ST_ENABLED)
static int expect_block(struct mapi_SPropValue_array *r, const char *require, const char *block)
{
    const char *sc = rule_script(r);
    CHECK(r && sc);
    if (!strstr(sc, block) || (require && !strstr(sc, require))) {
        fprintf(stderr, "script:\n%s\nwanted:\n%s\n", sc, block);
        return 1;
    }
    CHECK(!(rule_state(r) & ST_ERROR));
    return 0;
}

static int test_sieve_conditions(void)
{
    struct ActionBlockData *mv[] = { act(ActionType_OP_MOVE) };
    struct mapi_SRestriction *c, *sub;
    if (expect_block(mk_rule(1, 10, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "Relatório"), mv, 1),
                     "require [\"fileinto\",\"mailbox\"];",
                     "if header :contains \"subject\" \"Relatório\" {\n  fileinto :create \"INBOX/R1\";\n}\n")) return 1;
    if (expect_block(mk_rule(1, 10, ON, res_content(FL_FULLSTRING, PidTagSubject, "x"), mv, 1), NULL,
                     "if header :is :comparator \"i;octet\" \"subject\" \"x\" {")) return 1;
    if (expect_block(mk_rule(1, 10, ON, res_content(FL_PREFIX | FL_IGNORECASE, PidTagSubject, "a*b"), mv, 1), NULL,
                     "if header :matches \"subject\" \"a\\\\*b*\" {")) return 1;
    if (expect_block(mk_rule(1, 10, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagBody, "pix"), mv, 1), "\"body\"",
                     "if body :text :contains \"pix\" {")) return 1;
    if (expect_block(mk_rule(1, 10, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSenderEmailAddress, "ana@"), mv, 1), NULL,
                     "if address :contains \"from\" \"ana@\" {")) return 1;
    if (expect_block(mk_rule(1, 10, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagDisplayCc, "Bruno"), mv, 1), NULL,
                     "if header :contains \"cc\" \"Bruno\" {")) return 1;
    /* "from <person>": a comment around the sender search key */
    c = talloc_zero(root, struct mapi_SRestriction);
    c->rt = RES_COMMENT;
    c->res.resComment.RestrictionPresent = 1;
    c->res.resComment.Restriction.res = (struct mapi_SRestriction_comment *)res_search_key(PidTagSenderSearchKey, "SMTP:ANA@EXAMPLE.INVALID");
    if (expect_block(mk_rule(1, 10, ON, c, mv, 1), NULL, "if address :is \"from\" \"ANA@EXAMPLE.INVALID\" {")) return 1;
    /* "sent to <person>": a subrestriction on the recipients */
    sub = talloc_zero(root, struct mapi_SRestriction);
    sub->rt = RES_SUBRESTRICTION;
    sub->res.resSub.ulSubObject = PidTagMessageRecipients;
    sub->res.resSub.res = (struct mapi_SRestriction_sub *)res_search_key(PidTagSearchKey, "SMTP:BOB@EXAMPLE.INVALID");
    if (expect_block(mk_rule(1, 10, ON, sub, mv, 1), NULL, "if address :is [\"to\",\"cc\"] \"BOB@EXAMPLE.INVALID\" {")) return 1;
    /* importance high, and AND/NOT */
    c = talloc_zero(root, struct mapi_SRestriction);
    c->rt = RES_PROPERTY;
    c->res.resProperty.relop = RELOP_EQ;
    c->res.resProperty.ulPropTag = PidTagImportance;
    c->res.resProperty.lpProp.ulPropTag = PidTagImportance;
    c->res.resProperty.lpProp.value.l = 2;
    if (expect_block(mk_rule(1, 10, ON, c, mv, 1), NULL,
                     "if anyof (header :is \"importance\" [\"1\",\"2\",\"high\",\"urgent\"], header :matches \"x-priority\" [\"1*\",\"2*\"]) {")) return 1;
    {
        struct mapi_SRestriction *and = talloc_zero(root, struct mapi_SRestriction);
        /* resNot.res is a whole restriction placed inside this one: room for both */
        struct mapi_SRestriction *not = talloc_zero_size(root, 2 * sizeof(struct mapi_SRestriction));
        struct mapi_SRestriction *two = talloc_zero_array(root, struct mapi_SRestriction, 2);
        not->rt = RES_NOT;
        memcpy(&not->res.resNot.res, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "b"), sizeof(struct mapi_SRestriction));
        two[0] = *res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "a");
        two[1] = *not;
        and->rt = RES_AND;
        and->res.resAnd.cRes = 2;
        and->res.resAnd.res = (struct mapi_SRestriction_and *)two;
        if (expect_block(mk_rule(1, 10, ON, and, mv, 1), NULL,
                         "if allof (header :contains \"subject\" \"a\", not header :contains \"subject\" \"b\") {")) return 1;
    }
    if (expect_block(mk_rule(1, 10, ON, NULL, mv, 1), NULL, "if true {")) return 1;
    return 0;
}

static int test_sieve_actions(void)
{
    struct ActionBlockData *read_flag[] = { act(ActionType_OP_MARK_AS_READ), act(ActionType_OP_TAG) };
    struct ActionBlockData *cp[] = { act(ActionType_OP_COPY) }, *del[] = { act(ActionType_OP_DELETE) };
    struct ActionBlockData *fwd[] = { act(ActionType_OP_FORWARD) };
    struct mapi_SPropValue *flag = (struct mapi_SPropValue *)&read_flag[1]->ActionDataBuffer.PropValue;
    struct mapi_SPropValue_array *rcpt;
    flag->ulPropTag = PidTagFlagStatus;
    flag->value.l = 2;
    if (expect_block(mk_rule(1, 10, ON | ST_EXIT_LEVEL, NULL, read_flag, 2), "require [\"imap4flags\"];",
                     "if true {\n  addflag \"\\\\Seen\";\n  addflag \"\\\\Flagged\";\n  stop;\n}\n")) return 1;
    if (expect_block(mk_rule(1, 10, ON, NULL, cp, 1), "require [\"fileinto\",\"copy\",\"mailbox\"];",
                     "  fileinto :copy :create \"INBOX/R1\";\n")) return 1;
    if (expect_block(mk_rule(1, 10, ON, NULL, del, 1), NULL, "  fileinto \"Trash\";\n")) return 1;
    fwd[0]->ActionDataBuffer.ForwardAction.RecipientCount = 1;
    fwd[0]->ActionDataBuffer.ForwardAction.RecipientBlock = talloc_zero_array(root, struct RecipientBlock, 1);
    rcpt = (struct mapi_SPropValue_array *)&fwd[0]->ActionDataBuffer.ForwardAction.RecipientBlock[0].PropertyValue;
    rcpt->cValues = 2;
    rcpt->lpProps = talloc_zero_array(root, struct mapi_SPropValue, 2);
    rcpt->lpProps[0].ulPropTag = PidTagAddressType; rcpt->lpProps[0].value.lpszW = "SMTP";
    rcpt->lpProps[1].ulPropTag = PidTagEmailAddress; rcpt->lpProps[1].value.lpszW = "bruno@example.invalid";
    if (expect_block(mk_rule(1, 10, ON, NULL, fwd, 1), "\"copy\"", "  redirect :copy \"bruno@example.invalid\";\n")) return 1;
    fwd[0]->ActionFlavor = 0x4; /* as attachment */
    CHECK(rule_script(mk_rule(1, 10, ON, NULL, fwd, 1)) != NULL);
    {
        struct mapi_SPropValue_array *r = mk_rule(1, 10, ON, NULL, fwd, 1);
        CHECK(rule_script(r) && (rule_state(r) & ST_ERROR));
    }
    return 0;
}

static int test_sieve_escape_and_errors(void)
{
    struct ActionBlockData *mv[] = { act(ActionType_OP_MOVE) }, *reply[] = { act(ActionType_OP_REPLY) };
    struct ActionBlockData *defer[] = { act(ActionType_OP_DEFER_ACTION) };
    struct mapi_SPropValue_array *r;
    const char *sc;
    if (expect_block(mk_rule(1, 10, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "a\"b\\c"), mv, 1), NULL,
                     "header :contains \"subject\" \"a\\\"b\\\\c\" {")) return 1;
    r = mk_rule(1, 10, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "a\"\n} discard; if true {"), mv, 1);
    CHECK((sc = rule_script(r)) && (rule_state(r) & ST_ERROR) && !strstr(sc, "discard") && !strstr(sc, "if "));
    r = mk_rule(1, 10, ON, NULL, reply, 1);
    CHECK((sc = rule_script(r)) && (rule_state(r) & ST_ERROR) && strstr(sc, "# rule ") && !strstr(sc, "if "));
    r = mk_rule(1, 10, 0, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "x"), mv, 1);
    CHECK((sc = rule_script(r)) && !(rule_state(r) & ST_ERROR) && strstr(sc, "# rule ") && !strstr(sc, "if ") && !strstr(sc, "require"));
    r = mk_rule(1, 10, ON, NULL, defer, 1);
    CHECK((sc = rule_script(r)) && !(rule_state(r) & ST_ERROR) && !strstr(sc, "if "));
    /* a client sending ST_ERROR does not keep it */
    r = mk_rule(1, 10, ON | ST_ERROR, NULL, mv, 1);
    CHECK(rule_script(r) && !(rule_state(r) & ST_ERROR));
    return 0;
}

static int test_rules_order_roundtrip(void)
{
    struct ActionBlockData *mv[] = { act(ActionType_OP_MOVE) }, *rd[] = { act(ActionType_OP_MARK_AS_READ) };
    struct mapi_SPropValue_array *two = talloc_zero_array(root, struct mapi_SPropValue_array, 2), *back = NULL;
    const char *sc, *a, *b;
    char *garbage;
    uint32_t n = 0, i;
    DATA_BLOB x, y;
    two[0] = *mk_rule(1, 20, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "second"), mv, 1);
    two[1] = *mk_rule(2, 10, ON | ST_EXIT_LEVEL, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "first"), rd, 1);
    CHECK((sc = imap_rules_encode(root, two, 2, rules_mailbox, NULL)) != NULL);
    CHECK(strncmp(sc, "# openchange-rules v1 -- generated by OpenChange; edits are overwritten\n", 72) == 0);
    a = strstr(sc, "\"first\"");
    b = strstr(sc, "\"second\"");
    CHECK(a && b && a < b);
    CHECK(imap_rules_decode(root, sc, &back, &n) == 0 && n == 2);
    for (i = 0; i < 2; i++) {
        /* decoded in script order: rule 2 (sequence 10) first */
        CHECK(NDR_ERR_CODE_IS_SUCCESS(ndr_push_struct_blob(&x, root, &two[1 - i], (ndr_push_flags_fn_t)ndr_push_mapi_SPropValue_array)));
        CHECK(NDR_ERR_CODE_IS_SUCCESS(ndr_push_struct_blob(&y, root, &back[i], (ndr_push_flags_fn_t)ndr_push_mapi_SPropValue_array)));
        CHECK(x.length == y.length && memcmp(x.data, y.data, x.length) == 0);
    }
    garbage = talloc_asprintf(root, "if true { discard; }\n# rule !!!\n# rule \n%s", strstr(sc, "# rule "));
    CHECK(imap_rules_decode(root, garbage, &back, &n) == 0 && n == 2);
    CHECK(imap_rules_decode(root, NULL, &back, &n) == 0 && n == 0);
    /* the generated script compiles (when Pigeonhole is installed) */
    if (managesieve && access("/usr/bin/sievec", X_OK) == 0) {
        char *path = talloc_asprintf(root, "%s/rules.sieve", fixture);
        char *cmd = talloc_asprintf(root, "/usr/bin/sievec -c %s/dovecot.conf %s %s/rules.svbin", fixture, path, fixture);
        CHECK(write_file(path, sc, 0644) == 0);
        CHECK(system(cmd) == 0);
    }
    return 0;
}

/* Stage B Task 3: rules on the Inbox through the backend ops. */
static struct RuleData rule_row(uint8_t flags, struct mapi_SPropValue_array *props)
{
    struct RuleData d;
    d.RuleDataFlags = flags;
    d.PropertyValues = *props;
    return d;
}

static struct mapi_SPropValue_array *rule_to(uint64_t id, const char *name, const char *subject, uint64_t fid);

static struct mapi_SPropValue_array *rule_named(uint64_t id, const char *name, const char *subject)
{
    return rule_to(id, name, subject, 0x7777);
}

/* A system folder (Deleted Items) is known to openchangedb only, not to the mapistore indexing. */
static enum MAPISTATUS fake_oc_uri(TALLOC_CTX *mem_ctx, struct openchangedb_context *oc, const char *user, uint64_t fid,
                                   char **uri, bool mailboxstore)
{
    (void) oc; (void) user; (void) mailboxstore;
    if (fid != 0xf803000000000001ULL) return MAPI_E_NOT_FOUND;
    *uri = talloc_strdup(mem_ctx, "imap://alice%40example.invalid/Trash/");
    return MAPI_E_SUCCESS;
}

static struct mapi_SPropValue_array *rule_to(uint64_t id, const char *name, const char *subject, uint64_t fid)
{
    struct ActionBlockData *mv[] = { act(ActionType_OP_MOVE) };
    struct MoveCopy_Action *m = &mv[0]->ActionDataBuffer.MoveAction;
    struct mapi_SPropValue_array *r;
    uint8_t *eid = talloc_zero_array(root, uint8_t, 21);
    int i;
    eid[0] = 0x01;
    for (i = 0; i < 8; i++) eid[1 + i] = (fid >> (8 * i)) & 0xff; /* ServerEid: little-endian FID */
    m->FolderEID.lpb = eid;
    r = mk_rule(id, 10, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, subject), mv, 1);
    r->lpProps = talloc_realloc(root, r->lpProps, struct mapi_SPropValue, r->cValues + 1);
    r->lpProps[r->cValues].ulPropTag = PidTagRuleName;
    r->lpProps[r->cValues++].value.lpszW = name;
    return r;
}

static uint32_t rule_rows(void *inbox, const char **first_name, uint64_t *first_id)
{
    void *table = NULL;
    uint32_t count = 0;
    enum MAPITAGS cols[] = { PidTagRuleId, PidTagRuleName, PidTagRuleState, PidTagRuleCondition, PidTagRuleActions };
    struct mapistore_property_data *row;
    if (ops()->folder.open_table(inbox, root, MAPISTORE_RULE_TABLE, 0, &table, &count) != MAPISTORE_SUCCESS) return 0xffffffff;
    if (count && ops()->table.set_columns(table, 5, cols) == MAPISTORE_SUCCESS &&
        ops()->table.get_row(table, root, MAPISTORE_PREFILTERED_QUERY, 0, &row) == MAPISTORE_SUCCESS) {
        if (first_name) *first_name = row[1].error == MAPISTORE_SUCCESS ? row[1].data : NULL;
        if (first_id) *first_id = row[0].error == MAPISTORE_SUCCESS ? *(uint64_t *)row[0].data : 0;
        if (row[3].error || row[4].error || ((struct mapi_SRestriction *)row[3].data)->rt != RES_CONTENT ||
            ((struct RuleAction *)row[4].data)->count != 1 || (*(uint32_t *)row[2].data & ST_ERROR)) return 0xfffffffe;
    }
    return count;
}

/* The id of the rule called `name`, or 0. */
static uint64_t rule_id(void *inbox, const char *name)
{
    void *table = NULL;
    uint32_t count = 0, i;
    enum MAPITAGS cols[] = { PidTagRuleId, PidTagRuleName };
    struct mapistore_property_data *row;
    if (ops()->folder.open_table(inbox, root, MAPISTORE_RULE_TABLE, 0, &table, &count) != MAPISTORE_SUCCESS ||
        ops()->table.set_columns(table, 2, cols) != MAPISTORE_SUCCESS) return 0;
    for (i = 0; i < count; i++) {
        if (ops()->table.get_row(table, root, MAPISTORE_PREFILTERED_QUERY, i, &row) == MAPISTORE_SUCCESS &&
            row[1].error == MAPISTORE_SUCCESS && strcmp(row[1].data, name) == 0) return *(uint64_t *)row[0].data;
    }
    return 0;
}

static int test_rules_inbox(void)
{
    void *inbox = context_for("INBOX"), *other = context_for("Drafts");
    struct RuleData d[2];
    const char *name = NULL;
    char *script = NULL, *before;
    uint64_t id = 0, id1, id_del, id2, id3;
    struct imap_settings down;
    if (!managesieve) return 0;
    CHECK(inbox && other && ops());
    CHECK(fi_add_fmid(&ictx, "alice@example.invalid", 0x7777, imap_uri(root, "alice@example.invalid", "INBOX/R1", '/')) == MAPISTORE_SUCCESS);
    CHECK(rule_rows(inbox, NULL, NULL) == 0);
    d[0] = rule_row(ROW_ADD, rule_named(0, "r1", "x"));
    CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_SUCCESS);
    CHECK(rule_rows(inbox, &name, &id) == 1 && name && strcmp(name, "r1") == 0 && id != 0);
    id1 = id;
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &script) == 0 && script);
    CHECK(strstr(script, "if header :contains \"subject\" \"x\" {\n  fileinto :create \"INBOX/R1\";\n}\n"));
    /* the rule runs at delivery (sieve-test, when installed; Dovecot refuses mail access as root, as in CI) */
    if (geteuid() == 0) {
        fprintf(stderr, "running as root: sieve-test delivery check skipped\n");
    } else if (access("/usr/bin/sieve-test", X_OK) == 0) {
        char *sp = talloc_asprintf(root, "%s/outlook-test.sieve", fixture), *mp = talloc_asprintf(root, "%s/msg.eml", fixture);
        char *cmd = talloc_asprintf(root, "/usr/bin/sieve-test -c %s/dovecot.conf %s %s 2>&1 | grep -q 'INBOX/R1'", fixture, sp, mp);
        CHECK(write_file(sp, script, 0644) == 0);
        CHECK(write_file(mp, "From: ana@example.invalid\r\nTo: alice@example.invalid\r\nSubject: tem X aqui\r\n\r\nbody\r\n", 0644) == 0);
        CHECK(system(cmd) == 0);
    }
    /* "delete it": Outlook moves to Deleted Items, whose FID only openchangedb knows */
    {
        struct openchangedb_context oc = { 0 };
        struct imap_context *ic = ((struct imap_folder *)inbox)->ctx;
        oc.get_mapistoreURI = fake_oc_uri;
        ic->oc_ctx = &oc;
        d[0] = rule_row(ROW_ADD, rule_to(0, "del", "apagar", 0xf803000000000001ULL));
        CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_SUCCESS);
        ic->oc_ctx = NULL;
        CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &script) == 0 && script);
        CHECK(strstr(script, "if header :contains \"subject\" \"apagar\" {\n  fileinto :create \"Trash\";\n}\n"));
        id_del = rule_id(inbox, "del");
        CHECK(id_del != 0 && id_del != id1);
        d[0] = rule_row(ROW_REMOVE, rule_named(id_del, "", ""));
        CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_SUCCESS && rule_rows(inbox, NULL, NULL) == 1);
    }
    /* modify, then an unknown id changes nothing */
    d[0] = rule_row(ROW_MODIFY, rule_named(id1, "r1b", "y"));
    CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_SUCCESS);
    CHECK(rule_rows(inbox, &name, NULL) == 1 && strcmp(name, "r1b") == 0);
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &before) == 0 && strstr(before, "\"y\""));
    d[0] = rule_row(ROW_MODIFY, rule_named(99, "nope", "z"));
    CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &script) == 0 && strcmp(script, before) == 0);
    /* removing a rule that is not there (Outlook's stale client stream) is a no-op */
    d[0] = rule_row(ROW_REMOVE, rule_named(99, "nope", "z"));
    CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_SUCCESS);
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &script) == 0 && strcmp(script, before) == 0);
    /* ids are never reused, so a stale id cannot hit another rule; Replace drops what was there */
    d[0] = rule_row(ROW_ADD, rule_named(0, "r2", "w"));
    CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_SUCCESS && rule_rows(inbox, NULL, NULL) == 2);
    id2 = rule_id(inbox, "r2");
    CHECK(id2 != 0 && id2 != id1 && id2 != id_del);
    d[0] = rule_row(ROW_ADD, rule_named(0, "r3", "v"));
    CHECK(ops()->folder.modify_rules(inbox, ModifyRulesFlag_Replace, 1, d) == MAPISTORE_SUCCESS);
    CHECK(rule_rows(inbox, &name, &id) == 1 && strcmp(name, "r3") == 0);
    id3 = id;
    CHECK(id3 != id1 && id3 != id_del && id3 != id2);
    /* Outlook restricts the rules table by a string column (RuleProvider) before reading it */
    {
        void *table = NULL;
        uint32_t count = 0;
        uint8_t status;
        CHECK(ops()->folder.open_table(inbox, root, MAPISTORE_RULE_TABLE, 0, &table, &count) == MAPISTORE_SUCCESS && count == 1);
        CHECK(imap_table_set_restrictions(table, res_content(FL_PREFIX | FL_IGNORECASE, PidTagRuleName, "R"), &status) == MAPISTORE_SUCCESS);
        CHECK(((struct imap_table *)table)->view_count == 1);
        CHECK(imap_table_set_restrictions(table, res_content(FL_FULLSTRING | FL_IGNORECASE, PidTagRuleName, "zz"), &status) == MAPISTORE_SUCCESS);
        CHECK(((struct imap_table *)table)->view_count == 0);
    }
    /* ManageSieve down: an error, the script stays */
    down = tunnel;
    down.sieve_tunnel = "/nonexistent/managesieve";
    imap_backend_set_state(&down, false);
    d[0] = rule_row(ROW_REMOVE, rule_named(id3, "", ""));
    CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_ERROR);
    imap_backend_set_state(&tunnel, false);
    CHECK(rule_rows(inbox, NULL, NULL) == 1);
    /* the last removal deletes the script */
    CHECK(ops()->folder.modify_rules(inbox, 0, 1, d) == MAPISTORE_SUCCESS);
    CHECK(imap_sieve_get(&tunnel, "alice@example.invalid", root, &script) == 0 && script == NULL);
    CHECK(rule_rows(inbox, NULL, NULL) == 0);
    /* other folders keep the stub */
    CHECK(ops()->folder.modify_rules(other, 0, 1, d) == MAPISTORE_ERR_NOT_IMPLEMENTED);
    {
        void *table = NULL;
        uint32_t count = 0;
        CHECK(ops()->folder.open_table(other, root, MAPISTORE_RULE_TABLE, 0, &table, &count) == MAPISTORE_ERR_NOT_IMPLEMENTED);
    }
    return 0;
}

/* Stage B Task 4: QueryRows on the rules table pushes condition and actions (it aborted before). */
static int test_push_property_rule_types(void)
{
    struct ActionBlockData *rd[] = { act(ActionType_OP_MARK_AS_READ) };
    struct mapi_SPropValue_array *r = mk_rule(1, 10, ON, res_content(FL_SUBSTRING | FL_IGNORECASE, PidTagSubject, "x"), rd, 1);
    const struct mapi_SRestriction *c;
    struct mapi_SPropValue *a = NULL;
    DATA_BLOB pushed = { NULL, 0 }, direct;
    uint32_t i;
    for (i = 0; i < r->cValues; i++) if (r->lpProps[i].ulPropTag == PidTagRuleActions) a = &r->lpProps[i];
    c = (const struct mapi_SRestriction *)&r->lpProps[3].value.Restrictions;
    CHECK(a && r->lpProps[3].ulPropTag == PidTagRuleCondition);
    CHECK(libmapiserver_push_property(root, PidTagRuleCondition, c, &pushed, 0, 0, 0) == 0);
    CHECK(NDR_ERR_CODE_IS_SUCCESS(ndr_push_struct_blob(&direct, root, c, (ndr_push_flags_fn_t)ndr_push_mapi_SRestriction)));
    CHECK(pushed.length == direct.length && memcmp(pushed.data, direct.data, direct.length) == 0);
    pushed.length = 0;
    pushed.data = NULL;
    CHECK(libmapiserver_push_property(root, PidTagRuleActions, &a->value.RuleAction, &pushed, 0, 0, 0) == 0);
    CHECK(NDR_ERR_CODE_IS_SUCCESS(ndr_push_struct_blob(&direct, root, &a->value.RuleAction, (ndr_push_flags_fn_t)ndr_push_RuleAction)));
    CHECK(pushed.length == direct.length && direct.length == 2 + 2 + 9 && memcmp(pushed.data, direct.data, direct.length) == 0);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 4 && argc != 5) {
        fprintf(stderr, "usage: %s <dovecot imap binary> <fixture dir> <smtp_fake.py> [managesieve binary]\n", argv[0]);
        return 2;
    }
    if (argc == 5 && access(argv[4], X_OK) == 0) {
        managesieve = argv[4];
    } else {
        printf("managesieve not found: Sieve tests skipped\n");
    }
    smtp_fake = argv[3];
    signal(SIGPIPE, SIG_IGN); /* as openchange-mapihttpd (Rust ignores SIGPIPE) */
    root = talloc_new(NULL);
    fixture = argv[2];
    ictx.get_fmid = fi_get_fmid;
    ictx.get_uri = fi_get_uri;
    ictx.add_fmid = fi_add_fmid;
    ictx.allocate_fmid = fi_allocate;
    ictx.update_fmid = fi_update_fmid;
    ictx.del_fmid = fi_del_fmid;
    ictx.update_uri_prefix = fi_update_uri_prefix;
    fidx.next = 0x2000;
    imap_backend_set_cn_source(fake_cn); /* no openchangedb here */
    if (setup_fixture(argv[1]) || populate() || test_list_fixture() || test_examine_counts() ||
        test_username_is_checked() || test_settings_password_file() || test_mailbox_name_round_trip() ||
        (imap_backend_set_state(&tunnel, false), 0) || test_list_contexts_roles() || test_create_context_without_namespace() || test_uri_user_must_match() ||
        test_hierarchy_table_rows() || test_folder_properties() || test_create_root_folder_not_found() ||
        test_imap_down_is_an_error() || test_message_table_columns() || test_message_ids_stable() ||
        test_uidvalidity_change_new_mids() || test_open_plain_message_body() || test_charset_and_recipients() ||
        test_open_html_message_and_attachment() || test_malformed_mime_opens() || test_expunged_mid_not_found() || test_flagged_deleted_hidden() ||
        test_oversize_message_notice() || test_broken_config_is_an_error() || test_large_body_complete() ||
        test_reconnect_after_drop() || test_sort_and_restrict() || test_mistyped_restriction_ignored() || test_silent_server_times_out() || test_change_numbers() || test_defaults_cover_every_operation() || test_available_properties() || test_root_folder_takes_core_fid() || test_backend_registers() ||
        test_uid_move_copy() || test_expunge_only_given_uid() || test_append_and_flags() || test_mailbox_lifecycle() ||
        test_backend_move_binds_target_mid() || test_backend_hard_delete() || test_read_and_follow_up_flags() ||
        test_refused_move_keeps_index() || test_create_folder_named_utf8() || test_rename_keeps_mids() ||
        test_delete_folder_rules() || test_compose_round_trip() || test_meeting_reply() || test_meeting_by_calendar() || test_draft_save_and_edit() ||
        test_fai_create_denied() || test_outbox_provisioned() || test_submit_sends_and_files() ||
        test_submit_refusal_keeps_outbox() || test_submit_delete_after() || test_submit_size_refused() ||
        test_reopened_draft_attachments() || test_forward_as_attachment() || test_long_attachment_name() || test_submit_unresolved_recipient() ||
        test_change_numbers_from_id_counter() || test_one_off_entry_ids() ||
        test_reply_subject_prefix() || test_move_already_filed() || test_created_sent_item_not_draft() ||
        test_client_change_key_kept() || test_uploaded_received_message_copies_original() ||
        test_uploaded_message_copies_original_from_expunged() || test_transport_send_no_sent_copy() || test_foreign_from_refused() ||
        test_purge_before_import() || test_sieve_settings() || test_sieve_roundtrip() || test_sieve_refused() || test_sieve_tunnel_gone() ||
        test_sieve_conditions() || test_sieve_actions() || test_sieve_escape_and_errors() || test_rules_order_roundtrip() || test_rules_inbox() || test_push_property_rule_types() ||
        test_folder_commit_time_present() || test_folder_commit_time_on_flag_change()) {
        return 1;
    }
    talloc_free(root);
    printf("IMAP backend connection, listing, status and settings: OK\n");
    return 0;
}
