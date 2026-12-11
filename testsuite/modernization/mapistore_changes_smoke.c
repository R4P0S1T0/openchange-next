/*
   Shared per-item change numbers: no network, no server.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
 */

#include <stdio.h>
#include <string.h>

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "libmapi/libmapi_private.h"

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "mapistore changes check failed at %d: %s\n", __LINE__, #c); \
    return 1; \
} } while (0)

static uint64_t counter;

static enum mapistore_error fake_source(void *source_ctx, uint64_t *cn)
{
    CHECK(source_ctx == &counter);
    *cn = ++counter << 16;
    return MAPISTORE_SUCCESS;
}

/* An indexing table in memory: the rows a restart keeps. */
#define NROWS 16
static struct { char user[16]; uint64_t fmid; char uri[128]; } rows[NROWS];

static int row_of_fmid(const char *user, uint64_t fmid)
{
    int i;
    for (i = 0; i < NROWS; i++) if (rows[i].fmid == fmid && !strcmp(rows[i].user, user)) return i;
    return -1;
}

static int nrows(void)
{
    int i, n = 0;
    for (i = 0; i < NROWS; i++) n += rows[i].fmid != 0;
    return n;
}

static enum mapistore_error fake_add(struct indexing_context *x, const char *user, uint64_t fmid, const char *uri)
{
    int i;
    if (row_of_fmid(user, fmid) >= 0) return MAPISTORE_ERR_EXIST;
    for (i = 0; i < NROWS && rows[i].fmid; i++);
    if (i == NROWS) return MAPISTORE_ERR_NO_MEMORY;
    snprintf(rows[i].user, sizeof(rows[i].user), "%s", user);
    snprintf(rows[i].uri, sizeof(rows[i].uri), "%s", uri);
    rows[i].fmid = fmid;
    return MAPISTORE_SUCCESS;
}

static enum mapistore_error fake_del(struct indexing_context *x, const char *user, uint64_t fmid, uint8_t flags)
{
    int i = row_of_fmid(user, fmid);
    if (i >= 0) memset(&rows[i], 0, sizeof(rows[i]));
    return MAPISTORE_SUCCESS;
}

static enum mapistore_error fake_get_uri(struct indexing_context *x, const char *user, TALLOC_CTX *mem_ctx,
                                         uint64_t fmid, char **uri, bool *sd)
{
    int i = row_of_fmid(user, fmid);
    if (i < 0) return MAPISTORE_ERR_NOT_FOUND;
    *uri = talloc_strdup(mem_ctx, rows[i].uri);
    *sd = false;
    return MAPISTORE_SUCCESS;
}

static enum mapistore_error fake_get_fmid(struct indexing_context *x, const char *user, const char *uri, bool partial,
                                          uint64_t *fmid, bool *sd)
{
    int i;
    for (i = 0; i < NROWS; i++) {
        if (rows[i].fmid && !strcmp(rows[i].user, user) && !strcmp(rows[i].uri, uri)) {
            *fmid = rows[i].fmid;
            *sd = false;
            return MAPISTORE_SUCCESS;
        }
    }
    return MAPISTORE_ERR_NOT_FOUND;
}

/* A restart keeps the indexing table and loses everything else. */
static int kept_across_restart(void)
{
    struct indexing_context ix = { .add_fmid = fake_add, .del_fmid = fake_del, .get_uri = fake_get_uri,
                                   .get_fmid = fake_get_fmid };
    const char *u = "dave", *uri = "dav://calendar/personal/";
    uint64_t a, b, c, d;
    time_t wa, wb;

    CHECK(mapistore_change_number(u, uri, "s1", fake_source, &counter, &ix, &a, &wa) == MAPISTORE_SUCCESS);
    CHECK(nrows() == 2);
    mapistore_change_forget_all();
    /* same state after the restart: same change, same time, no new cn */
    CHECK(mapistore_change_number(u, uri, "s1", fake_source, &counter, &ix, &b, &wb) == MAPISTORE_SUCCESS);
    CHECK(b == a && wb == wa);
    /* a new state: a new change, and the old one's rows go */
    CHECK(mapistore_change_number(u, uri, "s2", fake_source, &counter, &ix, &c, &wb) == MAPISTORE_SUCCESS);
    CHECK(c != a && nrows() == 2);
    mapistore_change_forget_all();
    /* back to an old state is still a new change: Outlook has to fetch it again */
    CHECK(mapistore_change_number(u, uri, "s1", fake_source, &counter, &ix, &d, &wb) == MAPISTORE_SUCCESS);
    CHECK(d != a && d != c && nrows() == 2);
    /* another URI that only extends this one is its own object */
    CHECK(mapistore_change_number(u, "dav://calendar/personal/x", "s1", fake_source, &counter, &ix, &b, &wb) == MAPISTORE_SUCCESS);
    CHECK(b != d && nrows() == 4);
    /* Outlook's own change is kept once its state is seen */
    CHECK(mapistore_change_record_client(u, uri, fake_source, &counter,
                                         &(struct Binary_r){ 1, (uint8_t *)"k" }, &(struct Binary_r){ 1, (uint8_t *)"p" }) == MAPISTORE_SUCCESS);
    CHECK(mapistore_change_number(u, uri, "s9", fake_source, &counter, &ix, &a, &wa) == MAPISTORE_SUCCESS);
    mapistore_change_forget_all();
    CHECK(mapistore_change_number(u, uri, "s9", fake_source, &counter, &ix, &b, &wb) == MAPISTORE_SUCCESS);
    CHECK(b == a && nrows() == 4);
    return 0;
}

int main(void)
{
    const char *u = "alice", *uri = "dav://x/1";
    uint8_t kb[] = { 1, 2, 3 }, pb[] = { 4, 5 };
    struct Binary_r ck = { sizeof(kb), kb }, pcl = { sizeof(pb), pb };
    const struct Binary_r *gck, *gpcl;
    uint64_t a, b, c, other;
    time_t when;

    CHECK(mapistore_change_number(u, uri, "s1", fake_source, &counter, NULL, &a, &when) == MAPISTORE_SUCCESS);
    CHECK(mapistore_change_number(u, uri, "s1", fake_source, &counter, NULL, &b, &when) == MAPISTORE_SUCCESS);
    CHECK(a == b && counter == 1);
    CHECK(mapistore_change_number(u, uri, "s2", fake_source, &counter, NULL, &c, &when) == MAPISTORE_SUCCESS);
    CHECK(c != a);
    /* another user has its own change for the same URI */
    CHECK(mapistore_change_number("bob", uri, "s1", fake_source, &counter, NULL, &other, &when) == MAPISTORE_SUCCESS);
    CHECK(other != c && other != a);

    CHECK(mapistore_change_record_client(u, uri, fake_source, &counter, &ck, &pcl) == MAPISTORE_SUCCESS);
    CHECK(mapistore_change_client_keys(u, uri, c, &gck, &gpcl) != MAPISTORE_SUCCESS); /* cn moved on */
    /* the first state seen after the client's own change is that change */
    CHECK(mapistore_change_number(u, uri, "s4", fake_source, &counter, NULL, &b, &when) == MAPISTORE_SUCCESS);
    CHECK(mapistore_change_client_keys(u, uri, b, &gck, &gpcl) == MAPISTORE_SUCCESS);
    CHECK(gck->cb == 3 && gpcl->cb == 2 && gck->lpb != kb);
    CHECK(mapistore_change_number(u, uri, "s4", fake_source, &counter, NULL, &c, &when) == MAPISTORE_SUCCESS && c == b);
    CHECK(mapistore_change_number(u, uri, "s5", fake_source, &counter, NULL, &c, &when) == MAPISTORE_SUCCESS && c != b);
    CHECK(mapistore_change_client_keys(u, uri, c, &gck, &gpcl) != MAPISTORE_SUCCESS);
    /* without a URI, only the given user's own changes match: change numbers are per-user counters */
    CHECK(mapistore_change_record_client("bob", "dav://y/1", fake_source, &counter, &ck, &pcl) == MAPISTORE_SUCCESS);
    CHECK(mapistore_change_number("bob", "dav://y/1", "t1", fake_source, &counter, NULL, &other, &when) == MAPISTORE_SUCCESS);
    CHECK(mapistore_change_client_keys("bob", NULL, other, &gck, &gpcl) == MAPISTORE_SUCCESS);
    CHECK(mapistore_change_client_keys("alice", NULL, other, &gck, &gpcl) != MAPISTORE_SUCCESS);
    CHECK(mapistore_change_client_keys("bo", NULL, other, &gck, &gpcl) != MAPISTORE_SUCCESS);
    {
        /* XID of a change: replica GUID (NDR) + the 6 low bytes of cn >> 16; Outlook's own keys when it uploaded */
        struct GUID g = { .time_low = 0x11223344, .time_mid = 0x5566, .time_hi_and_version = 0x7788 };
        struct Binary_r *k = mapistore_change_value(NULL, "carol", NULL, &g, (0x0000050403020100ULL << 8) | 1, 0, PidTagChangeKey);
        struct Binary_r *p = mapistore_change_value(NULL, "carol", NULL, &g, (0x0000050403020100ULL << 8) | 1, 0, PidTagPredecessorChangeList);
        struct FILETIME *t = mapistore_change_value(NULL, "carol", NULL, &g, 1, 1, PidTagLastModificationTime);
        CHECK(k && k->cb == 22 && !memcmp(k->lpb, "\x44\x33\x22\x11\x66\x55\x88\x77", 8));
        CHECK(!memcmp(k->lpb + 16, "\x01\x02\x03\x04\x05\x00", 6));
        CHECK(p && p->cb == 23 && p->lpb[0] == 22 && !memcmp(p->lpb + 1, k->lpb, 22));
        CHECK(t && t->dwHighDateTime == 0x019DB1DE && t->dwLowDateTime == 0xD5D71680);
        k = mapistore_change_value(NULL, "bob", NULL, &g, other, 0, PidTagChangeKey);
        CHECK(k && k->cb == 3); /* bob uploaded it */
        CHECK(mapistore_change_value(NULL, "bob", NULL, &g, other, 0, PidTagSubject) == NULL);
    }
    {
        /* a server change right after Outlook's own (an attendee answers): the server's XID replaces its own
           older one and Outlook's stays among the predecessors, so Outlook takes the new version without a conflict */
        struct GUID g = { .time_low = 0x11223344 };
        uint8_t xb[46], *pl;
        struct Binary_r xpcl = { sizeof(xb), xb }, *p;
        uint64_t own, srv;

        memset(xb, 0xAA, 23);
        xb[0] = 22;			/* Outlook's XID */
        p = mapistore_change_value(NULL, "dave", NULL, &g, 7 << 16, 0, PidTagPredecessorChangeList);
        memcpy(xb + 23, p->lpb, 23);
        CHECK(mapistore_change_record_client("dave", "dav://z/1", fake_source, &counter, &ck, &xpcl) == MAPISTORE_SUCCESS);
        CHECK(mapistore_change_number("dave", "dav://z/1", "d1", fake_source, &counter, NULL, &own, &when) == MAPISTORE_SUCCESS);
        CHECK(mapistore_change_number("dave", "dav://z/1", "d2", fake_source, &counter, NULL, &srv, &when) == MAPISTORE_SUCCESS);
        CHECK(srv != own);
        p = mapistore_change_value(NULL, "dave", "dav://z/1", &g, srv, 0, PidTagPredecessorChangeList);
        pl = ((struct Binary_r *) mapistore_change_value(NULL, "dave", "dav://z/1", &g, srv, 0, PidTagChangeKey))->lpb;
        /* GUID order (0x44.. before Outlook's 0xAA..): Outlook drops a new message whose list is out of order */
        CHECK(p && p->cb == 46 && p->lpb[0] == 22 && !memcmp(p->lpb + 1, pl, 22) && !memcmp(p->lpb + 23, xb, 23));
        /* and in the server change after that one */
        CHECK(mapistore_change_number("dave", "dav://z/1", "d3", fake_source, &counter, NULL, &srv, &when) == MAPISTORE_SUCCESS);
        p = mapistore_change_value(NULL, "dave", "dav://z/1", &g, srv, 0, PidTagPredecessorChangeList);
        CHECK(p && p->cb == 46 && !memcmp(p->lpb + 23, xb, 23));
        /* an Outlook GUID below the server's keeps its place in front */
        memset(xb + 1, 0x01, 16);
        p = mapistore_pcl_with(NULL, &(struct Binary_r){ 23, xb }, &(struct Binary_r){ 23, xb + 23 });
        CHECK(p && p->cb == 46 && !memcmp(p->lpb, xb, 46));
    }
    CHECK(kept_across_restart() == 0);
    puts("mapistore changes smoke: ok");
    return 0;
}
