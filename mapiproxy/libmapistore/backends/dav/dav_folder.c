/*
   CardDAV mapistore backend: address books as Outlook contacts folders, item list and ICS

   Each address book of the user is one context whose root folder is the book. The list of
   cards (href, ETag, MID) and the sync token live in session memory; a new session starts
   from a full listing.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
 */

#include <string.h>
#include <strings.h>
#include <inttypes.h>

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "libmapi/libmapi_private.h"
#include "utils/dlinklist.h"
#include "mapiproxy/libmapiproxy/libmapiproxy.h"
#include "dav_backend.h"
#include "dav_http.h"
#include "dav_fpstore.h"

#define DAV_MULTIGET_BATCH 100
#define N(a) (sizeof (a) / sizeof (a)[0])

/* Process-wide, so fingerprints outlive sessions (in memory when the indexing is not MySQL). */
static struct dav_fpstore *fpstore;

/* R14: reads reuse a context's last sync and book listing for sync_window seconds. A poll that sees a change,
   or a book written here, bumps generation and so ends every reuse at once. */
static int sync_window = 10;
static unsigned generation;

/* Changes made here that the server does not show (a card given a new ID): counted per user and book, and
   folded into the book's state, so the folder's change number moves and every session's poll reports it. */
struct local_mark {
	struct local_mark	*prev, *next;
	char			*key;	/* user, then book URI */
	unsigned		n;
};
static struct local_mark *local_marks;

static struct local_mark *local_find(const char *user, const char *uri, bool add)
{
	struct local_mark	*m;
	char			*key = talloc_asprintf(NULL, "%s\n%s", user, uri);

	for (m = local_marks; key && m && strcmp(m->key, key) != 0; m = m->next);
	if (!m && key && add && (m = talloc_zero(NULL, struct local_mark))) {
		m->key = talloc_steal(m, key);
		key = NULL;
		DLIST_ADD(local_marks, m);
	}
	talloc_free(key);
	return m;
}

static unsigned local_changes(const char *user, const char *uri)
{
	struct local_mark *m = local_find(user, uri, false);
	return m ? m->n : 0;
}

void dav_backend_set_sync_window(int seconds)
{
	sync_window = seconds;
}

static bool fresh(time_t at, unsigned gen)
{
	return at && gen == generation && time(NULL) - at < sync_window;
}

uint64_t *dav_i8(TALLOC_CTX *mem_ctx, uint64_t v)
{
	uint64_t *p = talloc(mem_ctx, uint64_t);

	if (p) *p = v;
	return p;
}

uint32_t *dav_long(TALLOC_CTX *mem_ctx, uint32_t v)
{
	uint32_t *p = talloc(mem_ctx, uint32_t);

	if (p) *p = v;
	return p;
}

uint8_t *dav_bool(TALLOC_CTX *mem_ctx, bool v)
{
	uint8_t *p = talloc(mem_ctx, uint8_t);

	if (p) *p = v ? 1 : 0;
	return p;
}

/* One URL path segment: unreserved characters, sub-delims, ':' and '@' as they are, the rest
   %-encoded; '%' is kept only for segments that are already normalized (their %2F and %25). */
static char *escape_segment(TALLOC_CTX *mem_ctx, const char *s, bool keep_pct)
{
	static const char plain[] = "-._~!$&'()*+,;=:@";
	char *o = talloc_strdup(mem_ctx, "");

	for (; o && *s; s++) {
		unsigned char c = *s;

		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr(plain, c) ||
		    (keep_pct && c == '%')) {
			o = talloc_asprintf_append_buffer(o, "%c", c);
		} else {
			o = talloc_asprintf_append_buffer(o, "%%%02X", c);
		}
	}
	return o;
}

static const char *kind_uri(enum dav_kind kind)
{
	return kind == DAV_KIND_CALENDAR ? DAV_CALENDAR_URI : kind == DAV_KIND_TASKS ? DAV_TASKS_URI : DAV_CONTACTS_URI;
}

static const char *kind_class(enum dav_kind kind)
{
	return kind == DAV_KIND_CALENDAR ? "IPF.Appointment" : kind == DAV_KIND_TASKS ? "IPF.Task" : "IPF.Contact";
}

/* The user's default book or calendar: Outlook's Contacts, Calendar or Tasks folder. */
static const char *personal_uri(enum dav_kind kind)
{
	return kind == DAV_KIND_CALENDAR ? DAV_CALENDAR_URI "personal/" : kind == DAV_KIND_TASKS ? DAV_TASKS_URI "personal/"
	       : DAV_CONTACTS_URI "personal/";
}

/* dav_url (dav_calendar_url for a calendar) with every %u replaced by the user's name; NULL when not set. */
static char *home_url(TALLOC_CTX *mem_ctx, const char *username, enum dav_kind kind)
{
	const struct dav_settings	*settings = dav_backend_settings();
	const char			*t = dav_kind_ical(kind) ? settings->cal_template : settings->url_template, *u;
	char				*user, *o;

	if (!t) return NULL;
	user = escape_segment(mem_ctx, username, false);
	o = talloc_strdup(mem_ctx, "");
	while (o && user && (u = strstr(t, "%u"))) {
		o = talloc_asprintf_append_buffer(o, "%.*s%s", (int) (u - t), t, user);
		t = u + 2;
	}
	return o && user ? talloc_strdup_append_buffer(o, t) : NULL;
}

/* The password is fetched now: dav_cred_get's result does not outlive the next set or forget. */
static struct dav_http *user_http(TALLOC_CTX *mem_ctx, const char *username, const char *home)
{
	const char *password = dav_cred_get(username);

	return password && home ? dav_http_new(mem_ctx, home, username, password) : NULL;
}

struct dav_http *dav_context_http(struct dav_context *ctx, TALLOC_CTX *mem_ctx)
{
	return user_http(mem_ctx, ctx->username, ctx->home);
}

/* The kinds this configuration offers (calendar and tasks only with dav_calendar_url), in *n. */
static const enum dav_kind *offered_kinds(size_t *n)
{
	static const enum dav_kind kinds[] = { DAV_KIND_CONTACTS, DAV_KIND_CALENDAR, DAV_KIND_TASKS };

	*n = dav_backend_settings()->cal_template ? 3 : 1;
	return kinds;
}

/* personal as the main Contacts folder, and the personal calendar as the main Calendar folder; the other books
   and calendars are their subfolders (open_table, open_folder).
   No password or SOGo unreachable: an error, so provisioning keeps the folders it knows. */
static enum mapistore_error dav_list_contexts(const char *username, struct indexing_context *ictx,
					      TALLOC_CTX *mem_ctx, struct mapistore_contexts_list **listp)
{
	struct mapistore_contexts_list	*list = NULL, *e;
	struct dav_book			*books;
	struct dav_http			*h;
	TALLOC_CTX			*tmp;
	enum mapistore_error		ret = MAPISTORE_SUCCESS;
	const enum dav_kind		*kinds;
	size_t				nkinds, k, n, i;

	*listp = NULL;
	if (!dav_backend_settings()) {
		return MAPISTORE_SUCCESS;
	}
	tmp = talloc_new(NULL);
	if (!tmp || !username) {
		talloc_free(tmp);
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	kinds = offered_kinds(&nkinds);
	for (k = 0; ret == MAPISTORE_SUCCESS && k < nkinds; k++) {
		bool kept = false;

		h = user_http(tmp, username, home_url(tmp, username, kinds[k]));
		ret = h ? dav_list_books(h, tmp, kinds[k], &books, &n) : MAPISTORE_ERR_CONN_REFUSED;
		if (ret != MAPISTORE_SUCCESS && kinds[k] == DAV_KIND_CONTACTS) {
			OC_DEBUG(1, "DAV backend: address books of %s unavailable (%s); contacts folders kept\n", username,
				 h ? mapistore_errstr(ret) : "no password");
			ret = MAPISTORE_ERR_CONN_REFUSED;
			break;
		}
		if (ret != MAPISTORE_SUCCESS) {
			uint64_t	fid;
			bool		soft;

			/* a bad dav_calendar_url (or the calendars alone down) leaves the contacts alone; a Calendar folder
			   already bound to personal stays listed, or provisioning would delete it */
			OC_DEBUG(3, "DAV backend: calendars of %s unavailable (%s)\n", username, h ? mapistore_errstr(ret) : "no password");
			ret = MAPISTORE_SUCCESS;
			if (!ictx || !ictx->get_fmid ||
			    ictx->get_fmid(ictx, username, personal_uri(kinds[k]), false, &fid, &soft) != MAPISTORE_SUCCESS) continue;
			kept = true;
			n = 0;
		}
		for (i = 0; i < n && strcmp(books[i].segment, "personal") != 0; i++);
		if (!kept && i == n) continue;
		e = talloc_zero(mem_ctx, struct mapistore_contexts_list);
		if (!e || !(e->url = talloc_strdup(e, personal_uri(kinds[k]))) ||
		    /* Tasks gets no name: it shares personal's, and provisioning reuses a special folder by name, so
		       it would take the Calendar folder; the default Tasks name is used instead */
		    (!kept && kinds[k] != DAV_KIND_TASKS &&
		     !(e->name = talloc_strdup(e, books[i].displayname ? books[i].displayname : books[i].segment)))) {
			talloc_free(e);
			ret = MAPISTORE_ERR_NO_MEMORY;
			break;
		}
		e->role = kinds[k] == DAV_KIND_CALENDAR ? MAPISTORE_CALENDAR_ROLE : kinds[k] == DAV_KIND_TASKS ? MAPISTORE_TASKS_ROLE
			  : MAPISTORE_CONTACTS_ROLE;
		e->main_folder = true;
		DLIST_ADD_END(list, e, struct mapistore_contexts_list *);
	}
	talloc_free(tmp);
	if (ret != MAPISTORE_SUCCESS) {
		while ((e = list)) {
			DLIST_REMOVE(list, e);
			talloc_free(e);
		}
		return ret;
	}
	*listp = list;
	return MAPISTORE_SUCCESS;
}

/* The ID of uri, allocated and recorded on first sight (replica ID 1, as the IMAP backend). */
static enum mapistore_error fmid_for_uri(struct dav_context *ctx, const char *uri, uint64_t *fmid)
{
	struct indexing_context	*ictx = ctx->ictx;
	enum mapistore_error	ret;
	bool			soft_deleted = false;
	uint64_t		raw;

	if (ictx->get_fmid(ictx, ctx->username, uri, false, fmid, &soft_deleted) == MAPISTORE_SUCCESS) {
		return MAPISTORE_SUCCESS;
	}
	ret = ictx->allocate_fmid(ictx, ctx->username, &raw);
	if (ret != MAPISTORE_SUCCESS) {
		return ret;
	}
	*fmid = (exchange_globcnt(raw) << 16) | 0x0001;
	return ictx->add_fmid(ictx, ctx->username, *fmid, uri);
}

/* Change numbers share the indexing ID counter, as the IMAP backend's (see id_counter_cn there). */
static enum mapistore_error cn_source(void *p, uint64_t *cn)
{
	struct dav_context	*ctx = p;
	uint64_t		raw;
	enum mapistore_error	ret = ctx->ictx->allocate_fmid(ctx->ictx, ctx->username, &raw);

	if (ret == MAPISTORE_SUCCESS) {
		*cn = (exchange_globcnt(raw) << 16) | 0x0001;
	}
	return ret;
}

void *dav_change_value(TALLOC_CTX *mem_ctx, struct dav_context *ctx, const char *uri, const char *state,
		       enum MAPITAGS tag)
{
	uint64_t	cn;
	time_t		when;

	if (!uri || !state || mapistore_change_number(ctx->username, uri, state, cn_source, ctx, ctx->ictx, &cn, &when) != MAPISTORE_SUCCESS) {
		return NULL;
	}
	return mapistore_change_value(mem_ctx, ctx->username, uri, &ctx->replica_guid, cn, when, tag);
}

/* The book named segment in ctx (user, home and indexing set): its URI, server path and root folder. */
static enum mapistore_error context_book(struct dav_context *ctx, const char *segment)
{
	const char *path = strchr(strstr(ctx->home, "://") ? strstr(ctx->home, "://") + 3 : ctx->home, '/');

	ctx->uri = talloc_asprintf(ctx, "%s%s/", kind_uri(ctx->kind), segment);
	ctx->book_href = talloc_asprintf(ctx, "%s%s%s/", path ? path : "/", path && path[strlen(path) - 1] == '/' ? "" : "/",
					 escape_segment(ctx, segment, true));
	ctx->book_norm = ctx->book_href ? dav_href_norm(ctx, ctx->book_href) : NULL;
	ctx->root = talloc_zero(ctx, struct dav_folder);
	if (!ctx->uri || !ctx->book_norm || !ctx->root) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	ctx->root->type = DAV_OBJ_FOLDER;
	ctx->root->ctx = ctx;
	return fmid_for_uri(ctx, ctx->uri, &ctx->root->fid) == MAPISTORE_SUCCESS ? MAPISTORE_SUCCESS : MAPISTORE_ERR_DATABASE_OPS;
}

static bool is_personal(const struct dav_context *ctx);

/* Another book of the same user and session, as its root folder. Through personal (kept) the book's context is
   personal's, reused by later opens; mem_ctx holds a reference, so the folder outlives personal if need be. */
static struct dav_folder *book_folder(TALLOC_CTX *mem_ctx, struct dav_context *like, const char *segment, bool kept)
{
	struct dav_context	*ctx, **grown;
	char			*uri = talloc_asprintf(mem_ctx, "%s%s/", kind_uri(like->kind), segment);
	size_t			i;

	kept = kept && is_personal(like);
	for (i = 0; uri && kept && i < like->nchildren && strcmp(like->children[i]->uri, uri) != 0; i++);
	talloc_free(uri);
	if (kept && i < like->nchildren) {
		return talloc_reference(mem_ctx, like->children[i]) ? like->children[i]->root : NULL;
	}
	ctx = talloc_zero(kept ? (TALLOC_CTX *) like : mem_ctx, struct dav_context);
	if (!ctx) return NULL;
	ctx->kind = like->kind;
	ctx->username = talloc_strdup(ctx, like->username);
	ctx->ictx = like->ictx;
	ctx->replica_guid = like->replica_guid;
	ctx->mailbox_guid = like->mailbox_guid;
	ctx->tags = like->tags;
	ctx->cal_tags = like->cal_tags;
	ctx->fp = like->fp;
	ctx->home = talloc_strdup(ctx, like->home);
	if (!ctx->username || !ctx->home || context_book(ctx, segment) != MAPISTORE_SUCCESS) {
		talloc_free(ctx);
		return NULL;
	}
	if (kept) {
		grown = talloc_realloc(like, like->children, struct dav_context *, like->nchildren + 1);
		if (!grown || !talloc_reference(mem_ctx, ctx)) {
			if (grown) like->children = grown;
			talloc_free(ctx);
			return NULL;
		}
		like->children = grown;
		like->children[like->nchildren++] = ctx;
	}
	return ctx->root;
}

/* The context's user is the session's own: a URI only chooses one of that user's books or calendars. */
static enum mapistore_error dav_create_context(TALLOC_CTX *mem_ctx, struct mapistore_connection_info *conn_info,
					       struct indexing_context *ictx, const char *uri, void **backend_object)
{
	struct dav_context	*ctx;
	const char		*seg;
	char			*name;
	size_t			len;
	enum dav_kind		kind;
	enum mapistore_error	ret;

	*backend_object = NULL;
	if (!dav_backend_settings()) {
		return MAPISTORE_ERR_NOT_AVAILABLE;
	}
	if (!conn_info || !conn_info->username || !ictx || !uri) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (!conn_info->mstore_ctx || !conn_info->mstore_ctx->nprops_ctx) {
		return MAPISTORE_ERR_NOT_INITIALIZED;
	}
	ctx = talloc_zero(mem_ctx, struct dav_context);
	if (!ctx) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	/* mapistore_add_context hands over the URI without its "dav://" namespace. */
	if (strncmp(uri, DAV_NAMESPACE, strlen(DAV_NAMESPACE)) != 0) {
		uri = talloc_asprintf(ctx, DAV_NAMESPACE "%s", uri);
	}
	kind = !uri ? DAV_KIND_CONTACTS : strncmp(uri, DAV_CALENDAR_URI, strlen(DAV_CALENDAR_URI)) == 0 ? DAV_KIND_CALENDAR
	       : strncmp(uri, DAV_TASKS_URI, strlen(DAV_TASKS_URI)) == 0 ? DAV_KIND_TASKS : DAV_KIND_CONTACTS;
	if (dav_kind_ical(kind) && !dav_backend_settings()->cal_template) {
		talloc_free(ctx);
		return MAPISTORE_ERR_NOT_AVAILABLE;
	}
	len = strlen(kind_uri(kind));
	if (!uri || strncmp(uri, kind_uri(kind), len) != 0 || strlen(uri + len) < 2 || uri[strlen(uri) - 1] != '/' ||
	    strchr(uri + len, '/') != uri + strlen(uri) - 1) {
		talloc_free(ctx);
		return MAPISTORE_ERR_INVALID_URI;
	}
	seg = uri + len;
	name = talloc_strndup(ctx, seg, strlen(seg) - 1);
	if (!name || !strcmp(name, ".") || !strcmp(name, "..")) {
		talloc_free(ctx);
		return MAPISTORE_ERR_INVALID_URI;
	}
	ctx->kind = kind;
	ctx->username = talloc_strdup(ctx, conn_info->username);
	ctx->ictx = ictx;
	ctx->replica_guid = conn_info->replica_guid;
	if (conn_info->oc_ctx) {
		uint16_t repl_id;

		openchangedb_get_MailboxReplica(conn_info->oc_ctx, ctx->username, &repl_id, &ctx->replica_guid);
		openchangedb_get_MailboxGuid(conn_info->oc_ctx, ctx->username, &ctx->mailbox_guid);
	}
	if (dav_named_tags_resolve(conn_info->mstore_ctx->nprops_ctx, &ctx->tags) != MAPISTORE_SUCCESS ||
	    (dav_kind_ical(kind) && dav_cal_tags_resolve(conn_info->mstore_ctx->nprops_ctx, &ctx->cal_tags) != MAPISTORE_SUCCESS)) {
		talloc_free(ctx);
		return MAPISTORE_ERR_NOT_INITIALIZED;
	}
	if (!fpstore) {
		/* ictx->url holds the user name, not the database URL: read the configured indexing backend. */
		struct loadparm_context *lp = mapistore_backend_lp_ctx();

		fpstore = dav_fpstore_open(NULL, lp ? lpcfg_parm_string(lp, NULL, "mapistore", "indexing_backend") : NULL);
	}
	ctx->fp = fpstore;
	ctx->home = home_url(ctx, ctx->username, kind);
	if (!ctx->username || !ctx->home) {
		talloc_free(ctx);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	ret = context_book(ctx, name);
	if (ret != MAPISTORE_SUCCESS) {
		talloc_free(ctx);
		return ret;
	}
	/* Opened on its own (by ID from the store), another book or calendar still sits under personal: flat on
	   the server, so its URI does not say so. */
	if (!is_personal(ctx) && fmid_for_uri(ctx, personal_uri(kind), &ctx->root->parent_fid) != MAPISTORE_SUCCESS) {
		ctx->root->parent_fid = 0;
	}
	*backend_object = ctx->root;
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error get_path(void *object, TALLOC_CTX *mem_ctx, uint64_t fmid, char **path)
{
	struct dav_folder	*f = object;
	bool			soft_deleted;

	if (!f || f->type != DAV_OBJ_FOLDER) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	return f->ctx->ictx->get_uri(f->ctx->ictx, f->ctx->username, mem_ctx, fmid, path, &soft_deleted);
}

static enum mapistore_error get_root_folder(void *object, TALLOC_CTX *mem_ctx, uint64_t fid, void **folder)
{
	struct dav_folder *f = object;

	if (!f || f->type != DAV_OBJ_FOLDER) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	/* emsmdb knows the root by the ID it provisioned; the indexing may hold another for the URI. */
	if (fid) {
		f->ctx->root->fid = fid;
	}
	*folder = f->ctx->root;
	return MAPISTORE_SUCCESS;
}

char *dav_item_uri(TALLOC_CTX *mem_ctx, struct dav_context *ctx, const char *norm)
{
	return talloc_asprintf(mem_ctx, "%s%s", ctx->uri, strrchr(norm, '/') + 1);
}

struct dav_item *dav_item_by_mid(struct dav_context *ctx, uint64_t mid)
{
	size_t i;

	for (i = 0; i < ctx->nitems; i++) {
		if (ctx->items[i].mid == mid) return &ctx->items[i];
	}
	return NULL;
}

struct dav_item *dav_item_by_uid(struct dav_context *ctx, const char *uid)
{
	struct dav_icomp	*m;
	struct dav_line		*l;
	size_t			i;

	if (!uid || dav_context_fetch(ctx) != MAPISTORE_SUCCESS) return NULL;
	for (i = 0; i < ctx->nitems; i++) {
		m = ctx->items[i].ical ? dav_ical_master(ctx->items[i].ical) : NULL;
		if (m && (l = dav_icomp_find(m, "UID", 0)) && !strcmp(l->value, uid)) return &ctx->items[i];
	}
	return NULL;
}

/* An older MID whose href passed to a newer one (dav_item_put) keeps it, with this suffix, until Outlook deletes it:
   Outlook online writes its answer to someone else's meeting as a new item and still holds its copy meanwhile. */
#define DAV_ALIAS "#was"
#define DAV_GONE "#gone"

static bool uri_ends(const char *uri, const char *suffix)
{
	size_t n = uri ? strlen(uri) : 0;

	return n > strlen(suffix) && strcmp(uri + n - strlen(suffix), suffix) == 0;
}

static bool is_alias(const char *uri)
{
	return uri_ends(uri, DAV_ALIAS);
}

/* A MID no item has any more keeps its row as a tombstone, uri + DAV_GONE: no lookup by URI finds it, and
   indexed_gone reports it to every client that still has it (one away, or back after a restart). Deleting the
   row lost the deletion for them.
   shortcut: tombstones are kept for good (a row each); expire them if the index ever grows too large. */
static enum mapistore_error mid_bury(struct dav_context *ctx, uint64_t mid, const char *uri)
{
	char			*gone;
	enum mapistore_error	ret;

	if (!ctx->ictx->update_fmid) return ctx->ictx->del_fmid(ctx->ictx, ctx->username, mid, MAPISTORE_PERMANENT_DELETE);
	if (!(gone = talloc_asprintf(NULL, "%.*s%s", (int) (strlen(uri) - (is_alias(uri) ? strlen(DAV_ALIAS) : 0)), uri, DAV_GONE))) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	ret = ctx->ictx->update_fmid(ctx->ictx, ctx->username, mid, gone);
	talloc_free(gone);
	return ret;
}

/* The older MIDs uri still keeps leave it (each was reported deleted when it became an alias). */
static void aliases_drop(struct dav_context *ctx, const char *uri)
{
	char		*a = uri ? talloc_asprintf(NULL, "%s%s", uri, DAV_ALIAS) : NULL;
	uint64_t	mid;
	bool		soft;
	int		n;

	/* bounded: a row the update misses must not loop */
	for (n = 0; a && n < 64 && ctx->ictx->get_fmid(ctx->ictx, ctx->username, a, false, &mid, &soft) == MAPISTORE_SUCCESS &&
		    mid_bury(ctx, mid, a) == MAPISTORE_SUCCESS; n++);
	talloc_free(a);
}

/* The item an older MID still names (see DAV_ALIAS), or NULL. */
struct dav_item *dav_item_by_alias(struct dav_context *ctx, uint64_t mid)
{
	struct dav_item	*found = NULL;
	char		*uri = NULL, *u;
	bool		soft;
	size_t		i;

	if (ctx->ictx->get_uri(ctx->ictx, ctx->username, NULL, mid, &uri, &soft) != MAPISTORE_SUCCESS || !is_alias(uri)) {
		talloc_free(uri);
		return NULL;
	}
	uri[strlen(uri) - strlen(DAV_ALIAS)] = '\0';
	for (i = 0; i < ctx->nitems && !found; i++) {
		u = dav_item_uri(NULL, ctx, ctx->items[i].norm);
		if (u && strcmp(u, uri) == 0) found = &ctx->items[i];
		talloc_free(u);
	}
	talloc_free(uri);
	return found;
}

static bool deleted_add(struct dav_context *ctx, uint64_t mid)
{
	size_t i;

	for (i = 0; i < ctx->ndeleted && ctx->deleted[i] != mid; i++);
	if (i < ctx->ndeleted) return true;
	ctx->deleted = talloc_realloc(ctx, ctx->deleted, uint64_t, ctx->ndeleted + 1);
	if (!ctx->deleted) {
		ctx->ndeleted = 0;
		return false;
	}
	ctx->deleted[ctx->ndeleted++] = mid;
	ctx->deletions++;
	return true;
}

/* A card that comes back (same href) is no longer deleted. */
static void deleted_remove(struct dav_context *ctx, uint64_t mid)
{
	size_t i;

	for (i = 0; i < ctx->ndeleted; i++) {
		if (ctx->deleted[i] == mid) {
			ctx->deleted[i] = ctx->deleted[--ctx->ndeleted];
			return;
		}
	}
}

/* Open messages keep their reference to the card or event. */
static void item_drop_card(struct dav_context *ctx, struct dav_item *it)
{
	if (it->card) {
		talloc_unlink(ctx, it->card);
		it->card = NULL;
	}
	if (it->ical) {
		talloc_unlink(ctx, it->ical);
		it->ical = NULL;
	}
}

static void item_free(struct dav_context *ctx, size_t i)
{
	struct dav_item *it = &ctx->items[i];

	item_drop_card(ctx, it);
	talloc_free(it->href);
	talloc_free(it->norm);
	talloc_free(it->etag);
	memmove(it, it + 1, (ctx->nitems - i - 1) * sizeof *it);
	ctx->nitems--;
}

static bool item_remove(struct dav_context *ctx, size_t i)
{
	bool ok = deleted_add(ctx, ctx->items[i].mid);
	char *uri = dav_item_uri(NULL, ctx, ctx->items[i].norm);

	aliases_drop(ctx, uri);
	talloc_free(uri);

	item_free(ctx, i);
	return ok;
}

static struct dav_item *item_find(struct dav_context *ctx, const char *norm, size_t *index)
{
	size_t i;

	for (i = 0; i < ctx->nitems; i++) {
		if (strcmp(ctx->items[i].norm, norm) == 0) {
			if (index) *index = i;
			return &ctx->items[i];
		}
	}
	return NULL;
}

static enum mapistore_error item_upsert(struct dav_context *ctx, const char *href, const char *norm, const char *etag)
{
	struct dav_item		*it = item_find(ctx, norm, NULL), *items;
	char			*uri;
	uint64_t		mid;
	enum mapistore_error	ret;

	if (it) {
		if (strcmp(it->etag, etag) != 0) {
			talloc_free(it->etag);
			if (!(it->etag = talloc_strdup(ctx, etag))) return MAPISTORE_ERR_NO_MEMORY;
			item_drop_card(ctx, it);
		}
		it->listed = true;
		return MAPISTORE_SUCCESS;
	}
	/* Identity is the href, through the indexing: a relisting never mints a second MID. */
	uri = dav_item_uri(ctx, ctx, norm);
	ret = uri ? fmid_for_uri(ctx, uri, &mid) : MAPISTORE_ERR_NO_MEMORY;
	talloc_free(uri);
	if (ret != MAPISTORE_SUCCESS) return ret;
	items = talloc_realloc(ctx, ctx->items, struct dav_item, ctx->nitems + 1);
	if (!items) return MAPISTORE_ERR_NO_MEMORY;
	ctx->items = items;
	it = &items[ctx->nitems];
	memset(it, 0, sizeof *it);
	it->href = talloc_strdup(ctx, href);
	it->norm = talloc_strdup(ctx, norm);
	it->etag = talloc_strdup(ctx, etag);
	it->mid = mid;
	it->listed = true;
	if (!it->href || !it->norm || !it->etag) return MAPISTORE_ERR_NO_MEMORY;
	ctx->nitems++;
	deleted_remove(ctx, mid);
	return MAPISTORE_SUCCESS;
}

/* After a full listing: the cards Outlook was given (they have fingerprints) that are gone. */
static enum mapistore_error prune_gone(struct dav_context *ctx, TALLOC_CTX *tmp)
{
	char			**live = talloc_array(tmp, char *, ctx->nitems + ctx->nothers + 1), **gone, *uri;
	size_t			ngone, i;
	uint64_t		mid;
	bool			soft_deleted;
	enum mapistore_error	ret;

	if (!live) return MAPISTORE_ERR_NO_MEMORY;
	for (i = 0; i < ctx->nitems; i++) live[i] = ctx->items[i].norm;
	/* the other kind's objects live in the same collection: their fingerprints are not this context's to prune */
	for (i = 0; i < ctx->nothers; i++) live[ctx->nitems + i] = ctx->others[i].norm;
	ret = dav_fp_prune(ctx->fp, ctx->username, ctx->book_norm, live, ctx->nitems + ctx->nothers, tmp, &gone, &ngone);
	if (ret != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "DAV backend: fingerprint prune failed (%s)\n", mapistore_errstr(ret));
		return MAPISTORE_SUCCESS;
	}
	for (i = 0; i < ngone; i++) {
		uri = dav_item_uri(tmp, ctx, gone[i]);
		aliases_drop(ctx, uri);
		if (uri && ctx->ictx->get_fmid(ctx->ictx, ctx->username, uri, false, &mid, &soft_deleted) == MAPISTORE_SUCCESS &&
		    !deleted_add(ctx, mid)) {
			return MAPISTORE_ERR_NO_MEMORY;
		}
	}
	return MAPISTORE_SUCCESS;
}

static struct dav_other *other_find(struct dav_context *ctx, const char *norm, size_t *index)
{
	size_t i;

	for (i = 0; i < ctx->nothers; i++) {
		if (strcmp(ctx->others[i].norm, norm) == 0) {
			if (index) *index = i;
			return &ctx->others[i];
		}
	}
	return NULL;
}

static void other_remove(struct dav_context *ctx, size_t i)
{
	talloc_free(ctx->others[i].norm);
	talloc_free(ctx->others[i].etag);
	memmove(&ctx->others[i], &ctx->others[i + 1], (ctx->nothers - i - 1) * sizeof *ctx->others);
	ctx->nothers--;
}

static bool other_set(struct dav_context *ctx, const char *norm, const char *etag)
{
	struct dav_other *o = other_find(ctx, norm, NULL), *grown;

	if (!o) {
		if (!(grown = talloc_realloc(ctx, ctx->others, struct dav_other, ctx->nothers + 1))) return false;
		ctx->others = grown;
		o = &grown[ctx->nothers++];
		memset(o, 0, sizeof *o);
		if (!(o->norm = talloc_strdup(ctx, norm))) {
			ctx->nothers--;
			return false;
		}
	}
	talloc_free(o->etag);
	o->listed = true;
	return (o->etag = talloc_strdup(ctx, etag)) != NULL;
}

/* A calendar's objects are events and tasks: bodies of what is new or changed, parsed (NULL: not read, or not iCalendar),
   so each goes to its own kind before it gets a MID. */
static enum mapistore_error ical_bodies(struct dav_context *ctx, struct dav_http *h, TALLOC_CTX *tmp,
					const struct dav_change *ch, size_t n, struct dav_ical ***out)
{
	struct dav_item		*it;
	struct dav_other	*o;
	char			**hrefs, **bodies, **etags;
	size_t			*idx, i, k, j;
	enum mapistore_error	ret = MAPISTORE_SUCCESS;

	*out = talloc_zero_array(tmp, struct dav_ical *, n ? n : 1);
	hrefs = talloc_array(tmp, char *, DAV_MULTIGET_BATCH);
	idx = talloc_array(tmp, size_t, DAV_MULTIGET_BATCH);
	if (!*out || !hrefs || !idx) return MAPISTORE_ERR_NO_MEMORY;
	for (i = 0; ret == MAPISTORE_SUCCESS && i < n;) {
		for (k = 0; i < n && k < DAV_MULTIGET_BATCH; i++) {
			char *norm = ch[i].etag ? dav_href_norm(tmp, ch[i].href) : NULL;

			if (!norm) continue;
			if ((it = item_find(ctx, norm, NULL)) && !strcmp(it->etag, ch[i].etag)) continue;
			if ((o = other_find(ctx, norm, NULL)) && !strcmp(o->etag, ch[i].etag)) continue;
			idx[k] = i;
			hrefs[k++] = ch[i].href;
		}
		if (!k) break;
		ret = dav_multiget(h, tmp, ctx->kind, ctx->book_href, hrefs, k, &bodies, &etags);
		for (j = 0; ret == MAPISTORE_SUCCESS && j < k; j++) {
			if (bodies[j] && (!etags[j] || !strcmp(etags[j], ch[idx[j]].etag))) {
				(*out)[idx[j]] = dav_ical_parse(tmp, bodies[j], strlen(bodies[j]));
			}
		}
	}
	return ret;
}

/* Any result is an upsert by href (SOGo answers an unknown token with everything plus tombstones);
   a full listing also removes what it does not list. A calendar's object of the other kind (a task in the
   calendar, an event among the tasks) is only remembered, so it is not read again until it changes. */
enum mapistore_error dav_context_sync(struct dav_context *ctx)
{
	TALLOC_CTX		*tmp;
	struct dav_http		*h;
	struct dav_change	*ch;
	struct dav_ical		**ic = NULL;
	struct dav_item		*it;
	size_t			n, i, k;
	char			*token, *norm;
	bool			full, mine, unread = false;
	enum mapistore_error	ret;

	if (fresh(ctx->synced_at, ctx->synced_gen)) return MAPISTORE_SUCCESS;
	if (!(tmp = talloc_new(NULL))) return MAPISTORE_ERR_NO_MEMORY;
	h = dav_context_http(ctx, tmp);
	ret = h ? dav_sync(h, tmp, ctx->book_href, ctx->token, &ch, &n, &token, &full) : MAPISTORE_ERR_CONN_REFUSED;
	if (ret == MAPISTORE_SUCCESS && dav_kind_ical(ctx->kind)) ret = ical_bodies(ctx, h, tmp, ch, n, &ic);
	if (ret != MAPISTORE_SUCCESS) {
		talloc_free(tmp);
		return ret;
	}
	for (i = 0; full && i < ctx->nitems; i++) ctx->items[i].listed = false;
	for (i = 0; full && i < ctx->nothers; i++) ctx->others[i].listed = false;
	for (i = 0; ret == MAPISTORE_SUCCESS && i < n; i++) {
		if (!(norm = dav_href_norm(tmp, ch[i].href))) continue;
		if (!ch[i].etag) {
			if (item_find(ctx, norm, &k) && !item_remove(ctx, k)) ret = MAPISTORE_ERR_NO_MEMORY;
			if (other_find(ctx, norm, &k)) other_remove(ctx, k);
			continue;
		}
		if (ic && ic[i]) {
			mine = dav_ical_is_task(ic[i]) == (ctx->kind == DAV_KIND_TASKS);
			if (!mine) {
				/* an event that became a task (or back) leaves this kind */
				if (item_find(ctx, norm, &k) && !item_remove(ctx, k)) ret = MAPISTORE_ERR_NO_MEMORY;
				else if (!other_set(ctx, norm, ch[i].etag)) ret = MAPISTORE_ERR_NO_MEMORY;
				continue;
			}
			if (other_find(ctx, norm, &k)) other_remove(ctx, k);
		} else if (ic && other_find(ctx, norm, &k)) {
			/* unchanged, of the other kind */
			ctx->others[k].listed = true;
			continue;
		} else if (ic && !item_find(ctx, norm, NULL)) {
			/* new and not read (changed again meanwhile): not taken until its kind is known; the token stays */
			unread = true;
			continue;
		}
		ret = item_upsert(ctx, ch[i].href, norm, ch[i].etag);
		/* the body just read is the version its ETag names */
		if (ret == MAPISTORE_SUCCESS && ic && ic[i] && (it = item_find(ctx, norm, NULL)) && !it->ical) {
			it->ical = talloc_steal(ctx, ic[i]);
		}
	}
	for (i = ctx->nitems; full && ret == MAPISTORE_SUCCESS && i > 0; i--) {
		if (!ctx->items[i - 1].listed && !item_remove(ctx, i - 1)) ret = MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = ctx->nothers; full && i > 0; i--) {
		if (!ctx->others[i - 1].listed) other_remove(ctx, i - 1);
	}
	if (full && ret == MAPISTORE_SUCCESS) {
		ret = prune_gone(ctx, tmp);
	}
	if (ret == MAPISTORE_SUCCESS) {
		if (!unread) {
			talloc_free(ctx->token);
			ctx->token = token ? talloc_strdup(ctx, token) : NULL;
		}
		ctx->synced_at = time(NULL);
		ctx->synced_gen = generation;
	}
	talloc_free(tmp);
	return ret;
}

enum mapistore_error dav_context_resync(struct dav_context *ctx)
{
	ctx->synced_at = 0;
	return dav_context_sync(ctx);
}

/* The user's books as ctx last listed them (within the sync window), or listed now. */
static enum mapistore_error context_books(struct dav_context *ctx, struct dav_book **books, size_t *n)
{
	struct dav_http		*h;
	struct dav_book		*list;
	size_t			nb;
	enum mapistore_error	ret;

	if (!fresh(ctx->books_at, ctx->books_gen)) {
		h = dav_context_http(ctx, NULL);
		ret = h ? dav_list_books(h, ctx, ctx->kind, &list, &nb) : MAPISTORE_ERR_CONN_REFUSED;
		talloc_free(h);
		if (ret != MAPISTORE_SUCCESS) return ret;
		talloc_free(ctx->books);
		ctx->books = list;
		ctx->nbooks = nb;
		ctx->books_at = time(NULL);
		ctx->books_gen = generation;
	}
	*books = ctx->books;
	*n = ctx->nbooks;
	return MAPISTORE_SUCCESS;
}

enum mapistore_error dav_context_fetch(struct dav_context *ctx)
{
	TALLOC_CTX		*tmp = talloc_new(NULL);
	struct dav_http		*h;
	char			**hrefs, **bodies, **etags;
	size_t			*idx, i, k;
	enum mapistore_error	ret = MAPISTORE_SUCCESS;

	hrefs = tmp ? talloc_array(tmp, char *, DAV_MULTIGET_BATCH) : NULL;
	idx = tmp ? talloc_array(tmp, size_t, DAV_MULTIGET_BATCH) : NULL;
	h = hrefs && idx ? dav_context_http(ctx, tmp) : NULL;
	if (!h) {
		talloc_free(tmp);
		return hrefs && idx ? MAPISTORE_ERR_CONN_REFUSED : MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = 0; ret == MAPISTORE_SUCCESS && i < ctx->nitems;) {
		for (k = 0; i < ctx->nitems && k < DAV_MULTIGET_BATCH; i++) {
			if (ctx->items[i].card || ctx->items[i].ical) continue;
			idx[k] = i;
			hrefs[k++] = ctx->items[i].href;
		}
		if (!k) break;
		ret = dav_multiget(h, tmp, ctx->kind, ctx->book_href, hrefs, k, &bodies, &etags);
		for (; ret == MAPISTORE_SUCCESS && k > 0; k--) {
			struct dav_item *it = &ctx->items[idx[k - 1]];
			const char	*b = bodies[k - 1];

			if (!b || !(dav_kind_ical(ctx->kind) ? (void *) (it->ical = dav_ical_parse(ctx, b, strlen(b)))
								   : (void *) (it->card = dav_card_parse(ctx, b, strlen(b))))) continue;
			/* the body shown is the version its ETag names */
			if (etags[k - 1] && strcmp(etags[k - 1], it->etag) != 0) {
				talloc_free(it->etag);
				if (!(it->etag = talloc_strdup(ctx, etags[k - 1]))) ret = MAPISTORE_ERR_NO_MEMORY;
			}
		}
	}
	talloc_free(tmp);
	return ret;
}

time_t dav_etag_time(struct dav_context *ctx, const char *norm, const char *etag)
{
	char		*uri = dav_item_uri(NULL, ctx, norm);
	uint64_t	cn;
	time_t		when;

	if (!uri || !etag || mapistore_change_number(ctx->username, uri, etag, cn_source, ctx, ctx->ictx, &cn, &when) != MAPISTORE_SUCCESS) {
		when = time(NULL);
	}
	talloc_free(uri);
	return when;
}

enum mapistore_error dav_item_put(struct dav_context *ctx, uint64_t mid, const char *href, const char *etag, struct dav_card *card,
				  struct dav_ical *ical)
{
	struct indexing_context	*ictx = ctx->ictx;
	TALLOC_CTX		*tmp = talloc_new(NULL);
	char			*norm = tmp ? dav_href_norm(tmp, href) : NULL, *uri = norm ? dav_item_uri(tmp, ctx, norm) : NULL, *old;
	struct dav_item		*it;
	enum mapistore_error	ret;
	bool			soft, have, alias;
	size_t			i;

	if (!uri) {
		talloc_free(tmp);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	/* a card recreated at a new href: the old one leaves the list without being reported deleted */
	for (i = ctx->nitems; i > 0; i--) {
		if (ctx->items[i - 1].mid == mid && strcmp(ctx->items[i - 1].norm, norm) != 0) item_free(ctx, i - 1);
	}
	have = ictx->get_uri(ictx, ctx->username, tmp, mid, &old, &soft) == MAPISTORE_SUCCESS;
	alias = have && is_alias(old);
	/* an href another MID holds passes to this one (Outlook online writes its answer to a meeting as a new item
	   before deleting its copy); the older MID stays an alias of it (DAV_ALIAS), so Outlook can still open its
	   copy, and its delete then removes nothing. A save through that alias leaves the href with the newer MID. */
	if (!alias && (it = item_find(ctx, norm, NULL)) && it->mid != mid) {
		aliases_drop(ctx, uri);	/* only the newest older MID stays openable */
		if (ictx->update_fmid(ictx, ctx->username, it->mid, talloc_asprintf(tmp, "%s%s", uri, DAV_ALIAS)) != MAPISTORE_SUCCESS ||
		    !deleted_add(ctx, it->mid)) {
			talloc_free(tmp);
			return MAPISTORE_ERR_DATABASE_OPS;
		}
		it->mid = mid;
	}
	if (alias) {
		ret = MAPISTORE_SUCCESS;
	} else if (!have) {
		ret = ictx->add_fmid(ictx, ctx->username, mid, uri);
	} else {
		ret = strcmp(old, uri) == 0 ? MAPISTORE_SUCCESS : ictx->update_fmid(ictx, ctx->username, mid, uri);
	}
	if (ret == MAPISTORE_SUCCESS) ret = item_upsert(ctx, href, norm, etag);
	if (ret == MAPISTORE_SUCCESS && (it = item_find(ctx, norm, NULL))) {
		item_drop_card(ctx, it);
		it->card = talloc_steal(ctx, card);
		it->ical = talloc_steal(ctx, ical);
		if (!alias) deleted_remove(ctx, mid);
	}
	talloc_free(tmp);
	return ret;
}

static enum mapistore_error cn_given(void *p, uint64_t *cn)
{
	*cn = *(uint64_t *) p;
	return MAPISTORE_SUCCESS;
}

void dav_change_record(struct dav_context *ctx, const char *uri, const char *etag, const struct Binary_r *ck,
		       const struct Binary_r *pcl, bool merged, uint64_t *held)
{
	TALLOC_CTX		*tmp;
	enum mapistore_error	ret;
	uint64_t		cn, own = 0;
	time_t			when;

	*held = 0;
	if (!uri || !etag || !(tmp = talloc_new(NULL))) {
		return;
	}
	if (!ck || !pcl) {
		/* a save of an opened message carries no keys: Outlook's write is a change of its own, so a merge
		   that adds to it is a later change Outlook still has to download */
		if (cn_source(ctx, &own) != MAPISTORE_SUCCESS) {
			talloc_free(tmp);
			return;
		}
		ck = mapistore_change_value(tmp, ctx->username, uri, &ctx->replica_guid, own, 0, PidTagChangeKey);
		pcl = mapistore_change_value(tmp, ctx->username, uri, &ctx->replica_guid, own, 0, PidTagPredecessorChangeList);
		if (!ck || !pcl) {
			talloc_free(tmp);
			return;
		}
		if (merged) *held = own;
	}
	if (!merged) {
		ret = mapistore_change_record_client(ctx->username, uri, cn_source, ctx, ck, pcl);
	} else if ((ret = cn_source(ctx, &cn)) == MAPISTORE_SUCCESS) {
		/* a server change that follows Outlook's: Outlook takes it without a conflict */
		ret = mapistore_change_record_client(ctx->username, uri, cn_given, &cn,
			mapistore_change_value(tmp, ctx->username, uri, &ctx->replica_guid, cn, 0, PidTagChangeKey),
			mapistore_pcl_with(tmp, pcl, mapistore_change_value(tmp, ctx->username, uri, &ctx->replica_guid, cn, 0,
								  PidTagPredecessorChangeList)));
	}
	/* the version just stored is that change */
	if (ret != MAPISTORE_SUCCESS ||
	    mapistore_change_number(ctx->username, uri, etag, cn_source, ctx, ctx->ictx, &cn, &when) != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "DAV backend: change keys of %s not kept\n", uri);
	}
	talloc_free(tmp);
}

static char *book_displayname(struct dav_context *);

static bool is_personal(const struct dav_context *ctx)
{
	return strcmp(ctx->uri, personal_uri(ctx->kind)) == 0;
}

static const char *row_string(struct SRow *row, enum MAPITAGS unicode_tag, enum MAPITAGS string8_tag)
{
	uint32_t i;

	for (i = 0; row && i < row->cValues; i++) {
		if ((enum MAPITAGS) row->lpProps[i].ulPropTag == unicode_tag) return row->lpProps[i].value.lpszW;
		if ((enum MAPITAGS) row->lpProps[i].ulPropTag == string8_tag) return row->lpProps[i].value.lpszA;
	}
	return NULL;
}

/* The user's other books (calendars), as subfolders of personal (books are flat: none below another book). Their IDs
   come from the indexing of their URIs, so they stay the same across sessions. */
static enum mapistore_error child_books(TALLOC_CTX *mem_ctx, struct dav_folder *p, struct dav_folder ***out, uint32_t *n)
{
	struct dav_book		*books;
	struct dav_folder	*f, **list;
	TALLOC_CTX		*tmp;
	enum mapistore_error	ret;
	size_t			nb, i;
	char			*norm;

	*out = NULL;
	*n = 0;
	if (!is_personal(p->ctx)) return MAPISTORE_SUCCESS;
	tmp = talloc_new(NULL);
	ret = !tmp ? MAPISTORE_ERR_NO_MEMORY : context_books(p->ctx, &books, &nb);
	list = ret == MAPISTORE_SUCCESS ? talloc_array(mem_ctx, struct dav_folder *, nb + 1) : NULL;
	if (ret == MAPISTORE_SUCCESS && !list) ret = MAPISTORE_ERR_NO_MEMORY;
	for (i = 0; ret == MAPISTORE_SUCCESS && i < nb; i++) {
		norm = dav_href_norm(tmp, books[i].href);
		if (!norm || strcmp(norm, p->ctx->book_norm) == 0) continue;
		if (!(f = book_folder(list, p->ctx, books[i].segment, true))) {
			ret = MAPISTORE_ERR_NO_MEMORY;
			break;
		}
		talloc_free(f->ctx->displayname);
		if (!(f->ctx->displayname = talloc_strdup(f->ctx, books[i].displayname ? books[i].displayname : books[i].segment))) {
			ret = MAPISTORE_ERR_NO_MEMORY;
			break;
		}
		f->parent_fid = p->fid;
		list[(*n)++] = f;
	}
	talloc_free(tmp);
	if (ret != MAPISTORE_SUCCESS) {
		talloc_free(list);
		*n = 0;
		return ret;
	}
	*out = list;
	return MAPISTORE_SUCCESS;
}

/* The other books open through personal. */
static enum mapistore_error open_folder(void *parent, TALLOC_CTX *mem_ctx, uint64_t fid, void **child)
{
	struct dav_folder	*p = parent, *f;
	const char		*prefix;
	size_t			len;
	char			*uri, *seg;
	bool			soft;

	if (!p || p->type != DAV_OBJ_FOLDER || !child) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	prefix = kind_uri(p->ctx->kind);
	len = strlen(prefix);
	if (!is_personal(p->ctx) || p->ctx->ictx->get_uri(p->ctx->ictx, p->ctx->username, mem_ctx, fid, &uri, &soft) != MAPISTORE_SUCCESS ||
	    strncmp(uri, prefix, len) != 0 || strlen(uri + len) < 2 || strchr(uri + len, '/') != uri + strlen(uri) - 1 ||
	    strcmp(uri, p->ctx->uri) == 0) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	seg = talloc_strndup(mem_ctx, uri + len, strlen(uri + len) - 1);
	f = seg ? book_folder(mem_ctx, p->ctx, seg, true) : NULL;
	if (!f) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	f->parent_fid = p->fid;
	*child = f;
	return MAPISTORE_SUCCESS;
}

/* A folder Outlook creates under Contacts (Calendar) is a new address book (calendar); books are flat. */
static enum mapistore_error create_folder(void *parent, TALLOC_CTX *mem_ctx, uint64_t fid, struct SRow *row, void **childp)
{
	struct dav_folder	*p = parent, *f;
	struct indexing_context	*ictx;
	struct dav_http		*h;
	const char		*name, *klass;
	struct GUID		g = GUID_random();
	char			*seg, *uri;
	enum mapistore_error	ret;

	if (!p || p->type != DAV_OBJ_FOLDER || !childp || !fid) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	klass = row_string(row, PidTagContainerClass, PR_CONTAINER_CLASS);
	if (!is_personal(p->ctx) ||
	    (klass && strcmp(klass, kind_class(p->ctx->kind)) != 0)) {
		return MAPISTORE_ERR_DENIED;
	}
	name = row_string(row, PidTagDisplayName, PR_DISPLAY_NAME);
	if (!name || !*name) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	ictx = p->ctx->ictx;
	seg = GUID_string(mem_ctx, &g);
	uri = seg ? talloc_asprintf(mem_ctx, "%s%s/", kind_uri(p->ctx->kind), seg) : NULL;
	if (!uri) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	/* first, so the book's root takes the folder ID Outlook was given */
	ret = ictx->add_fmid(ictx, p->ctx->username, fid, uri);
	f = ret == MAPISTORE_SUCCESS ? book_folder(mem_ctx, p->ctx, seg, false) : NULL;
	h = f ? dav_context_http(f->ctx, mem_ctx) : NULL;
	ret = ret != MAPISTORE_SUCCESS ? ret : !f ? MAPISTORE_ERR_NO_MEMORY : !h ? MAPISTORE_ERR_CONN_REFUSED
	      : dav_mkcol_book(h, p->ctx->kind, f->ctx->book_href, name);
	talloc_free(h);
	if (ret != MAPISTORE_SUCCESS) {
		if (f && ictx->del_fmid) ictx->del_fmid(ictx, p->ctx->username, fid, MAPISTORE_PERMANENT_DELETE);
		if (f) talloc_free(f->ctx);
		return ret;
	}
	f->ctx->displayname = talloc_strdup(f->ctx, name);
	f->parent_fid = p->fid;
	generation++;
	*childp = f;
	return MAPISTORE_SUCCESS;
}

/* A new PidTagDisplayName renames the book; other folder properties are not kept. */
enum mapistore_error dav_folder_set_properties(struct dav_folder *f, struct SRow *row)
{
	const char		*name = row_string(row, PidTagDisplayName, PR_DISPLAY_NAME);
	struct dav_http		*h;
	enum mapistore_error	ret;

	if (!name || !*name || (book_displayname(f->ctx) && strcmp(name, f->ctx->displayname) == 0)) {
		return MAPISTORE_SUCCESS;
	}
	h = dav_context_http(f->ctx, NULL);
	ret = h ? dav_rename_book(h, f->ctx->book_href, name) : MAPISTORE_ERR_CONN_REFUSED;
	talloc_free(h);
	if (ret == MAPISTORE_SUCCESS) {
		talloc_free(f->ctx->displayname);
		f->ctx->displayname = talloc_strdup(f->ctx, name);
		generation++;
	}
	return ret;
}

/* personal is the user's default book: SOGo refuses to delete it, and so do we. */
static enum mapistore_error delete_folder(void *folder)
{
	struct dav_folder	*f = folder;
	struct dav_http		*h;
	enum mapistore_error	ret;

	if (!f || f->type != DAV_OBJ_FOLDER) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (is_personal(f->ctx)) {
		return MAPISTORE_ERR_DENIED;
	}
	h = dav_context_http(f->ctx, NULL);
	ret = h ? dav_delete_book(h, f->ctx->book_href) : MAPISTORE_ERR_CONN_REFUSED;
	talloc_free(h);
	generation++;
	return ret == MAPISTORE_ERR_NOT_FOUND ? MAPISTORE_SUCCESS : ret;
}

/* Outlook dropped mid, but the card changed elsewhere since: it stays, under a new ID. Outlook never shows
   again an ID it deleted, whatever its change number, so the card comes back as a new one: the old ID is
   reported deleted, and the version kept takes a change number Outlook has not seen.
   shortcut: another session open on the same book keeps the old ID until it ends; fine for one PC per user. */
static enum mapistore_error item_reissue(struct dav_context *ctx, TALLOC_CTX *tmp, const char *norm, uint64_t mid)
{
	struct indexing_context	*ictx = ctx->ictx;
	struct dav_item		*it;
	struct local_mark	*m;
	char			*uri = dav_item_uri(tmp, ctx, norm);
	uint64_t		nmid;
	enum mapistore_error	ret;

	if (!uri) return MAPISTORE_ERR_NO_MEMORY;
	ret = dav_context_resync(ctx);
	if (ret != MAPISTORE_SUCCESS) return ret;
	if (!(it = item_find(ctx, norm, NULL))) return MAPISTORE_SUCCESS;	/* gone meanwhile */
	if (!ictx->del_fmid || (ret = mid_bury(ctx, mid, uri)) != MAPISTORE_SUCCESS ||
	    (ret = fmid_for_uri(ctx, uri, &nmid)) != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "DAV backend: %s not given a new ID (%s)\n", norm, mapistore_errstr(ret));
		return ret ? ret : MAPISTORE_ERR_NOT_IMPLEMENTED;
	}
	it->mid = nmid;
	if (!deleted_add(ctx, mid)) return MAPISTORE_ERR_NO_MEMORY;
	if ((m = local_find(ctx->username, ctx->uri, true))) m->n++;
	/* the same URI and version would keep the change number Outlook already took */
	dav_change_value(tmp, ctx, uri, talloc_asprintf(tmp, "%s reissued", it->etag), PidTagChangeNumber);
	return MAPISTORE_SUCCESS;
}

/* Outlook's Accept of someone else's meeting deletes it, then writes it again as a new item, through another
   context: the last such meeting deleted, per process (the C worker runs mapistore on one thread). */
static struct { char *user, *book, *text; } gone;

static void gone_keep(struct dav_context *ctx, const char *text)
{
	struct dav_ical *ic = dav_ical_parse(NULL, text, strlen(text));

	if (ic && dav_cal_organized_by_other(ic, dav_context_user_addrs(ctx))) {
		talloc_free(gone.user);
		gone.user = talloc_strdup(NULL, ctx->username);
		gone.book = talloc_strdup(gone.user, ctx->book_href);
		gone.text = talloc_strdup(gone.user, text);
	}
	talloc_free(ic);
}

_PUBLIC_ struct dav_ical *dav_gone_meeting_take(TALLOC_CTX *mem_ctx, struct dav_context *ctx, const char *uid)
{
	struct dav_ical		*ic;
	struct dav_line		*l;

	if (!uid || !gone.text || strcmp(gone.user, ctx->username) || strcmp(gone.book, ctx->book_href)) return NULL;
	ic = dav_ical_parse(mem_ctx, gone.text, strlen(gone.text));
	l = ic && dav_ical_master(ic) ? dav_icomp_find(dav_ical_master(ic), "UID", 0) : NULL;
	if (!l || strcmp(l->value, uid)) {
		talloc_free(ic);
		return NULL;
	}
	TALLOC_FREE(gone.user);
	gone.book = gone.text = NULL;
	return ic;
}

/* Outlook drops the version it had: the one its move's PCL names (an empty PCL names none), else the one it
   was last shown. A card changed on another client since is kept (If-Match) and comes back to Outlook
   (item_reissue): nothing lost wins over delete. */
static enum mapistore_error remove_card(struct dav_folder *f, uint64_t mid, const struct Binary_r *pcl)
{
	struct dav_context	*ctx;
	struct dav_item		*it;
	struct dav_http		*h;
	TALLOC_CTX		*tmp;
	uint64_t		fp[DAV_F_COUNT];
	char			*etag = NULL, *norm, *text = NULL;
	enum mapistore_error	ret;

	if (!f || f->type != DAV_OBJ_FOLDER) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	ctx = f->ctx;
	/* an older MID of an item a newer one took (DAV_ALIAS): Outlook drops its copy, the item stays */
	{
		char		*uri = NULL;
		bool		soft;
		uint64_t	now;

		if (ctx->ictx->get_uri(ctx->ictx, ctx->username, NULL, mid, &uri, &soft) == MAPISTORE_SUCCESS && is_alias(uri)) {
			if (mid_bury(ctx, mid, uri) != MAPISTORE_SUCCESS) {
				talloc_free(uri);
				return MAPISTORE_ERR_DATABASE_OPS;
			}
			uri[strlen(uri) - strlen(DAV_ALIAS)] = '\0';
			/* this context may still list the item under the older MID */
			if ((it = dav_item_by_mid(ctx, mid)) &&
			    ctx->ictx->get_fmid(ctx->ictx, ctx->username, uri, false, &now, &soft) == MAPISTORE_SUCCESS) {
				it->mid = now;
			}
			talloc_free(uri);
			return deleted_add(ctx, mid) ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
		}
		talloc_free(uri);
	}
	if (!(it = dav_item_by_mid(ctx, mid))) {
		ret = dav_context_resync(ctx);
		if (ret != MAPISTORE_SUCCESS) return ret;
		if (!(it = dav_item_by_mid(ctx, mid))) return MAPISTORE_SUCCESS;	/* already gone */
	}
	tmp = talloc_new(NULL);
	norm = tmp ? talloc_strdup(tmp, it->norm) : NULL;
	if (!norm) {
		talloc_free(tmp);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	if (pcl) {
		if (dav_fp_version_get(ctx->fp, tmp, ctx->username, norm, pcl, fp, &etag) != MAPISTORE_SUCCESS) etag = NULL;
	} else if (dav_fp_get(ctx->fp, tmp, ctx->username, norm, fp, &etag) != MAPISTORE_SUCCESS) {
		etag = talloc_strdup(tmp, it->etag);
	}
	h = etag ? dav_context_http(ctx, tmp) : NULL;
	/* the event as it is before it goes (Outlook's Accept may write it again: gone_keep) */
	if (h && ctx->kind == DAV_KIND_CALENDAR) {
		char *e;
		if (it->ical) text = dav_ical_render(tmp, it->ical);
		else if (dav_get(h, tmp, it->href, &text, &e) != MAPISTORE_SUCCESS) text = NULL;
	}
	/* no etag: a version we never gave Outlook, so the card is kept */
	ret = !etag ? MAPISTORE_ERR_CONFLICT : h ? dav_delete(h, it->href, etag) : MAPISTORE_ERR_CONN_REFUSED;
	if (ret == MAPISTORE_ERR_CONFLICT) {
		OC_DEBUG(3, "DAV backend: %s changed elsewhere; Outlook's delete dropped\n", norm);
		ret = item_reissue(ctx, tmp, norm, mid);
	} else if (ret == MAPISTORE_SUCCESS || ret == MAPISTORE_ERR_NOT_FOUND) {
		if (text) gone_keep(ctx, text);
		/* a tombstone: every other client of the user learns the deletion too */
		if (dav_fp_tombstone(ctx->fp, ctx->username, norm) != MAPISTORE_SUCCESS ||
		    dav_fp_delete_overrides(ctx->fp, ctx->username, norm) != MAPISTORE_SUCCESS) {
			OC_DEBUG(1, "DAV backend: tombstone of %s not kept\n", norm);
		}
		dav_context_resync(ctx);
		ret = MAPISTORE_SUCCESS;
	}
	talloc_free(tmp);
	return ret;
}

static enum mapistore_error delete_message(void *folder, uint64_t mid, uint8_t flags)
{
	return remove_card(folder, mid, NULL);
}

/* Messages Outlook moved to another store's folder leave this one (no target: that store refused them, so
   Outlook copies them there itself); each move's PCL names the version Outlook had. Moves within this store
   and copies are not handled. */
static enum mapistore_error move_copy_messages(void *target_folder, void *source_folder, TALLOC_CTX *mem_ctx,
					       uint32_t count, uint64_t *src_mids, uint64_t *t_mids,
					       struct Binary_r **change_keys, struct Binary_r **predecessors,
					       uint8_t want_copy)
{
	static const struct Binary_r	none;
	enum mapistore_error		ret = MAPISTORE_SUCCESS;
	uint32_t			i;

	if (target_folder || want_copy || !source_folder || ((struct dav_folder *) source_folder)->type != DAV_OBJ_FOLDER) {
		return MAPISTORE_ERR_DENIED;
	}
	if (count && !src_mids) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	for (i = 0; ret == MAPISTORE_SUCCESS && i < count; i++) {
		ret = remove_card(source_folder, src_mids[i], predecessors && predecessors[i] ? predecessors[i] : &none);
	}
	return ret;
}

static enum mapistore_error get_child_count(void *object, enum mapistore_table_type type, uint32_t *count)
{
	struct dav_folder	*f = object;
	enum mapistore_error	ret;

	if (!f || f->type != DAV_OBJ_FOLDER || !count) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	*count = 0;
	if (type == MAPISTORE_FOLDER_TABLE) {
		struct dav_folder **children;

		ret = child_books(NULL, f, &children, count);
		talloc_free(children);
		return ret;
	}
	if (type != MAPISTORE_MESSAGE_TABLE) {
		return MAPISTORE_SUCCESS;
	}
	ret = dav_context_sync(f->ctx);
	if (ret == MAPISTORE_SUCCESS) {
		*count = f->ctx->nitems;
	}
	return ret;
}

static enum mapistore_error open_table(void *object, TALLOC_CTX *mem_ctx, enum mapistore_table_type type,
				       uint32_t handle_id, void **table, uint32_t *row_count)
{
	struct dav_folder	*f = object;
	struct dav_table	*t;
	enum mapistore_error	ret;
	size_t			i;

	if (!f || f->type != DAV_OBJ_FOLDER || !table || !row_count) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	t = talloc_zero(mem_ctx, struct dav_table);
	if (!t) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	t->type = DAV_OBJ_TABLE;
	t->folder = f;
	t->table_type = type;
	if (type == MAPISTORE_MESSAGE_TABLE) {
		ret = dav_context_sync(f->ctx);
		if (ret == MAPISTORE_SUCCESS) ret = dav_context_fetch(f->ctx);
		if (ret == MAPISTORE_SUCCESS && !(t->mids = talloc_array(t, uint64_t, f->ctx->nitems + 1))) {
			ret = MAPISTORE_ERR_NO_MEMORY;
		}
		if (ret != MAPISTORE_SUCCESS) {
			talloc_free(t);
			return ret;
		}
		for (i = 0; i < f->ctx->nitems; i++) t->mids[i] = f->ctx->items[i].mid;
		t->row_count = f->ctx->nitems;
	} else if (type == MAPISTORE_FOLDER_TABLE) {
		ret = child_books(t, f, &t->folders, &t->row_count);
		if (ret != MAPISTORE_SUCCESS) {
			talloc_free(t);
			return ret;
		}
	}
	*table = t;
	*row_count = t->row_count;
	return MAPISTORE_SUCCESS;
}

/* Books of the user the indexing knows that are gone (deleted in webmail or in Outlook). */
static enum mapistore_error deleted_books(struct dav_folder *f, struct UI8Array_r *ids, uint64_t *cnp)
{
	struct indexing_context	*ictx = f->ctx->ictx;
	struct dav_folder	**children = NULL;
	TALLOC_CTX		*tmp = talloc_new(NULL);
	uint64_t		*fmids, *cn;
	uint32_t		n = 0, nchildren = 0, i, j;
	const char		*prefix = kind_uri(f->ctx->kind);
	size_t			len = strlen(prefix);
	char			**uris, *state;
	enum mapistore_error	ret;

	*cnp = 0;
	if (!tmp) return MAPISTORE_ERR_NO_MEMORY;
	ret = child_books(tmp, f, &children, &nchildren);
	if (ret == MAPISTORE_SUCCESS && is_personal(f->ctx) && ictx->list_folders &&
	    ictx->list_folders(ictx, f->ctx->username, tmp, &n, &fmids, &uris) != MAPISTORE_SUCCESS) {
		n = 0;
	}
	state = talloc_strdup(tmp, "deleted books");
	ids->lpui8 = talloc_array(ids, uint64_t, n + 1);
	for (i = 0; ret == MAPISTORE_SUCCESS && i < n; i++) {
		const char *u = uris[i];

		if (strncmp(u, prefix, len) != 0 || strchr(u + len, '/') != u + strlen(u) - 1 || !strcmp(u, f->ctx->uri)) continue;
		for (j = 0; j < nchildren && strcmp(children[j]->ctx->uri, u) != 0; j++);
		if (j < nchildren) continue;
		if (!ids->lpui8 || !state) {
			ret = MAPISTORE_ERR_NO_MEMORY;
			break;
		}
		ids->lpui8[ids->cValues++] = fmids[i];
		state = talloc_asprintf_append_buffer(state, " %"PRIx64, fmids[i]);
	}
	/* the change that carries them: renewed when the set changes */
	cn = ret == MAPISTORE_SUCCESS && state ? dav_change_value(tmp, f->ctx, talloc_asprintf(tmp, "%s#deleted-books", f->ctx->uri),
								     state, PidTagChangeNumber) : NULL;
	if (ret == MAPISTORE_SUCCESS && !cn) ret = MAPISTORE_ERR_NO_MEMORY;
	if (cn) *cnp = *cn;
	talloc_free(tmp);
	return ret;
}

/* Every MID the index ever gave an item of this book that no item has now (Outlook deleted it, the server did,
   or it became an alias): a cached Outlook that was away when the deletion was seen, or that comes back after a
   restart, still has its copy, and ICS reports only the MIDs in its IdsetGiven (oxcfxics). */
static enum mapistore_error indexed_gone(struct dav_context *ctx, struct UI8Array_r *ids)
{
	TALLOC_CTX	*tmp;
	uint64_t	*fmids;
	char		**uris;
	const char	*prefix;
	uint32_t	n = 0, i, k;
	size_t		j, plen;

	if (!ctx->ictx->list_uris || !ctx->uri) return MAPISTORE_SUCCESS;
	if (!(tmp = talloc_new(NULL))) return MAPISTORE_ERR_NO_MEMORY;
	prefix = ctx->uri;
	if (ctx->ictx->list_uris(ctx->ictx, ctx->username, prefix, tmp, &n, &fmids, &uris) != MAPISTORE_SUCCESS) {
		/* shortcut: without the index, only the deletions this process saw are reported */
		talloc_free(tmp);
		return MAPISTORE_SUCCESS;
	}
	plen = strlen(prefix);
	for (i = 0; i < n; i++) {
		const char *rest = uris[i] + plen;

		/* items only: not the book, a sub-collection or a record keyed by a suffix ("#deleted"); an alias and a
		   tombstone are */
		if (!*rest || strchr(rest, '/') || strchr(rest, '\n') ||
		    (strchr(rest, '#') && !is_alias(uris[i]) && !uri_ends(uris[i], DAV_GONE))) continue;
		for (j = 0; j < ctx->nitems && ctx->items[j].mid != fmids[i]; j++);
		for (k = 0; k < ids->cValues && ids->lpui8[k] != fmids[i]; k++);
		if (j < ctx->nitems || k < ids->cValues) continue;
		if (!(ids->lpui8 = talloc_realloc(ids, ids->lpui8, uint64_t, ids->cValues + 1))) {
			talloc_free(tmp);
			return MAPISTORE_ERR_NO_MEMORY;
		}
		ids->lpui8[ids->cValues++] = fmids[i];
	}
	talloc_free(tmp);
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error get_deleted_fmids(void *folder, TALLOC_CTX *mem_ctx, enum mapistore_table_type type,
					      uint64_t since, struct UI8Array_r **idsp, uint64_t *cnp)
{
	struct dav_folder	*f = folder;
	struct dav_context	*ctx;
	struct UI8Array_r	*ids;
	uint64_t		*cn;
	enum mapistore_error	ret;

	if (!f || f->type != DAV_OBJ_FOLDER || !idsp || !cnp) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	ctx = f->ctx;
	ids = talloc_zero(mem_ctx, struct UI8Array_r);
	if (!ids) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	*idsp = ids;
	if (type == MAPISTORE_FOLDER_TABLE) {
		return deleted_books(f, ids, cnp);
	}
	if (type != MAPISTORE_MESSAGE_TABLE) {
		return MAPISTORE_SUCCESS;
	}
	ret = dav_context_sync(ctx);
	if (ret != MAPISTORE_SUCCESS) {
		return ret;
	}
	if (ctx->ndeleted && !(ids->lpui8 = talloc_memdup(ids, ctx->deleted, ctx->ndeleted * sizeof(uint64_t)))) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	ids->cValues = ctx->ndeleted;
	ret = indexed_gone(ctx, ids);
	if (ret != MAPISTORE_SUCCESS) {
		return ret;
	}
	/* The change that carries the deletions: renewed whenever one more is known. */
	cn = dav_change_value(ids, ctx, talloc_asprintf(ids, "%s#deleted", ctx->uri),
			      talloc_asprintf(ids, "deleted %u/%u", ctx->deletions, ids->cValues), PidTagChangeNumber);
	if (!cn) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	*cnp = *cn;
	return MAPISTORE_SUCCESS;
}

static void set(struct mapistore_property_data *d, void *value)
{
	d->data = value;
	d->error = value ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
}

/* The book's name as last listed: a rename elsewhere shows once the listing is renewed; when the server cannot
   be asked, the name known so far (a missing name would change the folder's state). */
static char *book_displayname(struct dav_context *ctx)
{
	TALLOC_CTX	*tmp;
	struct dav_book	*books;
	size_t		n, i;
	char		*norm, *name;

	if (!(tmp = talloc_new(NULL))) {
		return ctx->displayname;
	}
	if (context_books(ctx, &books, &n) == MAPISTORE_SUCCESS) {
		for (i = 0; i < n; i++) {
			norm = dav_href_norm(tmp, books[i].href);
			if (norm && strcmp(norm, ctx->book_norm) == 0) {
				name = books[i].displayname ? books[i].displayname : books[i].segment;
				if (!ctx->displayname || strcmp(ctx->displayname, name) != 0) {
					talloc_free(ctx->displayname);
					ctx->displayname = talloc_strdup(ctx, name);
				}
				break;
			}
		}
	}
	talloc_free(tmp);
	return ctx->displayname;
}

/* The folder's state for ICS: the sync token, or every ETag when the server keeps no token, and how many MIDs are
   gone: a cached Outlook syncs only a folder whose hierarchy row changed, so a deletion alone must change it too. */
static char *folder_state(TALLOC_CTX *mem_ctx, struct dav_context *ctx)
{
	struct UI8Array_r	*gone = talloc_zero(mem_ctx, struct UI8Array_r);
	char			*s;
	size_t			i;

	if (!gone || indexed_gone(ctx, gone) != MAPISTORE_SUCCESS) return NULL;
	s = talloc_asprintf(mem_ctx, "%zu %s %s %u gone %u", ctx->nitems, ctx->token ? ctx->token : "",
			    book_displayname(ctx) ? ctx->displayname : "", local_changes(ctx->username, ctx->uri),
			    gone->cValues);
	talloc_free(gone);

	for (i = 0; s && !ctx->token && i < ctx->nitems; i++) {
		s = talloc_asprintf_append_buffer(s, " %s", ctx->items[i].etag);
	}
	return s;
}

static enum mapistore_error folder_properties(struct dav_folder *f, TALLOC_CTX *mem_ctx, uint16_t count,
					      enum MAPITAGS *tags, struct mapistore_property_data *data)
{
	struct dav_context	*ctx = f->ctx;
	bool			tried = false, synced = false;
	char			*state = NULL;
	uint16_t		i;

	for (i = 0; i < count; i++) {
		struct mapistore_property_data *d = &data[i];

		d->data = NULL;
		d->error = MAPISTORE_ERR_NOT_FOUND;
		switch (tags[i]) {
		case PidTagChangeNumber:
		case PidTagChangeKey:
		case PidTagPredecessorChangeList:
		case PidTagLastModificationTime:
		/* Cached-mode Outlook resyncs a folder when its hierarchy row brings a newer commit time. */
		case PidTagLocalCommitTimeMax:
		case PidTagContentCount:
			if (!tried) {
				synced = dav_context_sync(ctx) == MAPISTORE_SUCCESS;
				state = synced ? folder_state(mem_ctx, ctx) : NULL;
				tried = true;
			}
			if (synced) {
				set(d, tags[i] == PidTagContentCount ? (void *) dav_long(mem_ctx, ctx->nitems)
				       : dav_change_value(mem_ctx, ctx, ctx->uri, state, tags[i]));
			}
			break;
		case PidTagContentUnreadCount:
		case PidTagDeletedCountTotal:
			set(d, dav_long(mem_ctx, 0));
			break;
		/* Columns of Outlook's deep hierarchy table: a row without them is a change Outlook does not act on
		   (emsmdb fills them for provisioned folders, so personal has its own). */
		case PidTagFolderFlags:
			set(d, dav_long(mem_ctx, FolderFlags_IPM | FolderFlags_Normal));
			break;
		case PidTagHierRev: {
			/* a book has no subfolders: one time per process, kept apart from the folder's own change */
			char *key = talloc_asprintf(mem_ctx, "%s#hierarchy", ctx->uri);

			if (key) set(d, dav_change_value(mem_ctx, ctx, key, "books are flat", PidTagLastModificationTime));
			break;
		}
		case PidTagSubfolders: {
			struct dav_folder **children;
			uint32_t n = 0;

			if (child_books(NULL, f, &children, &n) == MAPISTORE_SUCCESS) set(d, dav_bool(mem_ctx, n > 0));
			talloc_free(children);
			break;
		}
		case PidTagParentFolderId:
			if (f->parent_fid) set(d, dav_i8(mem_ctx, f->parent_fid));
			break;
		case PidTagAttributeHidden:
			set(d, dav_bool(mem_ctx, false));
			break;
		case PidTagDisplayName:
			set(d, book_displayname(ctx) ? talloc_strdup(mem_ctx, ctx->displayname) : NULL);
			break;
		case PidTagContainerClass:
			set(d, talloc_strdup(mem_ctx, kind_class(ctx->kind)));
			break;
		case PidTagFolderType:
			set(d, dav_long(mem_ctx, 1)); /* FOLDER_GENERIC */
			break;
		case PidTagFolderId:
			set(d, dav_i8(mem_ctx, f->fid));
			break;
		default:
			break;
		}
	}
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error get_properties(void *object, TALLOC_CTX *mem_ctx, uint16_t count, enum MAPITAGS *tags,
					   struct mapistore_property_data *data)
{
	uint32_t *type = object;

	if (!object || (count && (!tags || !data))) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	switch (*type) {
	case DAV_OBJ_FOLDER:
		return folder_properties(object, mem_ctx, count, tags, data);
	case DAV_OBJ_MESSAGE:
		return dav_message_properties(object, mem_ctx, count, tags, data);
	case DAV_OBJ_ATTACHMENT:
		return dav_attachment_properties(((struct dav_attachment *) object)->message, ((struct dav_attachment *) object)->number,
						 mem_ctx, count, tags, data);
	default:
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
}

static const enum MAPITAGS folder_candidates[] = {
	PidTagDisplayName, PidTagContainerClass, PidTagContentCount, PidTagContentUnreadCount, PidTagSubfolders,
	PidTagFolderType, PidTagFolderId, PidTagParentFolderId, PidTagAttributeHidden, PidTagChangeNumber, PidTagChangeKey,
	PidTagPredecessorChangeList, PidTagLastModificationTime,
};

static const enum MAPITAGS message_candidates[] = {
	PidTagMessageClass, PidTagDisplayName, PidTagSubject, PidTagNormalizedSubject, PidTagSurname, PidTagGivenName, PidTagMiddleName, PidTagDisplayNamePrefix,
	PidTagGeneration, PidTagBusinessTelephoneNumber, PidTagHomeTelephoneNumber, PidTagMobileTelephoneNumber,
	PidTagBusinessFaxNumber, PidTagCompanyName, PidTagDepartmentName, PidTagTitle, PidTagBody, PidTagBusinessHomePage,
	PidTagHomeAddressPostOfficeBox, PidTagHomeAddressStreet, PidTagHomeAddressCity, PidTagHomeAddressStateOrProvince,
	PidTagHomeAddressPostalCode, PidTagHomeAddressCountry, PidTagBirthday, PidTagMid, PidTagFolderId,
	PidTagParentFolderId, PidTagChangeNumber, PidTagChangeKey, PidTagPredecessorChangeList, PidTagLastModificationTime,
	PidTagMessageFlags, PidTagRead, PidTagHasAttachments,
};

static const enum MAPITAGS appointment_candidates[] = {
	PidTagMessageClass, PidTagSubject, PidTagNormalizedSubject, PidTagBody, PidTagSensitivity, PidTagStartDate,
	PidTagEndDate, PidTagSentRepresentingName, PidTagSentRepresentingEmailAddress, PidTagSentRepresentingAddressType,
	PidTagSenderName, PidTagSenderEmailAddress, PidTagSenderAddressType, PidTagSentRepresentingEntryId, PidTagSenderEntryId, PidTagMid, PidTagFolderId, PidTagParentFolderId,
	PidTagChangeNumber, PidTagChangeKey, PidTagPredecessorChangeList, PidTagLastModificationTime, PidTagMessageFlags,
	PidTagRead, PidTagHasAttachments, PidTagImportance, PidTagIconIndex, PidTagMessageStatus,
};

static const enum MAPITAGS attachment_candidates[] = {
	PidTagAttachNumber, PidTagAttachMethod, PidTagAttachSize, PidTagRenderingPosition, PidTagAttachFlags,
	PidTagAttachmentHidden, PidTagAttachLongFilename, PidTagAttachFilename, PidTagDisplayName, PidTagAttachExtension,
	PidTagAttachDataBinary, PidTagAttachmentContactPhoto, PidTagAttachmentFlags, PidTagExceptionStartTime,
	PidTagExceptionEndTime, PidTagExceptionReplaceTime, PidTagRecordKey,
};

/* Candidates for an object type; messages add the contact's (appointment's) named properties of this store. */
static struct SPropTagArray *candidates(TALLOC_CTX *mem_ctx, struct dav_context *ctx, uint32_t type)
{
	bool			cal = dav_kind_ical(ctx->kind);
	const enum MAPITAGS	*fixed = type == DAV_OBJ_FOLDER ? folder_candidates : type == DAV_OBJ_ATTACHMENT ? attachment_candidates
				    : cal ? appointment_candidates : message_candidates;
	size_t			n = type == DAV_OBJ_FOLDER ? N(folder_candidates) : type == DAV_OBJ_ATTACHMENT ? N(attachment_candidates)
				    : cal ? N(appointment_candidates) : N(message_candidates);
	/* dav_named_tags and dav_cal_tags hold only tags */
	const uint32_t		*named = cal ? (const uint32_t *) &ctx->cal_tags : (const uint32_t *) &ctx->tags;
	size_t			nnamed = type != DAV_OBJ_MESSAGE ? 0 : cal ? sizeof ctx->cal_tags / sizeof(uint32_t)
				    : sizeof ctx->tags / sizeof(uint32_t), i;
	struct SPropTagArray	*a = talloc_zero(mem_ctx, struct SPropTagArray);

	if (!a || !(a->aulPropTag = talloc_array(a, enum MAPITAGS, n + nnamed))) {
		talloc_free(a);
		return NULL;
	}
	for (i = 0; i < n; i++) a->aulPropTag[a->cValues++] = fixed[i];
	for (i = 0; i < nnamed; i++) a->aulPropTag[a->cValues++] = named[i];
	return a;
}

static struct dav_context *object_context(void *object)
{
	uint32_t *type = object;

	switch (*type) {
	case DAV_OBJ_FOLDER:	 return ((struct dav_folder *) object)->ctx;
	case DAV_OBJ_MESSAGE:	 return ((struct dav_message *) object)->folder->ctx;
	case DAV_OBJ_ATTACHMENT: return ((struct dav_attachment *) object)->message->folder->ctx;
	case DAV_OBJ_TABLE:	 return ((struct dav_table *) object)->folder->ctx;
	default:		 return NULL;
	}
}

/* The candidates this object has a value for: what ICS full sync and GetPropertiesAll send. */
static enum mapistore_error properties_available(void *object, TALLOC_CTX *mem_ctx, struct SPropTagArray **propsp)
{
	struct dav_context		*ctx = object && propsp ? object_context(object) : NULL;
	struct mapistore_property_data	*data;
	struct SPropTagArray		*all, *props;
	TALLOC_CTX			*tmp;
	uint32_t			i;

	if (!ctx || *(uint32_t *) object == DAV_OBJ_TABLE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	tmp = talloc_new(NULL);
	all = tmp ? candidates(tmp, ctx, *(uint32_t *) object) : NULL;
	data = all ? talloc_zero_array(tmp, struct mapistore_property_data, all->cValues) : NULL;
	props = talloc_zero(mem_ctx, struct SPropTagArray);
	if (!data || !props || !(props->aulPropTag = talloc_array(props, enum MAPITAGS, all->cValues)) ||
	    get_properties(object, tmp, all->cValues, all->aulPropTag, data) != MAPISTORE_SUCCESS) {
		talloc_free(tmp);
		talloc_free(props);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = 0; i < all->cValues; i++) {
		if (data[i].error == MAPISTORE_SUCCESS) {
			props->aulPropTag[props->cValues++] = all->aulPropTag[i];
		}
	}
	talloc_free(tmp);
	*propsp = props;
	return MAPISTORE_SUCCESS;
}

/* Columns a table of this type can show. */
static enum mapistore_error table_available(void *object, TALLOC_CTX *mem_ctx, struct SPropTagArray **propsp)
{
	struct dav_table *t = object;

	if (!t || t->type != DAV_OBJ_TABLE || !propsp) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	*propsp = candidates(mem_ctx, t->folder->ctx, t->table_type == MAPISTORE_FOLDER_TABLE ? DAV_OBJ_FOLDER
			     : t->table_type == MAPISTORE_ATTACHMENT_TABLE ? DAV_OBJ_ATTACHMENT : DAV_OBJ_MESSAGE);
	return *propsp ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
}

static enum mapistore_error table_set_columns(void *object, uint16_t count, enum MAPITAGS *columns)
{
	struct dav_table *t = object;

	if (!t || t->type != DAV_OBJ_TABLE || (count && !columns)) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	talloc_free(t->columns);
	t->columns = count ? talloc_memdup(t, columns, sizeof(enum MAPITAGS) * count) : NULL;
	if (count && !t->columns) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	t->column_count = count;
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error table_get_row_count(void *object, enum mapistore_query_type type, uint32_t *count)
{
	struct dav_table *t = object;

	if (!t || t->type != DAV_OBJ_TABLE || !count) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	*count = t->row_count;
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error table_get_row(void *object, TALLOC_CTX *mem_ctx, enum mapistore_query_type type,
					  uint32_t row, struct mapistore_property_data **data)
{
	struct dav_table	*t = object;
	struct dav_item		*it;
	uint16_t		i;

	if (!t || t->type != DAV_OBJ_TABLE || !data) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (row >= t->row_count) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	*data = talloc_zero_array(mem_ctx, struct mapistore_property_data, t->column_count ? t->column_count : 1);
	if (!*data) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	if (t->table_type == MAPISTORE_ATTACHMENT_TABLE) {
		return dav_attachment_properties(t->message, row, mem_ctx, t->column_count, t->columns, *data);
	}
	if (t->table_type == MAPISTORE_FOLDER_TABLE) {
		return folder_properties(t->folders[row], mem_ctx, t->column_count, t->columns, *data);
	}
	/* a card removed by a later sync is gone from the table too */
	if (t->table_type != MAPISTORE_MESSAGE_TABLE || !(it = dav_item_by_mid(t->folder->ctx, t->mids[row]))) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	for (i = 0; i < t->column_count; i++) {
		set(&(*data)[i], dav_item_value(mem_ctx, t->folder, it->mid, it->norm, it->etag, it->card, it->ical, t->columns[i]));
	}
	return MAPISTORE_SUCCESS;
}

/* Row values for restrictions and sorts: `row` indexes the MIDs in `priv`. */
struct dav_rows {
	struct dav_folder	*folder;
	const uint64_t		*mids;
};

static void *row_value(TALLOC_CTX *mem_ctx, void *priv, uint32_t row, enum MAPITAGS tag)
{
	struct dav_rows	*r = priv;
	struct dav_item	*it = dav_item_by_mid(r->folder->ctx, r->mids[row]);

	return it ? dav_item_value(mem_ctx, r->folder, it->mid, it->norm, it->etag, it->card, it->ical, tag) : NULL;
}

/* Reorder the table's MIDs by its sort order. */
static enum mapistore_error mids_sort(struct dav_table *t)
{
	struct dav_rows		r = { t->folder, t->mids };
	uint32_t		*pos, i;
	uint64_t		*sorted;
	enum mapistore_error	ret;

	if (!t->sort_count || t->row_count < 2) {
		return MAPISTORE_SUCCESS;
	}
	pos = talloc_array(t, uint32_t, t->row_count);
	sorted = talloc_array(t, uint64_t, t->row_count + 1);
	if (!pos || !sorted) {
		talloc_free(pos);
		talloc_free(sorted);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = 0; i < t->row_count; i++) pos[i] = i;
	ret = mapistore_rows_sort(pos, t->row_count, t->sort, t->sort_count, row_value, &r);
	if (ret == MAPISTORE_SUCCESS) {
		for (i = 0; i < t->row_count; i++) sorted[i] = t->mids[pos[i]];
		talloc_free(t->mids);
		t->mids = sorted;
		sorted = NULL;
	}
	talloc_free(pos);
	talloc_free(sorted);
	return ret;
}

/* Online mode (no cached copy) asks the server to filter and sort: the calendar view restricts
   by start and end, FindRow looks items up. Folder and attachment tables are left as they are:
   shortcut: a book list or attachment table is not filtered or sorted; upgrade when Outlook asks. */
static enum mapistore_error table_set_restrictions(void *object, struct mapi_SRestriction *res, uint8_t *status)
{
	struct dav_table	*t = object;
	struct dav_rows		r;
	uint64_t		*all, *kept;
	uint32_t		i, n = 0;
	size_t			nitems;
	TALLOC_CTX		*tmp;

	if (!t || t->type != DAV_OBJ_TABLE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (status) {
		*status = 0; /* TBLSTAT_COMPLETE */
	}
	if (t->table_type != MAPISTORE_MESSAGE_TABLE) {
		return MAPISTORE_SUCCESS;
	}
	/* also run again on a folder change (the view's reload): another context's write must show, with its body */
	if (dav_context_sync(t->folder->ctx) != MAPISTORE_SUCCESS || dav_context_fetch(t->folder->ctx) != MAPISTORE_SUCCESS) {
		OC_DEBUG(3, "DAV backend: restricting on the items known so far\n");
	}
	nitems = t->folder->ctx->nitems;
	tmp = talloc_new(NULL);
	all = talloc_array(tmp, uint64_t, nitems + 1);
	kept = talloc_array(t, uint64_t, nitems + 1);
	if (!tmp || !all || !kept) {
		talloc_free(tmp);
		talloc_free(kept);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = 0; i < nitems; i++) all[i] = t->folder->ctx->items[i].mid;
	r.folder = t->folder;
	r.mids = all;
	for (i = 0; i < nitems; i++) {
		if (!res || mapistore_row_matches(tmp, row_value, &r, i, res)) {
			kept[n++] = all[i];
		}
	}
	talloc_free(tmp);
	talloc_free(t->mids);
	t->mids = kept;
	t->row_count = n;
	return mids_sort(t);
}

static enum mapistore_error table_set_sort_order(void *object, struct SSortOrderSet *set, uint8_t *status)
{
	struct dav_table *t = object;

	if (!t || t->type != DAV_OBJ_TABLE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (status) {
		*status = 0; /* TBLSTAT_COMPLETE */
	}
	if (t->table_type != MAPISTORE_MESSAGE_TABLE) {
		return MAPISTORE_SUCCESS;
	}
	talloc_free(t->sort);
	t->sort = NULL;
	t->sort_count = 0;
	if (set && set->cSorts && set->aSort) {
		t->sort = talloc_memdup(t, set->aSort, sizeof(struct SSortOrder) * set->cSorts);
		if (!t->sort) {
			return MAPISTORE_ERR_NO_MEMORY;
		}
		t->sort_count = set->cSorts;
	}
	return mids_sort(t);
}

/* R13: what one session last saw of each book and calendar, so every session of a user hears of every change.
   Owned by the session's connection info: it goes when the session does. */
struct dav_poll_book {
	enum dav_kind	kind;
	char		*norm, *uri, *name;
	char		*state;		/* the sync token, or every href and ETag when the server keeps no token */
};

struct dav_poll {
	struct dav_poll				*prev, *next;
	const struct mapistore_connection_info	*owner;
	struct dav_poll_book			*books;
	size_t					nbooks;
	bool					primed;
	unsigned				down;	/* kinds (bits) the last poll could not list */
};

static struct dav_poll *polls;

static int dav_poll_destructor(struct dav_poll *p)
{
	DLIST_REMOVE(polls, p);
	return 0;
}

static char *book_state(TALLOC_CTX *mem_ctx, struct dav_http *h, const struct dav_book *b)
{
	struct dav_change	*ch;
	size_t			n, i;
	char			*token, *s;
	bool			full;

	if (b->sync_token) return talloc_asprintf(mem_ctx, "token %s", b->sync_token);
	/* shortcut: the server's listing order is taken as stable; sort the lines if a server reorders them */
	if (dav_sync(h, mem_ctx, b->href, NULL, &ch, &n, &token, &full) != MAPISTORE_SUCCESS) return NULL;
	if (token) return talloc_asprintf(mem_ctx, "token %s", token);
	for (s = talloc_strdup(mem_ctx, "etags"), i = 0; s && i < n; i++) {
		s = talloc_asprintf_append_buffer(s, " %s %s", ch[i].href, ch[i].etag ? ch[i].etag : "-");
	}
	return s;
}

static bool change_add(TALLOC_CTX *mem_ctx, struct mapistore_change **list, size_t *n, const char *uri,
		       enum mapistore_change_kind kind)
{
	struct mapistore_change *grown = talloc_realloc(mem_ctx, *list, struct mapistore_change, *n + 1);

	if (!grown) return false;
	*list = grown;
	grown[*n].kind = kind;
	return (grown[(*n)++].uri = talloc_strdup(grown, uri)) != NULL;
}

/* One more entry at the end of *list (zeroed; its strings go on *list). */
static struct dav_poll_book *poll_book_add(TALLOC_CTX *mem_ctx, struct dav_poll_book **list, size_t *n)
{
	struct dav_poll_book *grown = talloc_realloc(mem_ctx, *list, struct dav_poll_book, *n + 1);

	if (!grown) return NULL;
	*list = grown;
	memset(&grown[*n], 0, sizeof grown[*n]);
	return &grown[(*n)++];
}

/* For each kind, one PROPFIND of the collections (names and sync tokens), a full listing only for one without a
   token. Added, deleted and renamed books (calendars) are reported on personal of their kind, the folder holding
   them. A kind that cannot be listed stays as last seen (nothing reported for it); the poll fails only when
   none can. */
static enum mapistore_error dav_poll_changes(struct mapistore_connection_info *conn_info, TALLOC_CTX *mem_ctx,
					     struct mapistore_change **listp, size_t *np)
{
	struct dav_poll		*p;
	struct dav_poll_book	*now = NULL, *old, *b;
	struct dav_book		*books;
	struct dav_http		*h;
	TALLOC_CTX		*tmp;
	const enum dav_kind	*kinds;
	enum mapistore_error	ret = MAPISTORE_SUCCESS, failed = MAPISTORE_SUCCESS, r;
	size_t			nkinds, k, nb, nnow = 0, i, j;
	bool			ok = true, listed = false;
	unsigned		down = 0;

	*listp = NULL;
	*np = 0;
	if (!dav_backend_settings()) return MAPISTORE_SUCCESS;
	if (!conn_info || !conn_info->username) return MAPISTORE_ERR_INVALID_PARAMETER;
	for (p = polls; p && p->owner != conn_info; p = p->next);
	if (!p) {
		if (!(p = talloc_zero(conn_info, struct dav_poll))) return MAPISTORE_ERR_NO_MEMORY;
		p->owner = conn_info;
		DLIST_ADD(polls, p);
		talloc_set_destructor(p, dav_poll_destructor);
	}
	if (!(tmp = talloc_new(NULL))) return MAPISTORE_ERR_NO_MEMORY;
	kinds = offered_kinds(&nkinds);
	for (k = 0; ret == MAPISTORE_SUCCESS && k < nkinds; k++) {
		const char *personal = personal_uri(kinds[k]);

		h = user_http(tmp, conn_info->username, home_url(tmp, conn_info->username, kinds[k]));
		r = h ? dav_list_books(h, tmp, kinds[k], &books, &nb) : MAPISTORE_ERR_CONN_REFUSED;
		if (r != MAPISTORE_SUCCESS) {
			failed = r;
			down |= 1u << kinds[k];
			for (j = 0; ret == MAPISTORE_SUCCESS && j < p->nbooks; j++) {
				old = &p->books[j];
				if (old->kind != kinds[k]) continue;
				if (!(b = poll_book_add(p, &now, &nnow))) {
					ret = MAPISTORE_ERR_NO_MEMORY;
					break;
				}
				b->kind = old->kind;
				b->norm = talloc_strdup(now, old->norm);
				b->uri = talloc_strdup(now, old->uri);
				b->name = talloc_strdup(now, old->name);
				b->state = old->state ? talloc_strdup(now, old->state) : NULL;
				if (!b->norm || !b->uri || !b->name || (old->state && !b->state)) ret = MAPISTORE_ERR_NO_MEMORY;
			}
			continue;
		}
		listed = true;
		for (i = 0; ret == MAPISTORE_SUCCESS && i < nb; i++) {
			if (!(b = poll_book_add(p, &now, &nnow))) {
				ret = MAPISTORE_ERR_NO_MEMORY;
				break;
			}
			b->kind = kinds[k];
			b->norm = dav_href_norm(now, books[i].href);
			b->uri = talloc_asprintf(now, "%s%s/", kind_uri(kinds[k]), books[i].segment);
			b->name = talloc_strdup(now, books[i].displayname ? books[i].displayname : books[i].segment);
			if (!b->norm || !b->uri || !b->name) {
				ret = MAPISTORE_ERR_NO_MEMORY;
				break;
			}
			for (j = 0; j < p->nbooks && strcmp(p->books[j].norm, b->norm) != 0; j++);
			old = j < p->nbooks ? &p->books[j] : NULL;
			b->state = book_state(now, h, &books[i]);
			if (b->state) {
				b->state = talloc_asprintf_append_buffer(b->state, " local %u", local_changes(conn_info->username, b->uri));
			}
			/* unreadable now: as last seen, so nothing is reported for it */
			if (!b->state && old && old->state) b->state = talloc_strdup(now, old->state);
			if (!p->primed) continue;
			if (!old) {
				ok = ok && change_add(mem_ctx, listp, np, personal, MAPISTORE_CHANGE_FOLDER_ADDED);
				continue;
			}
			if (strcmp(old->name, b->name) != 0) {
				ok = ok && change_add(mem_ctx, listp, np, personal, MAPISTORE_CHANGE_FOLDER_RENAMED);
			}
			/* back after being down: what Outlook kept meanwhile goes up on the sync this starts */
			if ((b->state && old->state && strcmp(old->state, b->state) != 0) || (p->down & (1u << kinds[k]))) {
				ok = ok && change_add(mem_ctx, listp, np, b->uri, MAPISTORE_CHANGE_CONTENTS);
			}
		}
	}
	if (ret == MAPISTORE_SUCCESS && !listed) ret = failed;
	for (j = 0; ret == MAPISTORE_SUCCESS && p->primed && j < p->nbooks; j++) {
		for (i = 0; i < nnow && strcmp(p->books[j].norm, now[i].norm) != 0; i++);
		if (i == nnow) ok = ok && change_add(mem_ctx, listp, np, personal_uri(p->books[j].kind), MAPISTORE_CHANGE_FOLDER_DELETED);
	}
	if (ret == MAPISTORE_SUCCESS && !ok) ret = MAPISTORE_ERR_NO_MEMORY;
	talloc_free(tmp);
	if (ret != MAPISTORE_SUCCESS) {
		/* the state stays as it was: the next poll reports these changes */
		p->down |= down;
		talloc_free(now);
		talloc_free(*listp);
		*listp = NULL;
		*np = 0;
		return ret;
	}
	talloc_free(p->books);
	p->books = now;
	p->nbooks = nnow;
	p->primed = true;
	p->down = down;
	/* reads stop reusing what they listed before */
	if (*np) generation++;
	return MAPISTORE_SUCCESS;
}

const char *const *dav_context_user_addrs(struct dav_context *ctx)
{
	struct dav_http	*h;
	char		**addrs = NULL, **all;
	size_t		n = 0, i;

	if (ctx->user_addrs) return (const char *const *) ctx->user_addrs;
	h = dav_context_http(ctx, NULL);
	if (h) dav_user_addresses(h, h, &addrs, &n);	/* never fails: none on any error */
	all = talloc_zero_array(ctx, char *, n + 2);
	if (all && (all[0] = talloc_strdup(all, ctx->username))) {
		for (i = 0; i < n && (all[i + 1] = talloc_strdup(all, addrs[i])); i++);
		ctx->user_addrs = all;
	} else {
		talloc_free(all);
	}
	talloc_free(h);
	return (const char *const *) ctx->user_addrs;
}

/* Free/busy goes through the calendar server only: without dav_calendar_url another backend may answer. */
static enum mapistore_error dav_freebusy_op(TALLOC_CTX *mem_ctx, const char *username, const char *password,
					    const char *request, char **reply)
{
	TALLOC_CTX		*tmp;
	struct dav_http		*h;
	char			*home;
	enum mapistore_error	ret;

	if (!dav_backend_settings() || !dav_backend_settings()->cal_template) return MAPISTORE_ERR_NOT_IMPLEMENTED;
	if (!(tmp = talloc_new(NULL))) return MAPISTORE_ERR_NO_MEMORY;
	home = home_url(tmp, username, DAV_KIND_CALENDAR);
	h = home ? dav_http_new(tmp, home, username, password) : NULL;
	ret = h ? dav_freebusy(h, mem_ctx, request, reply) : MAPISTORE_ERR_NO_MEMORY;
	talloc_free(tmp);
	return ret;
}

void dav_folder_fill(struct mapistore_backend *backend)
{
	backend->backend.freebusy = dav_freebusy_op;
	backend->backend.poll_changes = dav_poll_changes;
	backend->backend.list_contexts = dav_list_contexts;
	backend->backend.create_context = dav_create_context;
	backend->context.get_path = get_path;
	backend->context.get_root_folder = get_root_folder;
	backend->folder.open_folder = open_folder;
	backend->folder.create_folder = create_folder;
	backend->folder.delete = delete_folder;
	backend->folder.delete_message = delete_message;
	backend->folder.move_copy_messages = move_copy_messages;
	backend->folder.open_table = open_table;
	backend->folder.get_child_count = get_child_count;
	backend->folder.get_deleted_fmids = get_deleted_fmids;
	backend->table.set_columns = table_set_columns;
	backend->table.get_row = table_get_row;
	backend->table.get_row_count = table_get_row_count;
	backend->table.get_available_properties = table_available;
	backend->table.set_restrictions = table_set_restrictions;
	backend->table.set_sort_order = table_set_sort_order;
	backend->properties.get_properties = get_properties;
	backend->properties.get_available_properties = properties_available;
}
