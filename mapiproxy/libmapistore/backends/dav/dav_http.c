/*
   CardDAV client for the dav mapistore backend (libcurl + expat)

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE	/* strptime, timegm */
#endif
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <curl/curl.h>
#include <expat.h>

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "libmapi/libmapi_private.h"
#include "dav_http.h"

#define DAV_MAX_BODY	(64u * 1024 * 1024)
#define DAV_MAX_TEXT	(32u * 1024 * 1024)
#define NS_DAV		"DAV: "
#define NS_CARD		"urn:ietf:params:xml:ns:carddav "
#define NS_CAL		"urn:ietf:params:xml:ns:caldav "

struct dav_http {
	CURL		*curl;
	char		*origin;	/* scheme://host[:port], no trailing slash */
	char		*base_path;
	const char	*user;
	const char	*password;	/* borrowed */
	char		*etag;		/* ETag header of the last request */
};

struct buf {
	char	*p;
	size_t	len;
};

static size_t on_body(char *data, size_t size, size_t nmemb, void *ud)
{
	struct buf *b = ud;
	size_t n = size * nmemb;
	char *np;

	if (n > DAV_MAX_BODY - b->len) return 0;
	np = realloc(b->p, b->len + n + 1);
	if (!np) return 0;
	memcpy(np + b->len, data, n);
	b->len += n;
	np[b->len] = '\0';
	b->p = np;
	return n;
}

static size_t on_header(char *data, size_t size, size_t nmemb, void *ud)
{
	struct dav_http *h = ud;
	size_t n = size * nmemb, a = 0, z;

	if (n > 5 && !strncasecmp(data, "etag:", 5)) {
		a = 5;
		while (a < n && (data[a] == ' ' || data[a] == '\t')) a++;
		z = n;
		while (z > a && (data[z - 1] == '\r' || data[z - 1] == '\n' || data[z - 1] == ' ')) z--;
		talloc_free(h->etag);
		h->etag = talloc_strndup(h, data + a, z - a);
	}
	return n;
}

static int dav_http_free(struct dav_http *h)
{
	if (h->curl) curl_easy_cleanup(h->curl);
	return 0;
}

struct dav_http *dav_http_new(TALLOC_CTX *mem_ctx, const char *base_url, const char *user, const char *password)
{
	static bool global_init;
	struct dav_http *h;
	const char *host, *path;

	if (!base_url || (strncmp(base_url, "http://", 7) && strncmp(base_url, "https://", 8))) return NULL;
	if (!global_init) {
		if (curl_global_init(CURL_GLOBAL_DEFAULT)) return NULL;
		global_init = true;
	}
	h = talloc_zero(mem_ctx, struct dav_http);
	if (!h) return NULL;
	talloc_set_destructor(h, dav_http_free);
	host = strstr(base_url, "://") + 3;
	path = strchr(host, '/');
	h->origin = path ? talloc_strndup(h, base_url, path - base_url) : talloc_strdup(h, base_url);
	h->base_path = talloc_strdup(h, path ? path : "/");
	h->user = user;
	h->password = password;
	h->curl = curl_easy_init();
	if (!h->curl || !h->origin || !h->base_path) {
		talloc_free(h);
		return NULL;
	}
	return h;
}

static enum mapistore_error status_err(long st)
{
	if (st >= 200 && st < 300) return MAPISTORE_SUCCESS;
	switch (st) {
	case 401: case 403: return MAPISTORE_ERR_DENIED;
	case 404: return MAPISTORE_ERR_NOT_FOUND;
	case 405: case 409: return MAPISTORE_ERR_EXIST;
	case 412: return MAPISTORE_ERR_CONFLICT;
	}
	if (st >= 500) return MAPISTORE_ERR_CONN_REFUSED;
	return st >= 400 ? MAPISTORE_ERR_INVALID_DATA : MAPISTORE_ERR_NOT_AVAILABLE;
}

/* Path part of a server href, which may also arrive as an absolute URL. */
static const char *href_path(const char *href)
{
	const char *p;
	if (!strncmp(href, "http://", 7) || !strncmp(href, "https://", 8)) {
		p = strchr(strstr(href, "://") + 3, '/');
		return p ? p : "/";
	}
	return href;
}

static int hexval(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

char *dav_href_norm(TALLOC_CTX *mem_ctx, const char *href)
{
	const char *p = href_path(href);
	char *o = talloc_array(mem_ctx, char, strlen(p) + 1), *s;
	size_t n = 0, sl;
	int c;

	if (!o) return NULL;
	for (; *p; p++) {
		c = *p;
		if (c == '%' && hexval(p[1]) >= 0 && hexval(p[2]) >= 0) {
			c = hexval(p[1]) * 16 + hexval(p[2]);
			p += 2;
			if (c == 0) { talloc_free(o); return NULL; }
			if (c == '/' || c == '%') {
				n += sprintf(o + n, "%%%02X", c);
				continue;
			}
		}
		o[n++] = c;
	}
	while (n > 1 && o[n - 1] == '/') n--;
	o[n] = '\0';
	for (s = o; *s; s += sl) {
		while (*s == '/') s++;
		sl = strcspn(s, "/");
		if ((sl == 1 && s[0] == '.') || (sl == 2 && s[0] == '.' && s[1] == '.')) {
			talloc_free(o);
			return NULL;
		}
	}
	return o;
}

/* href (normalized) is a direct member of the collection `parent` (normalized). */
static bool is_member(const char *parent, const char *href)
{
	size_t pl = strcmp(parent, "/") ? strlen(parent) : 0;

	return href && !strncmp(href, parent, pl) && href[pl] == '/' && href[pl + 1] && !strchr(href + pl + 1, '/');
}

static bool header_safe(const char *s)
{
	return !s || !strpbrk(s, "\r\n");
}

/* One request. Only a transport failure is an error here; the caller maps the HTTP status. */
static enum mapistore_error dav_do(struct dav_http *h, const char *method, const char *href, const char *const *hdrs,
				   const char *body, long *status, struct buf *out)
{
	struct curl_slist *list = NULL;
	char *url;
	CURLcode rc;
	int i;

	out->p = NULL;
	out->len = 0;
	*status = 0;
	if (!href || href_path(href)[0] != '/') return MAPISTORE_ERR_INVALID_PARAMETER;
	url = talloc_asprintf(h, "%s%s", h->origin, href_path(href));
	if (!url) return MAPISTORE_ERR_NO_MEMORY;
	for (i = 0; hdrs && hdrs[i]; i++) {
		list = curl_slist_append(list, hdrs[i]);
		if (!list) { talloc_free(url); return MAPISTORE_ERR_NO_MEMORY; }
	}
	talloc_free(h->etag);
	h->etag = NULL;
	curl_easy_reset(h->curl);
	curl_easy_setopt(h->curl, CURLOPT_URL, url);
	curl_easy_setopt(h->curl, CURLOPT_NOSIGNAL, 1L);
	/* SOGo leaves VLIST lists out of listings for a client without a User-Agent. */
	curl_easy_setopt(h->curl, CURLOPT_USERAGENT, "openchange-mapistore-dav/" PACKAGE_VERSION);
#if LIBCURL_VERSION_NUM >= 0x075500
	curl_easy_setopt(h->curl, CURLOPT_PROTOCOLS_STR, "http,https");
#else
	curl_easy_setopt(h->curl, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
	curl_easy_setopt(h->curl, CURLOPT_CONNECTTIMEOUT, 5L);
	curl_easy_setopt(h->curl, CURLOPT_TIMEOUT, 15L);
	if (h->user) {
		curl_easy_setopt(h->curl, CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);
		curl_easy_setopt(h->curl, CURLOPT_USERNAME, h->user);
		curl_easy_setopt(h->curl, CURLOPT_PASSWORD, h->password ? h->password : "");
	}
	if (strcmp(method, "GET")) curl_easy_setopt(h->curl, CURLOPT_CUSTOMREQUEST, method);
	if (body) {
		curl_easy_setopt(h->curl, CURLOPT_POSTFIELDS, body);
		curl_easy_setopt(h->curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)strlen(body));
	}
	curl_easy_setopt(h->curl, CURLOPT_HTTPHEADER, list);
	curl_easy_setopt(h->curl, CURLOPT_WRITEFUNCTION, on_body);
	curl_easy_setopt(h->curl, CURLOPT_WRITEDATA, out);
	curl_easy_setopt(h->curl, CURLOPT_HEADERFUNCTION, on_header);
	curl_easy_setopt(h->curl, CURLOPT_HEADERDATA, h);
	rc = curl_easy_perform(h->curl);
	curl_slist_free_all(list);
	talloc_free(url);
	if (rc != CURLE_OK) {
		OC_DEBUG(3, "DAV backend: %s failed: %s\n", method, curl_easy_strerror(rc));
		free(out->p);
		out->p = NULL;
		return MAPISTORE_ERR_CONN_REFUSED;
	}
	curl_easy_getinfo(h->curl, CURLINFO_RESPONSE_CODE, status);
	return MAPISTORE_SUCCESS;
}

/* ---- multistatus parsing ---- */

struct resp {
	char	*href, *etag, *displayname, *token, *data, *lastmod;
	char	*princ, **addrs;	/* current-user-principal href; calendar-user-address-set hrefs */
	char	*outbox;		/* schedule-outbox-URL href */
	size_t	naddr;
	bool	book, dir, cal, has_set, vevent, vtodo;
	int	status;
};

struct pst {
	XML_Parser	p;
	TALLOC_CTX	*mem;
	struct resp	*r;
	size_t		n;
	char		*token;		/* of the multistatus itself */
	struct resp	cur, ps;
	int		ps_status, bad;
	bool		in_resp, in_ps, in_rt, in_cup, in_cuas, in_obx, in_set, err;
	const char	*collect;	/* element whose text is gathered */
	char		*text;
	size_t		tlen;
};

static const char *const leaves[] = {
	NS_DAV "href", NS_DAV "status", NS_DAV "getetag", NS_DAV "displayname", NS_DAV "sync-token",
	NS_CARD "address-data", NS_CAL "calendar-data", NS_DAV "getlastmodified", NULL
};

static void XMLCALL on_doctype(void *ud, const XML_Char *n, const XML_Char *s, const XML_Char *p, int i)
{
	struct pst *s2 = ud;
	s2->err = true;
	XML_StopParser(s2->p, XML_FALSE);
}

static void XMLCALL on_start(void *ud, const XML_Char *name, const XML_Char **attrs)
{
	struct pst *s = ud;
	int i;

	if (!strcmp(name, NS_DAV "response")) {
		memset(&s->cur, 0, sizeof s->cur);
		s->in_resp = true;
	} else if (!strcmp(name, NS_DAV "propstat")) {
		memset(&s->ps, 0, sizeof s->ps);
		s->ps_status = 0;
		s->in_ps = true;
	} else if (!strcmp(name, NS_DAV "resourcetype")) {
		s->in_rt = true;
	} else if (s->in_rt && !strcmp(name, NS_CARD "addressbook")) {
		s->ps.book = true;
	} else if (s->in_rt && !strcmp(name, NS_CARD "directory")) {
		s->ps.dir = true;
	} else if (s->in_rt && !strcmp(name, NS_CAL "calendar")) {
		s->ps.cal = true;
	} else if (!strcmp(name, NS_DAV "current-user-principal")) {
		s->in_cup = true;
	} else if (!strcmp(name, NS_CAL "calendar-user-address-set")) {
		s->in_cuas = true;
	} else if (!strcmp(name, NS_CAL "schedule-outbox-URL")) {
		s->in_obx = true;
	} else if (!strcmp(name, NS_CAL "supported-calendar-component-set")) {
		s->in_set = true;
		s->ps.has_set = true;
	} else if (s->in_set && !strcmp(name, NS_CAL "comp")) {
		for (i = 0; attrs[i]; i += 2) {
			if (!strcmp(attrs[i], "name") && !strcasecmp(attrs[i + 1], "VEVENT")) s->ps.vevent = true;
			if (!strcmp(attrs[i], "name") && !strcasecmp(attrs[i + 1], "VTODO")) s->ps.vtodo = true;
		}
	} else if (!s->collect) {
		for (i = 0; leaves[i]; i++) {
			if (!strcmp(name, leaves[i])) {
				s->collect = leaves[i];
				s->tlen = 0;
				break;
			}
		}
	}
}

static void XMLCALL on_text(void *ud, const XML_Char *txt, int len)
{
	struct pst *s = ud;

	if (!s->collect) return;
	if (s->tlen + len > DAV_MAX_TEXT) {
		s->err = true;
		XML_StopParser(s->p, XML_FALSE);
		return;
	}
	s->text = talloc_realloc(s->mem, s->text, char, s->tlen + len + 1);
	if (!s->text) {
		s->err = true;
		XML_StopParser(s->p, XML_FALSE);
		return;
	}
	memcpy(s->text + s->tlen, txt, len);
	s->tlen += len;
}

static void leaf_done(struct pst *s, const char *name)
{
	char *v = talloc_strndup(s->mem, s->text ? s->text : "", s->tlen);
	int code = 0;

	if (!v) { s->err = true; return; }
	if (name == leaves[0] && s->in_cup) {
		s->ps.princ = v;
	} else if (name == leaves[0] && s->in_obx) {
		s->ps.outbox = v;
	} else if (name == leaves[0] && s->in_cuas) {
		s->ps.addrs = talloc_realloc(s->mem, s->ps.addrs, char *, s->ps.naddr + 1);
		if (!s->ps.addrs) { s->err = true; return; }
		s->ps.addrs[s->ps.naddr++] = v;
	} else if (name == leaves[0]) {
		if (s->in_resp && !s->cur.href) s->cur.href = v;
	} else if (name == leaves[1]) {
		sscanf(v, "%*s %d", &code);
		if (s->in_ps) s->ps_status = code;
		else if (s->in_resp) s->cur.status = code;
	} else if (name == leaves[2]) {
		s->ps.etag = v;
	} else if (name == leaves[3]) {
		s->ps.displayname = v;
	} else if (name == leaves[4]) {
		if (s->in_ps) s->ps.token = v;
		else if (!s->in_resp) s->token = v;
	} else if (name == leaves[7]) {
		s->ps.lastmod = v;
	} else {
		s->ps.data = v;
	}
}

static void XMLCALL on_end(void *ud, const XML_Char *name)
{
	struct pst *s = ud;

	if (s->collect && !strcmp(name, s->collect)) {
		leaf_done(s, s->collect);
		s->collect = NULL;
	} else if (!strcmp(name, NS_DAV "resourcetype")) {
		s->in_rt = false;
	} else if (!strcmp(name, NS_DAV "current-user-principal")) {
		s->in_cup = false;
	} else if (!strcmp(name, NS_CAL "calendar-user-address-set")) {
		s->in_cuas = false;
	} else if (!strcmp(name, NS_CAL "schedule-outbox-URL")) {
		s->in_obx = false;
	} else if (!strcmp(name, NS_CAL "supported-calendar-component-set")) {
		s->in_set = false;
	} else if (!strcmp(name, NS_DAV "propstat")) {
		s->in_ps = false;
		if (!s->ps_status || (s->ps_status >= 200 && s->ps_status < 300)) {
			if (s->ps.etag) s->cur.etag = s->ps.etag;
			if (s->ps.displayname) s->cur.displayname = s->ps.displayname;
			if (s->ps.token && *s->ps.token) s->cur.token = s->ps.token;
			if (s->ps.data) s->cur.data = s->ps.data;
			if (s->ps.lastmod) s->cur.lastmod = s->ps.lastmod;
			s->cur.book |= s->ps.book;
			s->cur.dir |= s->ps.dir;
			s->cur.cal |= s->ps.cal;
			s->cur.has_set |= s->ps.has_set;
			s->cur.vevent |= s->ps.vevent;
			s->cur.vtodo |= s->ps.vtodo;
			if (s->ps.princ) s->cur.princ = s->ps.princ;
			if (s->ps.outbox) s->cur.outbox = s->ps.outbox;
			if (s->ps.addrs) { s->cur.addrs = s->ps.addrs; s->cur.naddr = s->ps.naddr; }
		} else if (!s->bad) {
			s->bad = s->ps_status;
		}
	} else if (!strcmp(name, NS_DAV "response")) {
		s->in_resp = false;
		s->r = talloc_realloc(s->mem, s->r, struct resp, s->n + 1);
		if (!s->r) { s->err = true; return; }
		s->r[s->n++] = s->cur;
	}
}

/* Everything the parser returns lives in `mem`. */
static enum mapistore_error ms_parse(TALLOC_CTX *mem, const struct buf *b, struct pst *s)
{
	enum XML_Status st;

	memset(s, 0, sizeof *s);
	s->mem = mem;
	s->p = XML_ParserCreateNS(NULL, ' ');
	if (!s->p) return MAPISTORE_ERR_NO_MEMORY;
	XML_SetUserData(s->p, s);
	XML_SetElementHandler(s->p, on_start, on_end);
	XML_SetCharacterDataHandler(s->p, on_text);
	XML_SetStartDoctypeDeclHandler(s->p, on_doctype);
	st = XML_Parse(s->p, b->p ? b->p : "", b->len, 1);
	XML_ParserFree(s->p);
	return (st == XML_STATUS_OK && !s->err) ? MAPISTORE_SUCCESS : MAPISTORE_ERR_INVALID_DATA;
}

static char *xml_escape(TALLOC_CTX *mem, const char *s)
{
	char *o = talloc_strdup(mem, "");
	for (; o && *s; s++) {
		switch (*s) {
		case '&': o = talloc_strdup_append(o, "&amp;"); break;
		case '<': o = talloc_strdup_append(o, "&lt;"); break;
		case '>': o = talloc_strdup_append(o, "&gt;"); break;
		case '"': o = talloc_strdup_append(o, "&quot;"); break;
		default: o = talloc_asprintf_append(o, "%c", *s);
		}
	}
	return o;
}

static const char *const xml_hdrs[] = { "Content-Type: application/xml; charset=utf-8", NULL };
static const char *const depth1_hdrs[] = { "Content-Type: application/xml; charset=utf-8", "Depth: 1", NULL };
static const char *const depth0_hdrs[] = { "Content-Type: application/xml; charset=utf-8", "Depth: 0", NULL };

/* A request whose 207 body is parsed into s; *bad_token tells a 403/409 valid-sync-token error. */
static enum mapistore_error report(struct dav_http *h, TALLOC_CTX *mem, const char *method, const char *href,
				   const char *const *hdrs, const char *body, struct pst *s, bool *bad_token)
{
	struct buf b;
	long st;
	enum mapistore_error err;

	memset(s, 0, sizeof *s);
	err = dav_do(h, method, href, hdrs, body, &st, &b);
	if (err) return err;
	if (st == 207) {
		err = ms_parse(mem, &b, s);
	} else {
		if (bad_token && (st == 403 || st == 409) && b.p && strstr(b.p, "valid-sync-token")) *bad_token = true;
		err = status_err(st);
	}
	free(b.p);
	return err;
}

enum mapistore_error dav_list_books(struct dav_http *h, TALLOC_CTX *mem_ctx, enum dav_kind kind, struct dav_book **books, size_t *n)
{
	static const char body[] = "<?xml version=\"1.0\" encoding=\"utf-8\"?><propfind xmlns=\"DAV:\" "
		"xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><prop><resourcetype/><displayname/><sync-token/>"
		"<C:supported-calendar-component-set/></prop></propfind>";
	TALLOC_CTX *tmp = talloc_new(NULL);
	struct pst s;
	struct dav_book *out = NULL;
	size_t i, k = 0;
	char *home, *norm;
	enum mapistore_error err;

	*books = NULL;
	*n = 0;
	err = report(h, tmp, "PROPFIND", h->base_path, depth1_hdrs, body, &s, NULL);
	if (err) goto done;
	out = talloc_zero_array(mem_ctx, struct dav_book, s.n ? s.n : 1);
	home = dav_href_norm(tmp, h->base_path);
	if (!out || !home) { err = MAPISTORE_ERR_NO_MEMORY; goto done; }
	for (i = 0; i < s.n; i++) {
		struct resp *r = &s.r[i];
		/* a calendar without a component set takes every component (RFC 4791 5.2.3) */
		if (!r->href || r->dir) continue;
		if (kind == DAV_KIND_CONTACTS ? !r->book : !(r->cal && (!r->has_set || (kind == DAV_KIND_TASKS ? r->vtodo : r->vevent)))) continue;
		norm = dav_href_norm(tmp, r->href);
		if (!is_member(home, norm)) continue;
		out[k].href = talloc_strdup(out, href_path(r->href));
		out[k].segment = talloc_strdup(out, strrchr(norm, '/') + 1);
		out[k].displayname = r->displayname ? talloc_strdup(out, r->displayname) : NULL;
		out[k].sync_token = r->token ? talloc_strdup(out, r->token) : NULL;
		k++;
	}
	*books = out;
	*n = k;
done:
	talloc_free(tmp);
	return err;
}

enum mapistore_error dav_sync(struct dav_http *h, TALLOC_CTX *mem_ctx, const char *book_href, const char *token,
			      struct dav_change **changes, size_t *n, char **new_token, bool *was_full)
{
	TALLOC_CTX *tmp = talloc_new(NULL);
	struct pst s;
	struct dav_change *out;
	char *body, *book;
	size_t i, k = 0;
	enum mapistore_error err;
	bool full = !token, bad_token;

	*changes = NULL;
	*n = 0;
	*new_token = NULL;
	*was_full = false;
	for (;;) {
		char *t = token ? xml_escape(tmp, token) : talloc_strdup(tmp, "");
		body = talloc_asprintf(tmp, "<?xml version=\"1.0\" encoding=\"utf-8\"?><sync-collection xmlns=\"DAV:\">"
				       "<sync-token>%s</sync-token><sync-level>1</sync-level><prop><getetag/></prop></sync-collection>", t);
		if (!body) { err = MAPISTORE_ERR_NO_MEMORY; goto done; }
		bad_token = false;
		err = report(h, tmp, "REPORT", book_href, depth0_hdrs, body, &s, &bad_token);
		if (err && bad_token && token) {
			token = NULL;
			full = true;
			continue;
		}
		break;
	}
	if (err) goto done;
	out = talloc_zero_array(mem_ctx, struct dav_change, s.n ? s.n : 1);
	book = dav_href_norm(tmp, book_href);
	if (!out || !book) { err = MAPISTORE_ERR_NO_MEMORY; goto done; }
	for (i = 0; i < s.n; i++) {
		struct resp *r = &s.r[i];
		/* the collection itself, and anything outside it, is not a card of this book */
		if (!r->href || !is_member(book, dav_href_norm(tmp, r->href))) continue;
		if (full && r->status == 404) continue;
		out[k].href = talloc_strdup(out, href_path(r->href));
		out[k].etag = r->status == 404 ? NULL : talloc_strdup(out, r->etag ? r->etag : "");
		k++;
	}
	*changes = out;
	*n = k;
	*new_token = s.token ? talloc_strdup(mem_ctx, s.token) : NULL;
	*was_full = full;
done:
	talloc_free(tmp);
	return err;
}

enum mapistore_error dav_multiget(struct dav_http *h, TALLOC_CTX *mem_ctx, enum dav_kind kind, const char *book_href, char **hrefs, size_t n,
				  char ***bodies, char ***etags)
{
	TALLOC_CTX *tmp = talloc_new(NULL);
	struct pst s;
	char *body, *e, **bo = NULL, **et = NULL, *want, **got = NULL;
	size_t i, j;
	enum mapistore_error err;

	*bodies = NULL;
	*etags = NULL;
	body = talloc_strdup(tmp, dav_kind_ical(kind) ?
			     "<?xml version=\"1.0\" encoding=\"utf-8\"?><C:calendar-multiget xmlns=\"DAV:\" "
			     "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><prop><getetag/><C:calendar-data/></prop>" :
			     "<?xml version=\"1.0\" encoding=\"utf-8\"?><C:addressbook-multiget xmlns=\"DAV:\" "
			     "xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><prop><getetag/><C:address-data/></prop>");
	for (i = 0; body && i < n; i++) {
		e = xml_escape(tmp, href_path(hrefs[i]));
		body = e ? talloc_asprintf_append(body, "<href>%s</href>", e) : NULL;
	}
	body = body ? talloc_strdup_append(body, dav_kind_ical(kind) ? "</C:calendar-multiget>" : "</C:addressbook-multiget>") : NULL;
	if (!body) { err = MAPISTORE_ERR_NO_MEMORY; goto done; }
	err = report(h, tmp, "REPORT", book_href, xml_hdrs, body, &s, NULL);
	if (err) goto done;
	bo = talloc_zero_array(mem_ctx, char *, n ? n : 1);
	et = talloc_zero_array(mem_ctx, char *, n ? n : 1);
	got = talloc_zero_array(tmp, char *, s.n ? s.n : 1);
	if (!bo || !et || !got) { err = MAPISTORE_ERR_NO_MEMORY; goto done; }
	for (j = 0; j < s.n; j++) {
		got[j] = s.r[j].href ? dav_href_norm(tmp, s.r[j].href) : NULL;
	}
	for (i = 0; i < n; i++) {
		if (!(want = dav_href_norm(tmp, hrefs[i]))) continue;
		for (j = 0; j < s.n; j++) {
			if (!got[j] || s.r[j].status == 404 || !s.r[j].data) continue;
			if (strcmp(got[j], want)) continue;
			bo[i] = talloc_strdup(bo, s.r[j].data);
			et[i] = s.r[j].etag ? talloc_strdup(et, s.r[j].etag) : NULL;
			break;
		}
	}
	*bodies = bo;
	*etags = et;
done:
	if (err) { talloc_free(bo); talloc_free(et); }
	talloc_free(tmp);
	return err;
}

enum mapistore_error dav_get(struct dav_http *h, TALLOC_CTX *mem_ctx, const char *href, char **body, char **etag)
{
	struct buf b;
	long st;
	enum mapistore_error err = dav_do(h, "GET", href, NULL, NULL, &st, &b);

	*body = NULL;
	if (etag) *etag = NULL;
	if (err) return err;
	err = status_err(st);
	if (!err) {
		*body = talloc_strndup(mem_ctx, b.p ? b.p : "", b.len);
		if (etag && h->etag) *etag = talloc_strdup(mem_ctx, h->etag);
		if (!*body) err = MAPISTORE_ERR_NO_MEMORY;
	}
	free(b.p);
	return err;
}

/* An HTTP date (RFC 9110 "GMT"; SOGo writes a numeric offset): seconds since the epoch, 0 if unreadable. */
time_t dav_http_date(const char *v)
{
	struct tm	tm;
	const char	*end;

	memset(&tm, 0, sizeof tm);
	if (!v) return 0;
	end = strptime(v, "%a, %d %b %Y %H:%M:%S", &tm);
	if (!end) return 0;
	while (*end == ' ') end++;
	if (!strcmp(end, "GMT") || !strcmp(end, "UTC") || !strcmp(end, "Z")) return timegm(&tm);
	if ((end[0] == '+' || end[0] == '-') && strlen(end) == 5 && strspn(end + 1, "0123456789") == 4) {
		long off = ((end[1] - '0') * 10 + (end[2] - '0')) * 3600L + ((end[3] - '0') * 10 + (end[4] - '0')) * 60L;
		return timegm(&tm) - (end[0] == '-' ? -off : off);
	}
	return 0;
}

/* When the server last changed href (DAV:getlastmodified), 0 if unknown. */
time_t dav_last_modified(struct dav_http *h, const char *href)
{
	TALLOC_CTX	*tmp = talloc_new(NULL);
	struct pst	s;
	time_t		when = 0;

	if (tmp && report(h, tmp, "PROPFIND", href, depth0_hdrs,
			  "<?xml version=\"1.0\" encoding=\"utf-8\"?><propfind xmlns=\"DAV:\"><prop><getlastmodified/></prop></propfind>",
			  &s, NULL) == MAPISTORE_SUCCESS && s.n == 1) {
		when = dav_http_date(s.r[0].lastmod);
	}
	talloc_free(tmp);
	return when;
}

/* A request with a status check and no interesting body. */
static enum mapistore_error simple(struct dav_http *h, const char *method, const char *href, const char *const *hdrs,
				   const char *body)
{
	struct buf b;
	long st;
	enum mapistore_error err = dav_do(h, method, href, hdrs, body, &st, &b);

	if (err) return err;
	err = status_err(st);
	if (!err && st == 207) {	/* PROPPATCH/MKCOL report per property */
		TALLOC_CTX *tmp = talloc_new(NULL);
		struct pst s;
		if (ms_parse(tmp, &b, &s) == MAPISTORE_SUCCESS && s.bad) err = status_err(s.bad);
		talloc_free(tmp);
	}
	free(b.p);
	return err;
}

enum mapistore_error dav_put(struct dav_http *h, TALLOC_CTX *mem_ctx, const char *href, const char *body, const char *content_type,
			     const char *if_match, bool if_none_match, char **new_etag)
{
	const char *hdrs[5];
	char *ct = NULL, *im = NULL;
	int k = 0;
	enum mapistore_error err;
	TALLOC_CTX *tmp = talloc_new(NULL);

	if (new_etag) *new_etag = NULL;
	if (!header_safe(content_type) || !header_safe(if_match)) { talloc_free(tmp); return MAPISTORE_ERR_INVALID_PARAMETER; }
	ct = talloc_asprintf(tmp, "Content-Type: %s", content_type ? content_type : "text/vcard; charset=utf-8");
	hdrs[k++] = ct;
	if (if_match) { im = talloc_asprintf(tmp, "If-Match: %s", if_match); hdrs[k++] = im; }
	if (if_none_match) hdrs[k++] = "If-None-Match: *";
	hdrs[k] = NULL;
	err = simple(h, "PUT", href, hdrs, body ? body : "");
	if (!err && new_etag && h->etag && !(*new_etag = talloc_strdup(mem_ctx, h->etag))) err = MAPISTORE_ERR_NO_MEMORY;
	talloc_free(tmp);
	return err;
}

enum mapistore_error dav_delete(struct dav_http *h, const char *href, const char *if_match)
{
	const char *hdrs[2] = { NULL, NULL };
	char *im;
	enum mapistore_error err;

	if (!header_safe(if_match)) return MAPISTORE_ERR_INVALID_PARAMETER;
	if (if_match) {
		/* SOGo deletes whatever If-Match says (5.12, 204 on a stale ETag): check the current one first.
		   shortcut: an edit landing between the GET and the DELETE is lost; servers that honour If-Match close it. */
		char *body = NULL, *etag = NULL;

		err = dav_get(h, h, href, &body, &etag);
		if (err == MAPISTORE_SUCCESS && (!etag || strcmp(etag, if_match) != 0)) err = MAPISTORE_ERR_CONFLICT;
		talloc_free(body);
		talloc_free(etag);
		if (err != MAPISTORE_SUCCESS) return err;
	}
	im = if_match ? talloc_asprintf(h, "If-Match: %s", if_match) : NULL;
	hdrs[0] = im;
	err = simple(h, "DELETE", href, hdrs, NULL);
	talloc_free(im);
	return err;
}

enum mapistore_error dav_mkcol_book(struct dav_http *h, enum dav_kind kind, const char *href, const char *displayname)
{
	TALLOC_CTX *tmp = talloc_new(NULL);
	char *name = xml_escape(tmp, displayname), *body;
	enum mapistore_error err = MAPISTORE_ERR_NO_MEMORY;

	if (name && dav_kind_ical(kind)) {
		body = talloc_asprintf(tmp, "<?xml version=\"1.0\" encoding=\"utf-8\"?><C:mkcalendar xmlns=\"DAV:\" "
			"xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><set><prop><displayname>%s</displayname></prop></set></C:mkcalendar>", name);
		if (body) err = simple(h, "MKCALENDAR", href, xml_hdrs, body);
		talloc_free(tmp);
		return err;
	}
	body = name ? talloc_asprintf(tmp, "<?xml version=\"1.0\" encoding=\"utf-8\"?><mkcol xmlns=\"DAV:\" "
		"xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><set><prop><resourcetype><collection/><C:addressbook/>"
		"</resourcetype><displayname>%s</displayname></prop></set></mkcol>", name) : NULL;
	if (body) err = simple(h, "MKCOL", href, xml_hdrs, body);
	talloc_free(tmp);
	return err;
}

enum mapistore_error dav_rename_book(struct dav_http *h, const char *href, const char *displayname)
{
	TALLOC_CTX *tmp = talloc_new(NULL);
	char *name = xml_escape(tmp, displayname), *body;
	enum mapistore_error err = MAPISTORE_ERR_NO_MEMORY;

	body = name ? talloc_asprintf(tmp, "<?xml version=\"1.0\" encoding=\"utf-8\"?><propertyupdate xmlns=\"DAV:\">"
		"<set><prop><displayname>%s</displayname></prop></set></propertyupdate>", name) : NULL;
	if (body) err = simple(h, "PROPPATCH", href, xml_hdrs, body);
	talloc_free(tmp);
	return err;
}

enum mapistore_error dav_delete_book(struct dav_http *h, const char *href)
{
	return simple(h, "DELETE", href, NULL, NULL);
}

/* A PROPFIND Depth 0 of href asking for one property; *r is the first response (NULL when none). */
static enum mapistore_error prop0(struct dav_http *h, TALLOC_CTX *mem, const char *href, const char *prop, struct pst *s)
{
	char *body = talloc_asprintf(mem, "<?xml version=\"1.0\" encoding=\"utf-8\"?><propfind xmlns=\"DAV:\" "
				     "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><prop>%s</prop></propfind>", prop);

	return body ? report(h, mem, "PROPFIND", href, depth0_hdrs, body, s, NULL) : MAPISTORE_ERR_NO_MEMORY;
}

/* The user's own calendar addresses (RFC 6638, read-only). Any failure is "none known". */
enum mapistore_error dav_user_addresses(struct dav_http *h, TALLOC_CTX *mem_ctx, char ***addrs, size_t *n)
{
	TALLOC_CTX *tmp = talloc_new(NULL);
	struct pst s;
	char *princ = NULL;
	size_t i, k = 0;

	*addrs = NULL;
	*n = 0;
	if (!tmp) return MAPISTORE_SUCCESS;
	if (prop0(h, tmp, h->base_path, "<current-user-principal/>", &s) == MAPISTORE_SUCCESS) {
		for (i = 0; i < s.n && !princ; i++) princ = s.r[i].princ;
	}
	if (!princ || prop0(h, tmp, href_path(princ), "<C:calendar-user-address-set/>", &s) != MAPISTORE_SUCCESS) goto done;
	for (i = 0; i < s.n; i++) {
		if (!s.r[i].naddr) continue;
		*addrs = talloc_zero_array(mem_ctx, char *, s.r[i].naddr);
		if (!*addrs) goto done;
		for (k = 0; k < s.r[i].naddr; k++) {
			if (!((*addrs)[k] = talloc_strdup(*addrs, s.r[i].addrs[k]))) { talloc_free(*addrs); *addrs = NULL; goto done; }
		}
		*n = k;
		break;
	}
done:
	talloc_free(tmp);
	return MAPISTORE_SUCCESS;
}

/* RFC 6638 3.2: the principal's schedule-outbox-URL, then a POST of the VFREEBUSY request to it. */
enum mapistore_error dav_freebusy(struct dav_http *h, TALLOC_CTX *mem_ctx, const char *request, char **reply)
{
	static const char *const hdrs[] = { "Content-Type: text/calendar; charset=utf-8", NULL };
	TALLOC_CTX *tmp = talloc_new(NULL);
	struct pst s;
	struct buf b;
	char *princ = NULL, *outbox = NULL;
	enum mapistore_error err;
	long st;
	size_t i;

	*reply = NULL;
	if (!tmp) return MAPISTORE_ERR_NO_MEMORY;
	err = prop0(h, tmp, h->base_path, "<current-user-principal/>", &s);
	for (i = 0; !err && i < s.n && !princ; i++) princ = s.r[i].princ;
	if (!err && !princ) err = MAPISTORE_ERR_NOT_FOUND;
	if (!err) err = prop0(h, tmp, href_path(princ), "<C:schedule-outbox-URL/>", &s);
	for (i = 0; !err && i < s.n && !outbox; i++) outbox = s.r[i].outbox;
	if (!err && !outbox) err = MAPISTORE_ERR_NOT_FOUND;
	if (!err) err = dav_do(h, "POST", href_path(outbox), hdrs, request, &st, &b);
	if (!err) {
		err = status_err(st);
		if (!err && !(*reply = talloc_strndup(mem_ctx, b.p ? b.p : "", b.len))) err = MAPISTORE_ERR_NO_MEMORY;
		free(b.p);
	}
	talloc_free(tmp);
	return err;
}
