/*
   OpenChange Storage Abstraction Layer library
   Read-only IMAP backend: message tables and messages

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <iconv.h>

#include <libetpan/libetpan.h>

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "libmapi/libmapi_private.h"
#include "imap_backend.h"

static struct imap_draft *ensure_draft(struct imap_message *m);

/* Rows of one message table; larger mailboxes show their first (oldest) messages only.
   shortcut: a full envelope fetch per table open; page with UID ranges when mailboxes grow. */
#define MAX_TABLE_ROWS 100000
/* Header text kept per field. */
#define MAX_HEADER_TEXT 4096


/* Replaces every byte sequence that is not well-formed UTF-8 by U+FFFD, and controls other than
   tab, CR and LF by spaces. */
_PUBLIC_ char *imap_utf8_clean(TALLOC_CTX *mem_ctx, const char *s, size_t len)
{
	const unsigned char	*p = (const unsigned char *) s;
	char			*out;
	size_t			i = 0, n = 0;

	out = talloc_array(mem_ctx, char, len * 3 + 1);
	if (!out) {
		return NULL;
	}
	while (i < len) {
		unsigned char c = p[i];
		size_t need = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : 9;
		uint32_t cp = need == 0 ? c : need == 1 ? (c & 0x1F) : need == 2 ? (c & 0x0F) : (c & 0x07);
		size_t k;

		if (need == 0) {
			out[n++] = ((c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c == 0x7F) ? ' ' : c;
			i++;
			continue;
		}
		for (k = 1; need != 9 && k <= need; k++) {
			if (i + k >= len || (p[i + k] & 0xC0) != 0x80) {
				break;
			}
			cp = (cp << 6) | (p[i + k] & 0x3F);
		}
		if (need == 9 || k <= need || (need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
		    (need == 3 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp <= 0xDFFF)) {
			memcpy(out + n, "\xEF\xBF\xBD", 3);
			n += 3;
			i++;
			continue;
		}
		memcpy(out + n, p + i, need + 1);
		n += need + 1;
		i += need + 1;
	}
	out[n] = '\0';
	return out;
}

/* An RFC 2047 header value as UTF-8; raw 8-bit text is read as UTF-8 (then cleaned). */
_PUBLIC_ char *imap_decode_header(TALLOC_CTX *mem_ctx, const char *raw)
{
	char	*decoded = NULL, *out;
	size_t	idx = 0;

	if (!raw) {
		return NULL;
	}
	/* Only encoded words need decoding; libetpan's conversion drops invalid raw bytes silently. */
	if (strstr(raw, "=?") && mailmime_encoded_phrase_parse("utf-8", raw, strlen(raw), &idx, "utf-8", &decoded) == MAILIMF_NO_ERROR && decoded) {
		out = imap_utf8_clean(mem_ctx, decoded, MIN(strlen(decoded), MAX_HEADER_TEXT));
		free(decoded);
		return out;
	}
	return imap_utf8_clean(mem_ctx, raw, MIN(strlen(raw), MAX_HEADER_TEXT));
}

static time_t date_to_time(int year, int month, int day, int hour, int min, int sec, int zone)
{
	struct tm	tm;
	time_t		t;
	int		offset;

	if (year < 1970 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31 ||
	    hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 60 || zone < -2359 || zone > 2359) {
		return 0;
	}
	memset(&tm, 0, sizeof tm);
	tm.tm_year = year - 1900;
	tm.tm_mon = month - 1;
	tm.tm_mday = day;
	tm.tm_hour = hour;
	tm.tm_min = min;
	tm.tm_sec = sec;
	t = timegm(&tm);
	offset = (zone / 100) * 3600 + (zone % 100) * 60;
	return t == (time_t) -1 ? 0 : t - offset;
}

static time_t header_date(const char *raw)
{
	struct mailimf_date_time	*dt = NULL;
	size_t				idx = 0;
	time_t				t;

	if (!raw || mailimf_date_time_parse(raw, strlen(raw), &idx, &dt) != MAILIMF_NO_ERROR || !dt) {
		return 0;
	}
	t = date_to_time(dt->dt_year, dt->dt_month, dt->dt_day, dt->dt_hour, dt->dt_min, dt->dt_sec, dt->dt_zone);
	mailimf_date_time_free(dt);
	return t;
}

static char *address_text(TALLOC_CTX *mem_ctx, const struct mailimap_address *a, bool want_name)
{
	char *name;

	if (!a || !a->ad_mailbox_name) {
		return NULL;
	}
	if (want_name && a->ad_personal_name && (name = imap_decode_header(mem_ctx, a->ad_personal_name)) && name[0]) {
		return name;
	}
	name = talloc_asprintf(mem_ctx, "%s%s%s", a->ad_mailbox_name, a->ad_host_name ? "@" : "",
			       a->ad_host_name ? a->ad_host_name : "");
	return name ? imap_utf8_clean(mem_ctx, name, MIN(strlen(name), MAX_HEADER_TEXT)) : NULL;
}

/* PidTagDisplayTo/Cc: the recipients' names (their address when unnamed), joined by "; ". */
static char *display_list(TALLOC_CTX *mem_ctx, clist *list)
{
	clistiter	*it;
	char		*out = NULL;

	for (it = list ? clist_begin(list) : NULL; it; it = clist_next(it)) {
		char *one = address_text(mem_ctx, clist_content(it), true);

		if (!one) {
			continue;
		}
		out = out ? talloc_asprintf_append_buffer(out, "; %s", one) : talloc_strdup(mem_ctx, one);
	}
	return out ? out : talloc_strdup(mem_ctx, "");
}

static bool part_is_attachment(const struct mailimap_body_type_1part *p)
{
	const struct mailimap_body_ext_1part *ext = p->bd_ext_1part;

	if (ext && ext->bd_disposition && ext->bd_disposition->dsp_type &&
	    strcasecmp(ext->bd_disposition->dsp_type, "attachment") == 0) {
		return true;
	}
	/* Anything that is not text (images, applications, forwarded messages) shows as an attachment. */
	return p->bd_type == MAILIMAP_BODY_TYPE_1PART_BASIC || p->bd_type == MAILIMAP_BODY_TYPE_1PART_MSG;
}

static bool has_attachment(const struct mailimap_body *b, int depth)
{
	clistiter *it;

	if (!b || depth > 16) {
		return false;
	}
	if (b->bd_type == MAILIMAP_BODY_1PART) {
		/* A single-part message is the body itself, unless it is not text. */
		return depth > 0 ? part_is_attachment(b->bd_data.bd_body_1part)
			: b->bd_data.bd_body_1part->bd_type == MAILIMAP_BODY_TYPE_1PART_BASIC;
	}
	for (it = clist_begin(b->bd_data.bd_body_mpart->bd_list); it; it = clist_next(it)) {
		const struct mailimap_body *child = clist_content(it);

		if (child->bd_type == MAILIMAP_BODY_MPART ? has_attachment(child, depth + 1)
		    : part_is_attachment(child->bd_data.bd_body_1part)) {
			return true;
		}
	}
	return false;
}

static void read_flags(struct imap_message_row *row, const struct mailimap_msg_att_dynamic *dyn)
{
	clistiter *it;

	for (it = dyn && dyn->att_list ? clist_begin(dyn->att_list) : NULL; it; it = clist_next(it)) {
		const struct mailimap_flag_fetch *ff = clist_content(it);

		if (!ff || ff->fl_type != MAILIMAP_FLAG_FETCH_OTHER || !ff->fl_flag) {
			continue;
		}
		switch (ff->fl_flag->fl_type) {
		case MAILIMAP_FLAG_SEEN:	row->seen = true; break;
		case MAILIMAP_FLAG_FLAGGED:	row->flagged = true; break;
		case MAILIMAP_FLAG_ANSWERED:	row->answered = true; break;
		case MAILIMAP_FLAG_DRAFT:	row->draft = true; break;
		case MAILIMAP_FLAG_DELETED:	row->deleted = true; break;
		default: break;
		}
	}
}

static void add_recipients(TALLOC_CTX *mem_ctx, struct imap_message_row *row, clist *list, enum ulRecipClass type)
{
	clistiter *it;

	for (it = list ? clist_begin(list) : NULL; it; it = clist_next(it)) {
		const struct mailimap_address *a = clist_content(it);
		struct imap_recipient *r;
		char *address = address_text(mem_ctx, a, false);

		if (!address) {
			continue; /* group syntax markers carry no mailbox */
		}
		r = talloc_realloc(mem_ctx, row->recipients, struct imap_recipient, row->recipient_count + 1);
		if (!r) {
			return;
		}
		row->recipients = r;
		r[row->recipient_count].type = type;
		r[row->recipient_count].address = address;
		r[row->recipient_count].name = address_text(mem_ctx, a, true);
		row->recipient_count++;
	}
}

static void read_envelope(TALLOC_CTX *mem_ctx, struct imap_message_row *row, const struct mailimap_envelope *env,
			  bool want_recipients)
{
	const struct mailimap_address *from = NULL;

	if (!env) {
		return;
	}
	row->subject = imap_decode_header(mem_ctx, env->env_subject);
	row->date = header_date(env->env_date);
	row->message_id = env->env_message_id ? imap_utf8_clean(mem_ctx, env->env_message_id, strlen(env->env_message_id)) : NULL;
	if (env->env_from && env->env_from->frm_list && clist_begin(env->env_from->frm_list)) {
		from = clist_content(clist_begin(env->env_from->frm_list));
	}
	row->from_name = address_text(mem_ctx, from, true);
	row->from_address = address_text(mem_ctx, from, false);
	row->display_to = display_list(mem_ctx, env->env_to ? env->env_to->to_list : NULL);
	row->display_cc = display_list(mem_ctx, env->env_cc ? env->env_cc->cc_list : NULL);
	if (want_recipients) {
		add_recipients(mem_ctx, row, env->env_to ? env->env_to->to_list : NULL, MAPI_TO);
		add_recipients(mem_ctx, row, env->env_cc ? env->env_cc->cc_list : NULL, MAPI_CC);
		add_recipients(mem_ctx, row, env->env_bcc ? env->env_bcc->bcc_list : NULL, MAPI_BCC);
	}
}

/* A forwarded message's header fields: a stored message's come from ENVELOPE instead. */
static char *mailbox_text(TALLOC_CTX *mem_ctx, const struct mailimf_mailbox *mb, bool want_name)
{
	char *name;

	if (!mb || !mb->mb_addr_spec) {
		return NULL;
	}
	if (want_name && mb->mb_display_name && (name = imap_decode_header(mem_ctx, mb->mb_display_name)) && name[0]) {
		return name;
	}
	return imap_utf8_clean(mem_ctx, mb->mb_addr_spec, MIN(strlen(mb->mb_addr_spec), MAX_HEADER_TEXT));
}

static void add_mailbox(TALLOC_CTX *mem_ctx, struct imap_message_row *row, const struct mailimf_mailbox *mb,
			enum ulRecipClass type, char **display)
{
	struct imap_recipient	*r;
	char			*address = mailbox_text(mem_ctx, mb, false), *name = mailbox_text(mem_ctx, mb, true);

	if (!address || !name || !(r = talloc_realloc(mem_ctx, row->recipients, struct imap_recipient, row->recipient_count + 1))) {
		return;
	}
	row->recipients = r;
	r[row->recipient_count].type = type;
	r[row->recipient_count].address = address;
	r[row->recipient_count].name = name;
	row->recipient_count++;
	*display = *display ? talloc_asprintf_append_buffer(*display, "; %s", name) : talloc_strdup(mem_ctx, name);
}

static void add_address_list(TALLOC_CTX *mem_ctx, struct imap_message_row *row, const struct mailimf_address_list *list,
			     enum ulRecipClass type, char **display)
{
	clistiter *it, *g;

	for (it = list && list->ad_list ? clist_begin(list->ad_list) : NULL; it; it = clist_next(it)) {
		const struct mailimf_address *a = clist_content(it);

		if (a->ad_type == MAILIMF_ADDRESS_MAILBOX) {
			add_mailbox(mem_ctx, row, a->ad_data.ad_mailbox, type, display);
		} else if (a->ad_type == MAILIMF_ADDRESS_GROUP && a->ad_data.ad_group->grp_mb_list) {
			for (g = clist_begin(a->ad_data.ad_group->grp_mb_list->mb_list); g; g = clist_next(g)) {
				add_mailbox(mem_ctx, row, clist_content(g), type, display);
			}
		}
	}
}

static void read_fields(TALLOC_CTX *mem_ctx, struct imap_message_row *row, const struct mailimf_fields *fields)
{
	const struct mailimf_date_time	*dt;
	const struct mailimf_mailbox_list *from;
	clistiter			*it;
	char				*v;

	for (it = fields && fields->fld_list ? clist_begin(fields->fld_list) : NULL; it; it = clist_next(it)) {
		const struct mailimf_field *f = clist_content(it);

		switch (f->fld_type) {
		case MAILIMF_FIELD_SUBJECT:
			row->subject = imap_decode_header(mem_ctx, f->fld_data.fld_subject->sbj_value);
			break;
		case MAILIMF_FIELD_ORIG_DATE:
			dt = f->fld_data.fld_orig_date->dt_date_time;
			row->date = row->internal = date_to_time(dt->dt_year, dt->dt_month, dt->dt_day, dt->dt_hour, dt->dt_min,
								 dt->dt_sec, dt->dt_zone);
			break;
		case MAILIMF_FIELD_MESSAGE_ID:
			v = f->fld_data.fld_message_id->mid_value;
			v = v ? talloc_asprintf(mem_ctx, "<%s>", v) : NULL;
			row->message_id = v ? imap_utf8_clean(mem_ctx, v, strlen(v) < MAX_HEADER_TEXT ? strlen(v) : MAX_HEADER_TEXT) : NULL;
			break;
		case MAILIMF_FIELD_FROM:
			from = f->fld_data.fld_from->frm_mb_list;
			if (from && from->mb_list && clist_begin(from->mb_list)) {
				row->from_name = mailbox_text(mem_ctx, clist_content(clist_begin(from->mb_list)), true);
				row->from_address = mailbox_text(mem_ctx, clist_content(clist_begin(from->mb_list)), false);
			}
			break;
		case MAILIMF_FIELD_TO:
			add_address_list(mem_ctx, row, f->fld_data.fld_to->to_addr_list, MAPI_TO, &row->display_to);
			break;
		case MAILIMF_FIELD_CC:
			add_address_list(mem_ctx, row, f->fld_data.fld_cc->cc_addr_list, MAPI_CC, &row->display_cc);
			break;
		default:
			break;
		}
	}
	if (!row->display_to) row->display_to = talloc_strdup(mem_ctx, "");
	if (!row->display_cc) row->display_cc = talloc_strdup(mem_ctx, "");
}

static void read_static(TALLOC_CTX *mem_ctx, struct imap_message_row *row, const struct mailimap_msg_att_static *st,
			bool want_recipients)
{
	const struct mailimap_date_time *d;

	switch (st->att_type) {
	case MAILIMAP_MSG_ATT_UID:
		row->uid = st->att_data.att_uid;
		break;
	case MAILIMAP_MSG_ATT_RFC822_SIZE:
		row->size = st->att_data.att_rfc822_size;
		break;
	case MAILIMAP_MSG_ATT_INTERNALDATE:
		d = st->att_data.att_internal_date;
		if (d) {
			row->internal = date_to_time(d->dt_year, d->dt_month, d->dt_day, d->dt_hour, d->dt_min, d->dt_sec, d->dt_zone);
		}
		break;
	case MAILIMAP_MSG_ATT_ENVELOPE:
		read_envelope(mem_ctx, row, st->att_data.att_env, want_recipients);
		break;
	case MAILIMAP_MSG_ATT_BODYSTRUCTURE:
		row->has_attachments = has_attachment(st->att_data.att_bodystructure, 0);
		break;
	default:
		break;
	}
}

_PUBLIC_ char *imap_message_uri(TALLOC_CTX *mem_ctx, struct imap_folder *f, uint32_t uidvalidity, uint32_t uid)
{
	char *folder_uri = imap_uri(mem_ctx, f->ctx->username, f->mailbox, imap_context_delimiter(f->ctx));

	return folder_uri ? talloc_asprintf_append_buffer(folder_uri, "%u_%u", uidvalidity, uid) : NULL;
}

/* UID FETCH `set` of the envelope, flags, size, dates and structure: one row per message, each
   with its message ID from imap://<user>/<folder>/<uidvalidity>_<uid>. */
static enum mapistore_error fetch_rows(TALLOC_CTX *mem_ctx, struct imap_folder *f, uint32_t uidvalidity,
				       struct mailimap_set *set, bool want_recipients,
				       struct imap_message_row **rowsp, uint32_t *countp)
{
	struct imap_conn		*conn = imap_context_conn(f->ctx);
	struct mailimap_fetch_type	*ft;
	struct imap_message_row		*rows;
	clist				*result = NULL;
	clistiter			*it;
	uint32_t			n = 0;
	int				r;

	*rowsp = NULL;
	*countp = 0;
	ft = mailimap_fetch_type_new_fetch_att_list_empty();
	if (!conn || !ft ||
	    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_uid()) != MAILIMAP_NO_ERROR ||
	    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_flags()) != MAILIMAP_NO_ERROR ||
	    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_rfc822_size()) != MAILIMAP_NO_ERROR ||
	    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_internaldate()) != MAILIMAP_NO_ERROR ||
	    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_envelope()) != MAILIMAP_NO_ERROR ||
	    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_bodystructure()) != MAILIMAP_NO_ERROR) {
		if (ft) mailimap_fetch_type_free(ft);
		return conn ? MAPISTORE_ERR_NO_MEMORY : MAPISTORE_ERR_CONN_REFUSED;
	}
	r = imap_conn_check(conn, mailimap_uid_fetch(imap_conn_session(conn), set, ft, &result));
	mailimap_fetch_type_free(ft);
	if (r != MAILIMAP_NO_ERROR) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	rows = talloc_zero_array(mem_ctx, struct imap_message_row, clist_count(result) ? clist_count(result) : 1);
	if (!rows) {
		mailimap_fetch_list_free(result);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	for (it = clist_begin(result); it && n < MAX_TABLE_ROWS; it = clist_next(it)) {
		const struct mailimap_msg_att *att = clist_content(it);
		struct imap_message_row *row = &rows[n];
		clistiter *ai;
		char *uri;

		for (ai = att && att->att_list ? clist_begin(att->att_list) : NULL; ai; ai = clist_next(ai)) {
			const struct mailimap_msg_att_item *item = clist_content(ai);

			if (item->att_type == MAILIMAP_MSG_ATT_ITEM_DYNAMIC) {
				read_flags(row, item->att_data.att_dyn);
			} else if (item->att_type == MAILIMAP_MSG_ATT_ITEM_STATIC && item->att_data.att_static) {
				read_static(rows, row, item->att_data.att_static, want_recipients);
			}
		}
		if (row->uid == 0) {
			/* An unsolicited FETCH (a flag change) without UID: not a row, and not the next one's. */
			memset(row, 0, sizeof *row);
			continue;
		}
		row->uidvalidity = uidvalidity;
		uri = imap_message_uri(rows, f, uidvalidity, row->uid);
		if (!uri || imap_fmid_for_uri(f->ctx, uri, &row->mid) != MAPISTORE_SUCCESS) {
			mailimap_fetch_list_free(result);
			talloc_free(rows);
			return MAPISTORE_ERR_NO_MEMORY;
		}
		talloc_free(uri);
		n++;
	}
	mailimap_fetch_list_free(result);
	*rowsp = rows;
	*countp = n;
	return MAPISTORE_SUCCESS;
}

_PUBLIC_ enum mapistore_error imap_message_table_load(struct imap_table *t)
{
	struct imap_folder	*f = t->folder;
	struct imap_conn	*conn = imap_context_conn(f->ctx);
	struct mailimap_set	*set;
	struct imap_status	st;
	enum mapistore_error	ret;
	uint32_t		i, n;

	if (!conn || imap_examine(conn, f->mailbox, &st) != MAPISTORE_SUCCESS) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	t->uidvalidity = st.uidvalidity;
	t->row_count = 0;
	if (st.messages == 0) {
		return MAPISTORE_SUCCESS;
	}
	set = mailimap_set_new_interval(1, 0);
	if (!set) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	ret = fetch_rows(t, f, t->uidvalidity, set, false, &t->rows, &t->row_count);
	mailimap_set_free(set);
	/* \Deleted but not expunged (SOGo's ActiveSync deletes so) is gone, as webmail and phones show it.
	   shortcut: PidTagContentCount still counts them (STATUS MESSAGES); SEARCH UNDELETED if Outlook needs it exact */
	for (i = n = 0; ret == MAPISTORE_SUCCESS && i < t->row_count; i++) {
		if (!t->rows[i].deleted) {
			t->rows[n++] = t->rows[i];
		}
	}
	if (ret == MAPISTORE_SUCCESS) {
		t->row_count = n;
	}
	return ret;
}

/* Message IDs handed out for UIDs that are gone (expunged, or moved out in another client).
   Stateless: every UID below UIDNEXT missing from the mailbox is looked up in the indexing,
   and emsmdb keeps only the IDs the client holds (IdsetGiven). */
#define MAX_DELETED_LOOKUPS 5000 /* shortcut: only the newest gaps are checked, keep per-folder state if mailboxes with huge expunge histories need it */
static enum mapistore_error get_deleted_fmids(void *folder, TALLOC_CTX *mem_ctx, enum mapistore_table_type type,
					      uint64_t since, struct UI8Array_r **idsp, uint64_t *cnp)
{
	struct imap_folder	*f = folder;
	struct imap_conn	*conn;
	struct imap_status	st;
	struct mailimap_search_key *key;
	struct UI8Array_r	*ids;
	clist			*found = NULL;
	clistiter		*it;
	uint8_t			*present;
	uint32_t		uid, lookups = 0;
	char			*uri, *state;
	time_t			when;
	int			r;

	if (!f || f->type != IMAP_OBJ_FOLDER || !idsp || !cnp) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	ids = talloc_zero(mem_ctx, struct UI8Array_r);
	if (!ids) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	*idsp = ids;
	if (type != MAPISTORE_MESSAGE_TABLE) {
		return MAPISTORE_SUCCESS;
	}
	conn = imap_context_conn(f->ctx);
	if (!conn || imap_examine(conn, f->mailbox, &st) != MAPISTORE_SUCCESS) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	present = talloc_zero_array(ids, uint8_t, st.uidnext ? st.uidnext : 1);
	/* a message flagged \Deleted and not expunged is gone too (left out of the table) */
	key = mailimap_search_key_new(MAILIMAP_SEARCH_KEY_UNDELETED, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
				      NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL);
	if (!present || !key) {
		if (key) mailimap_search_key_free(key);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	r = imap_conn_check(conn, mailimap_uid_search(imap_conn_session(conn), NULL, key, &found));
	mailimap_search_key_free(key);
	if (r != MAILIMAP_NO_ERROR) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	for (it = clist_begin(found); it; it = clist_next(it)) {
		uint32_t *u = clist_content(it);
		if (u && *u < st.uidnext) {
			present[*u] = 1;
		}
	}
	mailimap_search_result_free(found);
	for (uid = st.uidnext ? st.uidnext - 1 : 0; uid > 0 && lookups < MAX_DELETED_LOOKUPS; uid--) {
		bool soft_deleted = false;
		uint64_t mid;

		if (present[uid]) {
			continue;
		}
		lookups++;
		uri = imap_message_uri(ids, f, st.uidvalidity, uid);
		if (uri && f->ctx->ictx->get_fmid(f->ctx->ictx, f->ctx->username, uri, false, &mid, &soft_deleted) == MAPISTORE_SUCCESS) {
			ids->lpui8 = talloc_realloc(ids, ids->lpui8, uint64_t, ids->cValues + 1);
			if (!ids->lpui8) {
				return MAPISTORE_ERR_NO_MEMORY;
			}
			ids->lpui8[ids->cValues++] = mid;
		}
		talloc_free(uri);
	}
	/* The change that carries the deletions: renewed whenever the mailbox state moves. */
	uri = imap_uri(ids, f->ctx->username, f->mailbox, imap_context_delimiter(f->ctx));
	state = talloc_asprintf(ids, "deleted %u %u %u", st.uidvalidity, st.uidnext, st.messages);
	uri = uri ? talloc_asprintf_append_buffer(uri, "#deleted") : NULL;
	if (!uri || !state || imap_change_number(f->ctx, uri, state, cnp, &when) != MAPISTORE_SUCCESS) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	return MAPISTORE_SUCCESS;
}

static struct FILETIME *filetime(TALLOC_CTX *mem_ctx, time_t t)
{
	struct FILETIME	*ft;
	uint64_t	nt;

	if (t <= 0) {
		return NULL;
	}
	ft = talloc(mem_ctx, struct FILETIME);
	if (ft) {
		nt = ((uint64_t) t + 11644473600ULL) * 10000000ULL;
		ft->dwLowDateTime = (uint32_t) nt;
		ft->dwHighDateTime = (uint32_t) (nt >> 32);
	}
	return ft;
}

static char *dup_or_empty(TALLOC_CTX *mem_ctx, const char *s)
{
	return talloc_strdup(mem_ctx, s ? s : "");
}

static const uint8_t one_off_uid[16] = {
	0x81, 0x2B, 0x1F, 0xA4, 0xBE, 0xA3, 0x10, 0x19, 0x9D, 0x6E, 0x00, 0xDD, 0x01, 0x0F, 0x54, 0x02,
};

/* One property of a message row (plan Decision 5); NULL when the message has no such value. */
/* A one-off EntryID (MS-OXCDATA 2.2.5.1): display name and SMTP address in UTF-16LE, so Outlook
   replies to the address instead of looking the name up in the address book. */
static struct Binary_r *one_off_entry_id(TALLOC_CTX *mem_ctx, const char *name, const char *address)
{
	static const uint8_t head[] = {
		0x00, 0x00, 0x00, 0x00,						/* Flags */
		0x81, 0x2B, 0x1F, 0xA4, 0xBE, 0xA3, 0x10, 0x19,			/* one_off_uid */
		0x9D, 0x6E, 0x00, 0xDD, 0x01, 0x0F, 0x54, 0x02,
		0x00, 0x00,							/* Version */
		0x01, 0x90,							/* Unicode, no rich info */
	};
	const char	*parts[3] = { name && name[0] ? name : address, "SMTP", address };
	struct Binary_r	*b;
	iconv_t		cd;
	size_t		i, cap;

	if (!address || !address[0]) {
		return NULL;
	}
	cap = sizeof head;
	for (i = 0; i < 3; i++) {
		cap += 2 * strlen(parts[i]) + 2;	/* UTF-16 never takes more units than UTF-8 bytes */
	}
	b = talloc_zero(mem_ctx, struct Binary_r);
	if (!b || !(b->lpb = talloc_array(b, uint8_t, cap))) {
		talloc_free(b);
		return NULL;
	}
	memcpy(b->lpb, head, sizeof head);
	b->cb = sizeof head;
	cd = iconv_open("UTF-16LE", "UTF-8");
	if (cd == (iconv_t) -1) {
		talloc_free(b);
		return NULL;
	}
	for (i = 0; i < 3; i++) {
		char	*in = discard_const_p(char, parts[i]), *out = (char *) b->lpb + b->cb;
		size_t	inleft = strlen(parts[i]), outleft = cap - b->cb - 2;

		iconv(cd, NULL, NULL, NULL, NULL);
		if (iconv(cd, &in, &inleft, &out, &outleft) == (size_t) -1) {
			iconv_close(cd);
			talloc_free(b);
			return NULL;
		}
		b->cb = out - (char *) b->lpb;
		b->lpb[b->cb++] = 0;
		b->lpb[b->cb++] = 0;
	}
	iconv_close(cd);
	return b;
}

_PUBLIC_ void *imap_row_value(TALLOC_CTX *mem_ctx, const struct imap_message_row *row, const struct imap_folder *f,
			      enum MAPITAGS tag)
{
	uint32_t	flags;
	uint64_t	cn;
	time_t		when;
	char		*uri, *state;

	switch (tag) {
	case PidTagChangeNumber:
	case PidTagChangeKey:
	case PidTagPredecessorChangeList:
		/* A message changes, for ICS, when its flags do (the content of an IMAP message is fixed). */
		uri = imap_message_uri(mem_ctx, (struct imap_folder *) f, row->uidvalidity, row->uid);
		state = talloc_asprintf(mem_ctx, "%d%d%d%d", row->seen, row->flagged, row->answered, row->draft);
		if (!uri || !state || imap_change_number(f->ctx, uri, state, &cn, &when) != MAPISTORE_SUCCESS) {
			return NULL;
		}
		return imap_change_value(mem_ctx, f->ctx, cn, when, tag);
	case PidTagSubject:
	case PidTagNormalizedSubject:
	case PidTagConversationTopic:
		return dup_or_empty(mem_ctx, row->subject);
	case PidTagSubjectPrefix:
		return talloc_strdup(mem_ctx, "");
	case PidTagSenderName:
	case PidTagSentRepresentingName:
		return row->from_name ? talloc_strdup(mem_ctx, row->from_name) : NULL;
	case PidTagSenderEmailAddress:
	case PidTagSentRepresentingEmailAddress:
	case PidTagSenderSmtpAddress:
	case PidTagSentRepresentingSmtpAddress:
		return row->from_address ? talloc_strdup(mem_ctx, row->from_address) : NULL;
	case PidTagSenderAddressType:
	case PidTagSentRepresentingAddressType:
		return row->from_address ? talloc_strdup(mem_ctx, "SMTP") : NULL;
	case PidTagDisplayTo:
		return dup_or_empty(mem_ctx, row->display_to);
	case PidTagDisplayCc:
		return dup_or_empty(mem_ctx, row->display_cc);
	case PidTagDisplayBcc:
		return talloc_strdup(mem_ctx, "");
	case PidTagMessageDeliveryTime:
	case PidTagLastModificationTime:
	case PidTagCreationTime:
		return filetime(mem_ctx, row->internal ? row->internal : row->date);
	case PidTagClientSubmitTime:
		return filetime(mem_ctx, row->date ? row->date : row->internal);
	case PidTagMessageSize:
		return imap_long(mem_ctx, row->size);
	case PidTagMessageFlags:
		flags = (row->seen ? MSGFLAG_READ : 0) | (row->has_attachments ? MSGFLAG_HASATTACH : 0) |
			(row->draft ? MSGFLAG_UNSENT : 0);
		return imap_long(mem_ctx, flags);
	case PidTagRead:
		return imap_bool(mem_ctx, row->seen);
	case PidTagHasAttachments:
		return imap_bool(mem_ctx, row->has_attachments);
	case PidTagMessageClass:
		return talloc_strdup(mem_ctx, "IPM.Note");
	case PidTagInternetMessageId:
		return row->message_id ? talloc_strdup(mem_ctx, row->message_id) : NULL;
	case PidTagImportance:
		return imap_long(mem_ctx, 1); /* normal */
	case PidTagSensitivity:
	case PidTagPriority:
		return imap_long(mem_ctx, 0);
	case PidTagIconIndex:
		/* Read, unread, replied (MS-OXOMSG 2.2.1.10). */
		return imap_long(mem_ctx, row->answered ? 0x105 : row->seen ? 0x100 : 0x101);
	case PidTagFlagStatus:
		return row->flagged ? imap_long(mem_ctx, 2) : NULL; /* followupFlagged */
	case PidTagSenderEntryId:
	case PidTagSentRepresentingEntryId:
		return one_off_entry_id(mem_ctx, row->from_name, row->from_address);
	case PidTagMid:
		return imap_i8(mem_ctx, row->mid);
	case PidTagFolderId:
	case PidTagParentFolderId:
		return imap_i8(mem_ctx, f->fid);
	default:
		return NULL;
	}
}

_PUBLIC_ enum mapistore_error imap_message_row(struct imap_table *t, TALLOC_CTX *mem_ctx, uint32_t row,
					       struct mapistore_property_data *data)
{
	uint16_t i;

	for (i = 0; i < t->column_count; i++) {
		data[i].data = imap_row_value(mem_ctx, &t->rows[row], t->folder, t->columns[i]);
		data[i].error = data[i].data ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
	}
	return MAPISTORE_SUCCESS;
}


/* Nested MIME parts followed; deeper ones are ignored. */
#define MAX_MIME_DEPTH 16
/* Attachments kept per message. */
#define MAX_ATTACHMENTS 256

/* `len` bytes in `charset` as UTF-8 (glibc iconv; libetpan's charconv leaks on unknown charsets).
   NULL when the charset is unknown or the text does not convert. */
static char *to_utf8(TALLOC_CTX *mem_ctx, const char *charset, const char *in, size_t len)
{
	iconv_t	cd = iconv_open("UTF-8", charset);
	char	*out, *op, *ip = (char *) in;
	size_t	il = len, ol, size;

	if (cd == (iconv_t) -1) {
		return NULL;
	}
	size = len * 4 + 1; /* any charset to UTF-8 grows at most 4x per input byte */
	out = talloc_array(mem_ctx, char, size);
	op = out;
	ol = size - 1;
	if (!out || iconv(cd, &ip, &il, &op, &ol) == (size_t) -1) {
		iconv_close(cd);
		talloc_free(out);
		return NULL;
	}
	iconv_close(cd);
	*op = '\0';
	return out;
}

/* A part's bytes after its Content-Transfer-Encoding, as UTF-8 text when `text` is set. */
static char *part_content(TALLOC_CTX *mem_ctx, struct mailmime *mime, const struct mailmime_single_fields *sf,
			  bool text, size_t *lenp)
{
	struct mailmime_data	*d = mime->mm_type == MAILMIME_SINGLE ? mime->mm_data.mm_single : mime->mm_body;
	char			*decoded = NULL, *converted = NULL, *out;
	size_t			idx = 0, len = 0;
	int			encoding = sf->fld_encoding ? sf->fld_encoding->enc_type : MAILMIME_MECHANISM_8BIT;

	if (!d || d->dt_type != MAILMIME_DATA_TEXT || !d->dt_data.dt_text.dt_data) {
		return NULL;
	}
	if (mime->mm_type != MAILMIME_SINGLE) {
		encoding = MAILMIME_MECHANISM_8BIT; /* a forwarded message is kept as it was */
	}
	if (mailmime_part_parse(d->dt_data.dt_text.dt_data, d->dt_data.dt_text.dt_length, &idx, encoding,
				&decoded, &len) != MAILIMF_NO_ERROR || !decoded) {
		return NULL;
	}
	if (!text) {
		out = talloc_memdup(mem_ctx, decoded, len ? len : 1);
		mailmime_decoded_part_free(decoded);
		*lenp = len;
		return out;
	}
	/* Unknown or broken charsets fall back to the raw bytes, cleaned as UTF-8. */
	converted = (sf->fld_content_charset && strcasecmp(sf->fld_content_charset, "utf-8") != 0)
		? to_utf8(mem_ctx, sf->fld_content_charset, decoded, len) : NULL;
	out = converted ? imap_utf8_clean(mem_ctx, converted, strlen(converted)) : imap_utf8_clean(mem_ctx, decoded, len);
	talloc_free(converted);
	mailmime_decoded_part_free(decoded);
	*lenp = out ? strlen(out) : 0;
	return out;
}

static bool is_subtype(const struct mailmime_content *ct, const char *subtype)
{
	return ct && ct->ct_subtype && strcasecmp(ct->ct_subtype, subtype) == 0;
}

static bool is_text(const struct mailmime_content *ct)
{
	return ct && ct->ct_type && ct->ct_type->tp_type == MAILMIME_TYPE_DISCRETE_TYPE &&
		ct->ct_type->tp_data.tp_discrete_type->dt_type == MAILMIME_DISCRETE_TYPE_TEXT;
}

static void add_attachment(struct imap_message *m, struct mailmime *mime, const struct mailmime_single_fields *sf)
{
	struct imap_attachment	*a;
	const struct mailmime_content *ct = mime->mm_content_type;
	const char		*name = sf->fld_disposition_filename ? sf->fld_disposition_filename : sf->fld_content_name;
	size_t			len = 0;
	uint8_t			*data;

	if (m->attachment_count >= MAX_ATTACHMENTS) {
		return;
	}
	data = (uint8_t *) part_content(m, mime, sf, false, &len);
	if (!data || len > UINT32_MAX) {
		return;
	}
	a = talloc_realloc(m, m->attachments, struct imap_attachment, m->attachment_count + 1);
	if (!a) {
		return;
	}
	m->attachments = a;
	a = &a[m->attachment_count];
	memset(a, 0, sizeof *a);
	a->type = IMAP_OBJ_ATTACHMENT;
	a->number = m->attachment_count;
	a->message = m;
	a->data = data;
	a->size = len;
	a->filename = name ? imap_decode_header(m, name)
		: talloc_strdup(m, mime->mm_type == MAILMIME_MESSAGE ? "message.eml" : "attachment");
	a->mime_type = talloc_asprintf(m, "%s/%s",
				       mime->mm_type == MAILMIME_MESSAGE ? "message" :
				       !ct || !ct->ct_type ? "application" :
				       ct->ct_type->tp_type == MAILMIME_TYPE_COMPOSITE_TYPE ? "message" :
				       ct->ct_type->tp_data.tp_discrete_type->dt_type == MAILMIME_DISCRETE_TYPE_TEXT ? "text" :
				       ct->ct_type->tp_data.tp_discrete_type->dt_type == MAILMIME_DISCRETE_TYPE_IMAGE ? "image" :
				       ct->ct_type->tp_data.tp_discrete_type->dt_type == MAILMIME_DISCRETE_TYPE_AUDIO ? "audio" :
				       ct->ct_type->tp_data.tp_discrete_type->dt_type == MAILMIME_DISCRETE_TYPE_VIDEO ? "video" :
				       "application",
				       mime->mm_type == MAILMIME_MESSAGE ? "rfc822" :
				       ct && ct->ct_subtype ? ct->ct_subtype : "octet-stream");
	a->content_id = sf->fld_id ? imap_utf8_clean(m, sf->fld_id, strlen(sf->fld_id)) : NULL;
	if (a->filename && a->mime_type) {
		m->attachment_count++;
	}
}

/* The first text/plain and text/html parts (not attachments) become the body; the rest attachments. */
static void walk_mime(struct imap_message *m, struct mailmime *mime, int depth)
{
	struct mailmime_single_fields	sf;
	clistiter			*it;
	bool				attachment;
	size_t				len;

	if (!mime || depth > MAX_MIME_DEPTH) {
		return;
	}
	memset(&sf, 0, sizeof sf);
	mailmime_single_fields_init(&sf, mime->mm_mime_fields, mime->mm_content_type);
	attachment = sf.fld_disposition && sf.fld_disposition->dsp_type &&
		sf.fld_disposition->dsp_type->dsp_type == MAILMIME_DISPOSITION_TYPE_ATTACHMENT;
	switch (mime->mm_type) {
	case MAILMIME_MULTIPLE:
		for (it = mime->mm_data.mm_multipart.mm_mp_list ? clist_begin(mime->mm_data.mm_multipart.mm_mp_list) : NULL;
		     it; it = clist_next(it)) {
			walk_mime(m, clist_content(it), depth + 1);
		}
		break;
	case MAILMIME_MESSAGE:
		if (depth == 0) {
			walk_mime(m, mime->mm_data.mm_message.mm_msg_mime, depth + 1);
		} else {
			add_attachment(m, mime, &sf);
		}
		break;
	case MAILMIME_SINGLE:
		if (!attachment && !mime->mm_content_type) {
			if (!m->body) m->body = part_content(m, mime, &sf, true, &len);
		} else if (!attachment && is_text(mime->mm_content_type) && is_subtype(mime->mm_content_type, "html") && !m->html) {
			m->html = part_content(m, mime, &sf, true, &len);
		} else if (!attachment && is_text(mime->mm_content_type) && !is_subtype(mime->mm_content_type, "html") && !m->body) {
			m->body = part_content(m, mime, &sf, true, &len);
		} else {
			add_attachment(m, mime, &sf);
		}
		break;
	default:
		break;
	}
}

/* Plain text of an HTML body: tags dropped, the common entities decoded. */
static char *html_to_text(TALLOC_CTX *mem_ctx, const char *html)
{
	static const struct { const char *entity; char c; } entities[] = {
		{ "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' }, { "&#39;", '\'' }, { "&nbsp;", ' ' },
	};
	char	*out = talloc_array(mem_ctx, char, strlen(html) + 1);
	size_t	n = 0, k;
	bool	in_tag = false;

	if (!out) {
		return NULL;
	}
	while (*html) {
		if (in_tag) {
			in_tag = *html++ != '>';
			continue;
		}
		if (*html == '<') {
			in_tag = true;
			html++;
			continue;
		}
		for (k = 0; k < sizeof entities / sizeof entities[0]; k++) {
			if (strncmp(html, entities[k].entity, strlen(entities[k].entity)) == 0) {
				break;
			}
		}
		if (k < sizeof entities / sizeof entities[0]) {
			out[n++] = entities[k].c;
			html += strlen(entities[k].entity);
		} else {
			out[n++] = *html++;
		}
	}
	out[n] = '\0';
	return out;
}

/* BODY.PEEK[] of one UID (read-only: \Seen is not set). */
static char *fetch_body(TALLOC_CTX *mem_ctx, struct imap_conn *conn, uint32_t uid, size_t *lenp)
{
	struct mailimap_fetch_type	*ft = mailimap_fetch_type_new_fetch_att_list_empty();
	struct mailimap_section		*section = mailimap_section_new(NULL);
	struct mailimap_set		*set = mailimap_set_new_single(uid);
	clist				*result = NULL;
	clistiter			*it, *ai;
	char				*out = NULL;

	if (!ft || !section || !set ||
	    mailimap_fetch_type_new_fetch_att_list_add(ft, mailimap_fetch_att_new_body_peek_section(section)) != MAILIMAP_NO_ERROR) {
		if (ft) mailimap_fetch_type_free(ft);
		else if (section) mailimap_section_free(section);
		if (set) mailimap_set_free(set);
		return NULL;
	}
	if (imap_conn_check(conn, mailimap_uid_fetch(imap_conn_session(conn), set, ft, &result)) == MAILIMAP_NO_ERROR) {
		for (it = clist_begin(result); it && !out; it = clist_next(it)) {
			const struct mailimap_msg_att *att = clist_content(it);

			for (ai = att->att_list ? clist_begin(att->att_list) : NULL; ai && !out; ai = clist_next(ai)) {
				const struct mailimap_msg_att_item *item = clist_content(ai);
				const struct mailimap_msg_att_body_section *bs;

				if (item->att_type != MAILIMAP_MSG_ATT_ITEM_STATIC || !item->att_data.att_static ||
				    item->att_data.att_static->att_type != MAILIMAP_MSG_ATT_BODY_SECTION) {
					continue;
				}
				bs = item->att_data.att_static->att_data.att_body_section;
				if (bs && bs->sec_body_part) {
					out = talloc_memdup(mem_ctx, bs->sec_body_part, bs->sec_length + 1);
					if (out) {
						out[bs->sec_length] = '\0';
						*lenp = bs->sec_length;
					}
				}
			}
		}
		mailimap_fetch_list_free(result);
	}
	mailimap_fetch_type_free(ft);
	mailimap_set_free(set);
	return out;
}

/* The header block, up to the first empty line. */
static char *header_block(TALLOC_CTX *mem_ctx, const char *raw, size_t len)
{
	const char *end = NULL;
	size_t i;

	for (i = 0; i + 3 < len && !end; i++) {
		if (memcmp(raw + i, "\r\n\r\n", 4) == 0) {
			end = raw + i + 2;
		} else if (raw[i] == '\n' && raw[i + 1] == '\n') {
			end = raw + i + 1;	/* an attached message's bytes can have bare LF */
		}
	}
	return imap_utf8_clean(mem_ctx, raw, end ? (size_t) (end - raw) : len);
}

/* The UIDVALIDITY and UID `mid` stands for in folder `f`, from the index alone (no IMAP traffic). */
_PUBLIC_ enum mapistore_error imap_mid_uid(struct imap_folder *f, TALLOC_CTX *mem_ctx, uint64_t mid,
					   uint32_t *uidvalidity, uint32_t *uid)
{
	char		*uri, *folder_uri, *raw, *end;
	bool		soft_deleted = false;
	unsigned long	v, u;

	folder_uri = imap_uri(mem_ctx, f->ctx->username, f->mailbox, imap_context_delimiter(f->ctx));
	if (!folder_uri || f->ctx->ictx->get_uri(f->ctx->ictx, f->ctx->username, mem_ctx, mid, &uri, &soft_deleted)
	    != MAPISTORE_SUCCESS || soft_deleted || strncmp(uri, folder_uri, strlen(folder_uri)) != 0) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	raw = uri + strlen(folder_uri);
	v = strtoul(raw, &end, 10);
	if (end == raw || *end != '_') {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	raw = end + 1;
	u = strtoul(raw, &end, 10);
	if (end == raw || *end || u == 0 || u > UINT32_MAX || v > UINT32_MAX) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	*uidvalidity = v;
	*uid = u;
	return MAPISTORE_SUCCESS;
}

/* Opens `mid` of folder `f`: only an ID of this folder, of the mailbox's current UIDVALIDITY,
   of a message that still exists, opens. */
_PUBLIC_ enum mapistore_error imap_folder_open_message(void *folder, TALLOC_CTX *mem_ctx, uint64_t mid, bool read_write,
						       void **message)
{
	struct imap_folder		*f = folder;
	const struct imap_settings	*settings = imap_backend_settings();
	struct imap_conn		*conn;
	struct imap_message		*m;
	struct imap_message_row		*rows;
	struct mailimap_set		*set;
	struct imap_status		st;
	struct mailmime			*mime = NULL;
	char				*raw;
	uint32_t			uidvalidity, uid;
	uint32_t			count;
	size_t				len = 0, idx = 0;
	enum mapistore_error		ret;

	if (!f || f->type != IMAP_OBJ_FOLDER || !message || !settings) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	*message = NULL;
	if (imap_mid_uid(f, mem_ctx, mid, &uidvalidity, &uid) != MAPISTORE_SUCCESS) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	conn = imap_context_conn(f->ctx);
	if (!conn || imap_examine(conn, f->mailbox, &st) != MAPISTORE_SUCCESS || st.uidvalidity != uidvalidity) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	set = mailimap_set_new_single((uint32_t) uid);
	if (!set) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	m = talloc_zero(mem_ctx, struct imap_message);
	ret = m ? fetch_rows(m, f, st.uidvalidity, set, true, &rows, &count) : MAPISTORE_ERR_NO_MEMORY;
	mailimap_set_free(set);
	if (ret != MAPISTORE_SUCCESS || count != 1 || rows[0].uid != uid) {
		talloc_free(m);
		return MAPISTORE_ERR_NOT_FOUND;
	}
	m->type = IMAP_OBJ_MESSAGE;
	m->folder = f;
	m->row = rows[0];
	if (m->row.size > settings->max_message_size) {
		m->body = talloc_asprintf(m, "[This message is too large to display here (%u bytes); open it in webmail.]\r\n",
					  m->row.size);
	} else if ((raw = fetch_body(m, conn, (uint32_t) uid, &len)) != NULL) {
		m->headers = header_block(m, raw, len);
		if (mailmime_parse(raw, len, &idx, &mime) == MAILIMF_NO_ERROR && mime) {
			walk_mime(m, mime, 0);
			mailmime_free(mime);
		}
		talloc_free(raw);
	}
	if (!m->body && m->html) {
		m->body = html_to_text(m, m->html);
	}
	if (!m->body) {
		m->body = talloc_strdup(m, "");
	}
	*message = m;
	return MAPISTORE_SUCCESS;
}

static struct Binary_r *binary(TALLOC_CTX *mem_ctx, const void *data, size_t len)
{
	struct Binary_r *b = talloc(mem_ctx, struct Binary_r);

	if (!b) {
		return NULL;
	}
	b->cb = len;
	b->lpb = len ? talloc_memdup(b, data, len) : NULL;
	return (len && !b->lpb) ? NULL : b;
}

/* A property the draft does not render, kept (a copy) so Outlook reads back what it set: a meeting
   response's search key ("An object could not be found" without it), its named properties.
   shortcut: kept while the message is open; not stored in IMAP, so a reopened draft has lost them. */
static enum mapistore_error keep_prop(struct imap_draft *d, const struct SPropValue *p)
{
	struct SPropValue	copy;
	uint32_t		i;

	if ((p->ulPropTag & 0xFFFF) == PT_ERROR || (p->ulPropTag & 0xFFFF) == PT_OBJECT) {
		return MAPISTORE_SUCCESS;
	}
	if (!d->props && !(d->props = talloc_zero(d, struct SRow))) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	mapi_copy_spropvalues(d->props, (struct SPropValue *) p, &copy, 1);
	for (i = 0; i < d->props->cValues && d->props->lpProps[i].ulPropTag != p->ulPropTag; i++);
	if (i == d->props->cValues) {
		struct SPropValue *grown = talloc_realloc(d->props, d->props->lpProps, struct SPropValue, i + 1);

		if (!grown) {
			return MAPISTORE_ERR_NO_MEMORY;
		}
		d->props->lpProps = grown;
		d->props->cValues++;
	}
	d->props->lpProps[i] = copy;
	return MAPISTORE_SUCCESS;
}

/* A kept value as a talloc chunk of its own: emsmdb talloc_reference()s every value it gets. */
static void *kept_value(TALLOC_CTX *mem_ctx, const struct imap_draft *d, enum MAPITAGS tag)
{
	union SPropValue_CTR	*v;
	struct SPropValue	copy;
	uint32_t		i;

	for (i = 0; d && d->props && i < d->props->cValues; i++) {
		struct SPropValue *p = &d->props->lpProps[i];

		if ((enum MAPITAGS) p->ulPropTag != tag) {
			continue;
		}
		if ((tag & 0xFFFF) == PT_UNICODE || (tag & 0xFFFF) == PT_STRING8) {
			return p->value.lpszW ? talloc_strdup(mem_ctx, p->value.lpszW) : NULL;
		}
		if (!(v = talloc_zero(mem_ctx, union SPropValue_CTR))) {
			return NULL;
		}
		mapi_copy_spropvalues(v, p, &copy, 1);
		*v = copy.value;
		return v;
	}
	return NULL;
}

_PUBLIC_ enum mapistore_error imap_message_properties(void *object, TALLOC_CTX *mem_ctx, uint16_t count,
						      enum MAPITAGS *tags, struct mapistore_property_data *data)
{
	struct imap_message	*m = object;
	uint16_t		i;

	for (i = 0; i < count; i++) {
		void *v = m->draft ? kept_value(mem_ctx, m->draft, tags[i]) : NULL;

		switch (v ? 0 : tags[i]) {
		case 0:
			break;
		case PidTagBody:
			v = talloc_strdup(mem_ctx, m->body);
			break;
		case PidTagHtml:
			v = m->html ? binary(mem_ctx, m->html, strlen(m->html)) : NULL;
			break;
		case PidTagNativeBody:
			v = imap_long(mem_ctx, m->html ? 3 : 1); /* HTML : plain text */
			break;
		case PidTagInternetCodepage:
			v = imap_long(mem_ctx, 65001); /* bodies are UTF-8 */
			break;
		case PidTagTransportMessageHeaders:
			v = m->headers ? talloc_strdup(mem_ctx, m->headers) : NULL;
			break;
		case PidTagHasAttachments:
			v = imap_bool(mem_ctx, m->attachment_count > 0);
			break;
		default:
			v = imap_row_value(mem_ctx, &m->row, m->folder, tags[i]);
			break;
		}
		data[i].data = v;
		data[i].error = v ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
	}
	return MAPISTORE_SUCCESS;
}

/* Recipient columns: SMTP recipients only, so emsmdb never searches the directory by name. */
static const enum MAPITAGS recipient_columns[] = {
	PidTagDisplayName, PidTagEmailAddress, PidTagAddressType, PidTagSmtpAddress, PidTagRecipientDisplayName,
	PidTagEntryId,
};
#define N_RECIPIENT_COLUMNS (sizeof recipient_columns / sizeof recipient_columns[0])

_PUBLIC_ enum mapistore_error imap_message_get_data(void *object, TALLOC_CTX *mem_ctx, struct mapistore_message **msgp)
{
	struct imap_message		*m = object;
	struct mapistore_message	*msg;
	uint32_t			i;

	if (!m || m->type != IMAP_OBJ_MESSAGE || !msgp) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	msg = talloc_zero(mem_ctx, struct mapistore_message);
	if (!msg) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	msg->subject_prefix = talloc_strdup(msg, "");
	msg->normalized_subject = talloc_strdup(msg, m->row.subject ? m->row.subject : "");
	msg->columns = talloc_zero(msg, struct SPropTagArray);
	msg->recipients = talloc_zero_array(msg, struct mapistore_message_recipient,
					    m->row.recipient_count ? m->row.recipient_count : 1);
	if (!msg->subject_prefix || !msg->normalized_subject || !msg->columns || !msg->recipients) {
		talloc_free(msg);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	msg->columns->cValues = N_RECIPIENT_COLUMNS;
	msg->columns->aulPropTag = talloc_memdup(msg->columns, recipient_columns, sizeof recipient_columns);
	for (i = 0; i < m->row.recipient_count; i++) {
		const struct imap_recipient *r = &m->row.recipients[i];
		void **d = talloc_zero_array(msg->recipients, void *, N_RECIPIENT_COLUMNS);

		if (!d) {
			talloc_free(msg);
			return MAPISTORE_ERR_NO_MEMORY;
		}
		d[0] = talloc_strdup(d, r->name);
		d[1] = talloc_strdup(d, r->address);
		d[2] = talloc_strdup(d, "SMTP");
		d[3] = talloc_strdup(d, r->address);
		d[4] = talloc_strdup(d, r->name);
		d[5] = one_off_entry_id(d, r->name, r->address);
		msg->recipients[i].type = r->type;
		msg->recipients[i].username = NULL;
		msg->recipients[i].data = d;
	}
	msg->recipients_count = m->row.recipient_count;
	*msgp = msg;
	return MAPISTORE_SUCCESS;
}

/* A forwarded message: Outlook opens it as a message of its own (RopOpenEmbeddedMessage) */
static bool is_rfc822(const struct imap_attachment *a)
{
	return a->data && a->size && a->mime_type && strcasecmp(a->mime_type, "message/rfc822") == 0;
}

/* Outlook forwarding as attachment: a new message in a draft's attachment (save_embedded renders it). */
static enum mapistore_error create_embedded_message(void *attachment, TALLOC_CTX *mem_ctx, void **embedded,
						    struct mapistore_message **msgp)
{
	struct imap_draft_attachment	*h = attachment;
	struct imap_message		*m;

	if (!h || h->type != IMAP_OBJ_DRAFT_ATTACHMENT || !embedded) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	m = talloc_zero(mem_ctx, struct imap_message);
	if (!m || !(m->draft = talloc_zero(m, struct imap_draft)) || !(m->body = talloc_strdup(m, ""))) {
		talloc_free(m);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	m->type = IMAP_OBJ_MESSAGE;
	m->folder = h->message->folder;
	m->embedded_in = h;
	m->row.draft = true;
	m->row.seen = true;
	if (msgp && imap_message_get_data(m, mem_ctx, msgp) != MAPISTORE_SUCCESS) {
		talloc_free(m);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	*embedded = m;
	return MAPISTORE_SUCCESS;
}

/* A forwarded message (a message/rfc822 attachment) as a message, read-only like received mail. */
_PUBLIC_ enum mapistore_error imap_message_open_embedded(void *attachment, TALLOC_CTX *mem_ctx, void **embedded, uint64_t *mid,
							 struct mapistore_message **msgp)
{
	struct imap_attachment	*a = attachment;
	struct imap_message	*parent, *m;
	struct mailmime		*mime = NULL;
	size_t			idx = 0;

	if (a && a->type == IMAP_OBJ_DRAFT_ATTACHMENT) {
		parent = ((struct imap_draft_attachment *) attachment)->message;
		a = imap_draft_attachment_get(attachment);
	} else {
		parent = a && a->type == IMAP_OBJ_ATTACHMENT ? a->message : NULL;
	}
	if (!a || !parent || !embedded) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (!is_rfc822(a)) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	m = talloc_zero(mem_ctx, struct imap_message);
	if (!m) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	m->type = IMAP_OBJ_MESSAGE;
	m->folder = parent->folder;
	m->row.size = a->size;
	m->row.seen = true;
	m->headers = header_block(m, (const char *) a->data, a->size);
	if (mailmime_parse((const char *) a->data, a->size, &idx, &mime) == MAILIMF_NO_ERROR && mime) {
		if (mime->mm_type == MAILMIME_MESSAGE) {
			read_fields(m, &m->row, mime->mm_data.mm_message.mm_fields);
		}
		walk_mime(m, mime, 0);
		mailmime_free(mime);
	}
	m->row.has_attachments = m->attachment_count > 0;
	if (!m->body && m->html) {
		m->body = html_to_text(m, m->html);
	}
	if (!m->body) {
		m->body = talloc_strdup(m, "");
	}
	if (msgp && imap_message_get_data(m, mem_ctx, msgp) != MAPISTORE_SUCCESS) {
		talloc_free(m);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	if (mid) *mid = 0;
	*embedded = m;
	return MAPISTORE_SUCCESS;
}

_PUBLIC_ enum mapistore_error imap_attachment_properties(struct imap_attachment *a, TALLOC_CTX *mem_ctx, uint16_t count,
							 enum MAPITAGS *tags, struct mapistore_property_data *data)
{
	const char	*dot = a->filename ? strrchr(a->filename, '.') : NULL;
	uint16_t	i;

	for (i = 0; i < count; i++) {
		void *v;

		switch (tags[i]) {
		case PidTagAttachNumber:	v = imap_long(mem_ctx, a->number); break;
		case PidTagAttachMethod:	v = imap_long(mem_ctx, is_rfc822(a) ? 5 : 1); break; /* afEmbeddedMessage, afByValue */
		case PidTagAttachSize:		v = imap_long(mem_ctx, a->size); break;
		case PidTagRenderingPosition:	v = imap_long(mem_ctx, 0xFFFFFFFF); break;
		case PidTagAttachFlags:		v = imap_long(mem_ctx, 0); break;
		case PidTagAttachmentHidden:	v = imap_bool(mem_ctx, false); break;
		case PidTagAttachLongFilename:
		case PidTagAttachFilename:
		case PidTagDisplayName:		v = talloc_strdup(mem_ctx, a->filename); break;
		case PidTagAttachExtension:	v = dot ? talloc_strdup(mem_ctx, dot) : NULL; break;
		case PidTagAttachMimeTag:	v = talloc_strdup(mem_ctx, a->mime_type); break;
		case PidTagAttachContentId:	v = a->content_id ? talloc_strdup(mem_ctx, a->content_id) : NULL; break;
		/* a forwarded message is read with RopOpenEmbeddedMessage (PidTagAttachDataObject) */
		case PidTagAttachDataBinary:	v = is_rfc822(a) ? NULL : binary(mem_ctx, a->data, a->size); break;
		default:			v = NULL; break;
		}
		data[i].data = v;
		data[i].error = v ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
	}
	return MAPISTORE_SUCCESS;
}

_PUBLIC_ enum mapistore_error imap_message_get_attachment_table(void *object, TALLOC_CTX *mem_ctx, void **tablep,
								uint32_t *row_count)
{
	struct imap_message	*m = object;
	struct imap_table	*t;

	if (!m || m->type != IMAP_OBJ_MESSAGE || !tablep || !row_count) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	t = talloc_zero(mem_ctx, struct imap_table);
	if (!t) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	t->type = IMAP_OBJ_TABLE;
	t->folder = m->folder;
	t->message = m;
	t->table_type = MAPISTORE_ATTACHMENT_TABLE;
	t->row_count = m->attachment_count;
	t->view = NULL; /* attachments are neither sorted nor restricted */
	*tablep = t;
	*row_count = t->row_count;
	return MAPISTORE_SUCCESS;
}

_PUBLIC_ enum mapistore_error imap_message_open_attachment(void *object, TALLOC_CTX *mem_ctx, uint32_t number,
							   void **attachment)
{
	struct imap_message *m = object;

	if (!m || m->type != IMAP_OBJ_MESSAGE || !attachment) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (number >= m->attachment_count) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	/* An unsent message is editable: hand out a handle that survives the array growing. */
	if (ensure_draft(m)) {
		struct imap_draft_attachment *h = talloc_zero(m, struct imap_draft_attachment);

		if (!h) {
			return MAPISTORE_ERR_NO_MEMORY;
		}
		h->type = IMAP_OBJ_DRAFT_ATTACHMENT;
		h->message = m;
		h->number = number;
		*attachment = h;
		return MAPISTORE_SUCCESS;
	}
	*attachment = &m->attachments[number];
	return MAPISTORE_SUCCESS;
}

_PUBLIC_ struct imap_attachment *imap_draft_attachment_get(void *handle)
{
	struct imap_draft_attachment *h = handle;

	if (!h || h->type != IMAP_OBJ_DRAFT_ATTACHMENT || !h->message->draft ||
	    h->number >= h->message->draft->attachment_count) {
		return NULL;
	}
	return &h->message->draft->attachments[h->number];
}

static void row_apply_flags(struct imap_message_row *row, uint32_t add, uint32_t remove)
{
	if (add & IMAP_FLAG_SEEN) row->seen = true;
	if (remove & IMAP_FLAG_SEEN) row->seen = false;
	if (add & IMAP_FLAG_FLAGGED) row->flagged = true;
	if (remove & IMAP_FLAG_FLAGGED) row->flagged = false;
	if (add & IMAP_FLAG_ANSWERED) row->answered = true;
}

/* RopSetMessageReadFlag / ICS read state: \Seen, right away (MS-OXCMSG 2.2.3.6). */
static enum mapistore_error set_read_flag(void *message, uint8_t flag)
{
	struct imap_message	*m = message;
	struct imap_conn	*conn;
	uint32_t		add = (flag & CLEAR_READ_FLAG) ? 0 : IMAP_FLAG_SEEN;

	if (!m || m->type != IMAP_OBJ_MESSAGE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if ((flag & GENERATE_RECEIPT_ONLY) || !m->row.uid) {
		return MAPISTORE_SUCCESS; /* nothing in IMAP yet: drafts are saved \Seen */
	}
	conn = imap_context_conn(m->folder->ctx);
	if (!conn) {
		return MAPISTORE_ERR_CONN_REFUSED;
	}
	if (imap_uid_set_flags(conn, m->folder->mailbox, m->row.uid, add, add ? 0 : IMAP_FLAG_SEEN)) {
		return imap_conn_alive(conn) ? MAPISTORE_ERR_DENIED : MAPISTORE_ERR_CONN_REFUSED;
	}
	row_apply_flags(&m->row, add, add ? 0 : IMAP_FLAG_SEEN);
	return MAPISTORE_SUCCESS;
}

static void pending(struct imap_message *m, uint32_t add, uint32_t remove)
{
	m->flags_add = (m->flags_add | add) & ~remove;
	m->flags_remove = (m->flags_remove | remove) & ~add;
}

/* The message's read-side fields show the draft, so properties, recipients and attachments read
   back what Outlook wrote. */
static void mirror(struct imap_message *m)
{
	struct imap_draft	*d = m->draft;
	char			*to = NULL, *cc = NULL;
	uint32_t		i;

	m->row.subject = d->subject;
	m->body = d->body ? d->body : talloc_strdup(m, "");
	m->html = (char *) d->html;
	m->row.recipients = d->recipients;
	m->row.recipient_count = d->recipient_count;
	m->attachments = d->attachments;
	m->attachment_count = d->attachment_count;
	m->row.has_attachments = d->attachment_count > 0;
	for (i = 0; i < d->recipient_count; i++) {
		const struct imap_recipient *r = &d->recipients[i];
		const char *n = r->name ? r->name : r->address;

		if (r->type == MAPI_TO) {
			to = to ? talloc_asprintf_append_buffer(to, "; %s", n) : talloc_strdup(m, n);
		} else if (r->type == MAPI_CC) {
			cc = cc ? talloc_asprintf_append_buffer(cc, "; %s", n) : talloc_strdup(m, n);
		}
	}
	m->row.display_to = to;
	m->row.display_cc = cc;
}

/* The draft of an unsent message, built from its IMAP content on the first write. */
static struct imap_draft *ensure_draft(struct imap_message *m)
{
	struct imap_draft *d;

	if (m->draft || !m->row.draft) {
		return m->draft;
	}
	d = talloc_zero(m, struct imap_draft);
	if (!d) {
		return NULL;
	}
	/* shortcut: In-Reply-To/References of a reopened draft are not read back from IMAP; a
	   reply saved as draft and sent later loses its threading headers. */
	d->subject = m->row.subject;
	d->body = m->body;
	d->html = (uint8_t *) m->html;
	d->html_len = m->html ? strlen(m->html) : 0;
	d->message_id = m->row.message_id;
	d->recipients = m->row.recipients;
	d->recipient_count = m->row.recipient_count;
	d->attachments = m->attachments;
	d->attachment_count = m->attachment_count;
	m->draft = d;
	OC_DEBUG(3, "IMAP backend: draft mid 0x%"PRIx64" loaded from UID %u with %u attachment(s)\n",
		 m->row.mid, m->row.uid, d->attachment_count);
	return d;
}

/* A string property in UTF-8 whatever its wire type, with the PT_UNICODE tag. */
static const char *prop_string(const struct SPropValue *p, uint32_t *tag)
{
	switch (p->ulPropTag & 0xFFFF) {
	case PT_UNICODE:
		*tag = p->ulPropTag;
		return p->value.lpszW;
	case PT_STRING8:
		*tag = (p->ulPropTag & 0xFFFF0000) | PT_UNICODE;
		return p->value.lpszA;
	default:
		*tag = p->ulPropTag;
		return NULL;
	}
}

static enum mapistore_error draft_set_properties(struct imap_message *m, struct SRow *row)
{
	struct imap_draft	*d = m->draft;
	uint32_t		i, tag;

	for (i = 0; i < row->cValues; i++) {
		const struct SPropValue	*p = &row->lpProps[i];
		const char		*str = prop_string(p, &tag);
		char			**field = NULL;

		switch (tag) {
		case PidTagSubject:			field = &d->subject; d->subject_set = true; break;
		case PidTagSubjectPrefix:		field = &d->subject_prefix; break;
		case PidTagNormalizedSubject:		field = &d->normalized_subject; break;
		case PidTagBody:			field = &d->body; break;
		case PidTagInternetMessageId:		field = &d->message_id; break;
		case PidTagInReplyToId:			field = &d->in_reply_to; break;
		case PidTagInternetReferences:		field = &d->references; break;
		case PidTagSentRepresentingName:	field = &d->from_name; break;
		case PidTagSenderName:			field = d->from_name ? NULL : &d->from_name; break;
		case PidTagSentRepresentingSmtpAddress:	field = &d->from_address; break;
		case PidTagSentRepresentingEntryId:	/* Outlook's "From: other address" comes only as a one-off */
			if (p->value.bin.cb > 24 && memcmp(p->value.bin.lpb + 4, one_off_uid, sizeof one_off_uid) == 0) {
				struct OneOffEntryId *e = get_OneOffEntryId(d, (struct Binary_r *) &p->value.bin);
				bool w = e && (e->OneOffEntryIdFlags & 0x8000);
				const char *type = e ? (w ? e->AddressType.lpszW : e->AddressType.lpszA) : NULL;

				if (!e) {
					str = "(unreadable one-off)"; /* submit refuses: a send-as must not slip through */
					field = &d->from_address;
				} else if (type && strcasecmp(type, "SMTP") == 0) {
					str = w ? e->EmailAddress.lpszW : e->EmailAddress.lpszA;
					field = &d->from_address;
				}
			}
			break;
		case PidTagSentRepresentingEmailAddress:	/* an EX DN names a directory entry, not an address */
			field = (str && strchr(str, '@') && str[0] != '/') ? &d->from_address : NULL;
			break;
		case PidTagHtml:
			d->html = talloc_array(d, uint8_t, p->value.bin.cb + 1);
			if (!d->html) {
				return MAPISTORE_ERR_NO_MEMORY;
			}
			memcpy(d->html, p->value.bin.lpb, p->value.bin.cb);
			d->html[p->value.bin.cb] = '\0';
			d->html_len = p->value.bin.cb;
			break;
		case PidTagInternetCodepage:		d->html_codepage = p->value.l; break;
		case PidTagMessageFlags:		d->sent = !(p->value.l & MSGFLAG_UNSENT); break;
		case PidTagDeleteAfterSubmit:		d->delete_after_submit = p->value.b; break;
		default:
			if (keep_prop(d, p) != MAPISTORE_SUCCESS) {
				return MAPISTORE_ERR_NO_MEMORY;
			}
			break;
		}
		if (field && str) {
			*field = talloc_strdup(d, str);
			if (!*field) {
				return MAPISTORE_ERR_NO_MEMORY;
			}
		}
	}
	if (!d->subject_set && (d->subject_prefix || d->normalized_subject)) {
		d->subject = talloc_asprintf(d, "%s%s", d->subject_prefix ? d->subject_prefix : "",
					     d->normalized_subject ? d->normalized_subject : "");
		if (!d->subject) {
			return MAPISTORE_ERR_NO_MEMORY;
		}
	}
	d->dirty = true;
	mirror(m);
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error attachment_set_properties(struct imap_draft_attachment *h, struct SRow *row)
{
	struct imap_attachment	*a = imap_draft_attachment_get(h);
	struct imap_draft	*d = h->message->draft;
	uint32_t		i, tag;

	if (!a) {
		return h->message->draft ? MAPISTORE_ERR_NOT_FOUND : MAPISTORE_SUCCESS; /* received mail: dropped */
	}
	for (i = 0; i < row->cValues; i++) {
		const struct SPropValue	*p = &row->lpProps[i];
		const char		*str = prop_string(p, &tag);

		switch (tag) {
		case PidTagAttachLongFilename:
			a->filename = str ? talloc_strdup(d, str) : a->filename;
			break;
		case PidTagAttachFilename:
		case PidTagDisplayName:
			if (!a->filename && str) a->filename = talloc_strdup(d, str);
			break;
		case PidTagAttachMimeTag:
			a->mime_type = str ? talloc_strdup(d, str) : a->mime_type;
			break;
		case PidTagAttachContentId:
			a->content_id = str ? talloc_strdup(d, str) : a->content_id;
			break;
		case PidTagAttachDataBinary:
			a->data = talloc_memdup(d, p->value.bin.lpb, p->value.bin.cb ? p->value.bin.cb : 1);
			a->size = p->value.bin.cb;
			if (!a->data) {
				return MAPISTORE_ERR_NO_MEMORY;
			}
			break;
		default:
			break;
		}
	}
	d->dirty = true;
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error create_message(void *folder, TALLOC_CTX *mem_ctx, uint64_t mid, uint8_t associated,
					   void **message)
{
	struct imap_folder	*f = folder;
	struct imap_message	*m;

	if (!f || f->type != IMAP_OBJ_FOLDER || !message) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (associated) {
		return MAPISTORE_ERR_DENIED; /* FAI (views, rules) have no IMAP form */
	}
	m = talloc_zero(mem_ctx, struct imap_message);
	if (!m || !(m->draft = talloc_zero(m, struct imap_draft))) {
		talloc_free(m);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	m->type = IMAP_OBJ_MESSAGE;
	m->folder = f;
	m->row.mid = mid;
	m->row.draft = true;
	m->row.seen = true;
	m->row.date = m->row.internal = time(NULL);
	m->draft->dirty = true;
	mirror(m);
	*message = m;
	return MAPISTORE_SUCCESS;
}

/* Replaces the recipients (emsmdb sends the whole set; RemoveAllRecipients sends none). */
static enum mapistore_error modify_recipients(void *message, struct SPropTagArray *columns, uint16_t count,
					      struct mapistore_message_recipient *recipients)
{
	struct imap_message	*m = message;
	struct imap_draft	*d;
	struct imap_recipient	*out;
	int			smtp = -1;
	uint32_t		i, j, n = 0, skipped = 0;

	if (!m || m->type != IMAP_OBJ_MESSAGE || (count && (!columns || !recipients))) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	d = ensure_draft(m);
	if (!d) {
		return MAPISTORE_SUCCESS; /* received mail keeps its recipients */
	}
	for (j = 0; columns && j < columns->cValues; j++) {
		if (columns->aulPropTag[j] == PidTagSmtpAddress) {
			smtp = j;
		}
	}
	out = talloc_zero_array(d, struct imap_recipient, count ? count : 1);
	if (!out) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = 0; i < count; i++) {
		const struct mapistore_message_recipient *r = &recipients[i];
		const char *name = columns->cValues > 0 ? r->data[0] : NULL;
		const char *email = columns->cValues > 1 ? r->data[1] : NULL;
		const char *address = smtp >= 0 ? r->data[smtp] : NULL;

		/* A directory entry (EX) is known by its SMTP column, or by the login emsmdb resolved. */
		if (!address && r->username && strchr(r->username, '@')) {
			address = r->username;
		}
		if (!address && email && strchr(email, '@') && email[0] != '/') {
			address = email;
		}
		if (!address) {
			skipped++;
			continue;
		}
		out[n].type = r->type;
		out[n].name = talloc_strdup(out, name ? name : address);
		out[n].address = talloc_strdup(out, address);
		if (!out[n].name || !out[n].address) {
			return MAPISTORE_ERR_NO_MEMORY;
		}
		n++;
	}
	if (skipped) {
		OC_DEBUG(1, "IMAP backend: %u recipient(s) without an SMTP address\n", skipped);
	}
	d->unresolved = skipped;
	d->recipients = out;
	d->recipient_count = n;
	d->dirty = true;
	mirror(m);
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error create_attachment(void *message, TALLOC_CTX *mem_ctx, void **attachment, uint32_t *aid)
{
	struct imap_message		*m = message;
	struct imap_draft		*d;
	struct imap_attachment		*a;
	struct imap_draft_attachment	*h;

	if (!m || m->type != IMAP_OBJ_MESSAGE || !attachment || !aid) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	d = ensure_draft(m);
	if (!d) {
		/* Received mail is never rewritten: a full-message upload (ICS) of it still succeeds, its
		   attachments dropped like other edits. */
		h = talloc_zero(m, struct imap_draft_attachment);
		if (!h) {
			return MAPISTORE_ERR_NO_MEMORY;
		}
		h->type = IMAP_OBJ_DRAFT_ATTACHMENT;
		h->message = m;
		h->number = UINT32_MAX;
		*attachment = h;
		*aid = m->attachment_count;
		return MAPISTORE_SUCCESS;
	}
	a = talloc_realloc(d, d->attachments, struct imap_attachment, d->attachment_count + 1);
	h = a ? talloc_zero(m, struct imap_draft_attachment) : NULL;
	if (!a || !h) {
		if (a) d->attachments = a;
		return MAPISTORE_ERR_NO_MEMORY;
	}
	memset(&a[d->attachment_count], 0, sizeof *a);
	a[d->attachment_count].type = IMAP_OBJ_ATTACHMENT;
	a[d->attachment_count].number = d->attachment_count;
	d->attachments = a;
	h->type = IMAP_OBJ_DRAFT_ATTACHMENT;
	h->message = m;
	h->number = d->attachment_count++;
	OC_DEBUG(3, "IMAP backend: draft mid 0x%"PRIx64" attachment %u created\n", m->row.mid, h->number);
	d->dirty = true;
	mirror(m);
	*attachment = h;
	*aid = h->number;
	return MAPISTORE_SUCCESS;
}

/* Received mail is never rewritten: only the edits that map to IMAP flags are kept, for save. */
static enum mapistore_error message_set_properties(struct imap_message *m, struct SRow *row)
{
	uint32_t	i, ignored = 0;

	if (ensure_draft(m)) {
		return draft_set_properties(m, row);
	}

	for (i = 0; i < row->cValues; i++) {
		const struct SPropValue *p = &row->lpProps[i];

		switch (p->ulPropTag) {
		case PidTagFlagStatus:
			pending(m, p->value.l == 2 ? IMAP_FLAG_FLAGGED : 0, p->value.l == 2 ? 0 : IMAP_FLAG_FLAGGED);
			break;
		case PidTagLastVerbExecuted:
			/* NOTEIVERB_REPLYTOSENDER, _REPLYTOALL; _FORWARD (MS-OXOMSG 2.2.1.30) */
			if (p->value.l == 102 || p->value.l == 103) {
				pending(m, IMAP_FLAG_ANSWERED, 0);
			} else if (p->value.l == 104) {
				pending(m, IMAP_FLAG_FORWARDED, 0);
			}
			break;
		case PidTagMessageFlags:
			pending(m, (p->value.l & MSGFLAG_READ) ? IMAP_FLAG_SEEN : 0, (p->value.l & MSGFLAG_READ) ? 0 : IMAP_FLAG_SEEN);
			break;
		default:
			ignored++;
			break;
		}
	}
	if (ignored) {
		OC_DEBUG(5, "IMAP backend: %u property edit(s) on received mail not written\n", ignored);
	}
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error set_properties(void *object, struct SRow *row)
{
	uint32_t type = object ? *(uint32_t *) object : 0;

	if (!row) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	switch (type) {
	case IMAP_OBJ_MESSAGE: {
		struct imap_message	*m = object;
		uint32_t		i;

		/* ICS uploads carry Outlook's change key and PCL: kept for the change it is making. */
		for (i = 0; i < row->cValues; i++) {
			const struct SPropValue *p = &row->lpProps[i];

			if (p->ulPropTag == PidTagChangeKey || p->ulPropTag == PidTagPredecessorChangeList) {
				struct Binary_r **dst = p->ulPropTag == PidTagChangeKey ? &m->client_ck : &m->client_pcl;

				talloc_free(*dst);
				*dst = talloc_zero(m, struct Binary_r);
				if (!*dst || (p->value.bin.cb && !((*dst)->lpb = talloc_memdup(*dst, p->value.bin.lpb, p->value.bin.cb)))) {
					return MAPISTORE_ERR_NO_MEMORY;
				}
				(*dst)->cb = p->value.bin.cb;
			}
		}
		return message_set_properties(object, row);
	}
	case IMAP_OBJ_FOLDER:
		return imap_folder_set_properties(object, row);
	case IMAP_OBJ_DRAFT_ATTACHMENT:
		return attachment_set_properties(object, row);
	default:
		return MAPISTORE_ERR_NOT_IMPLEMENTED;
	}
}

/* After a write Outlook made, its change key/PCL stand for the message's new state. */
static void record_client_change(struct imap_message *m)
{
	char *uri;

	if (!m->client_ck || !m->client_pcl) {
		return;
	}
	uri = imap_message_uri(m, m->folder, m->row.uidvalidity, m->row.uid);
	if (!uri || imap_change_set_client(m->folder->ctx, uri, m->client_ck, m->client_pcl) != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "IMAP backend: change key of mid 0x%"PRIx64" not kept\n", m->row.mid);
	}
	talloc_free(uri);
	TALLOC_FREE(m->client_ck);
	TALLOC_FREE(m->client_pcl);
}

/* A new version of the draft in IMAP, then the old one expunged; the mid follows the new UID. */
/* Outlook moves a message itself (a client rule, an offline move) as a new upload in the target plus a
   delete in the source; rebuilt from its MAPI properties it loses sender, date and attachments. The
   original, found by Message-ID in another mailbox, is copied instead (its flags come with it). */
#define MAX_ORIGINAL_SEARCH 500 /* shortcut: one SEARCH per mailbox, bounded; index Message-IDs if accounts with more folders need it */
static bool copy_original(struct imap_message *m, struct imap_conn *conn, uint32_t *validity, uint32_t *uid)
{
	struct imap_folder	*f = m->folder;
	struct imap_mailbox	*mbs = NULL;
	size_t			n = 0, i;
	uint32_t		src;
	bool			copied = false;
	/* The subject too: a repeated Message-ID must not copy another message. */
	const char		*subject = m->draft->normalized_subject ? m->draft->normalized_subject : m->draft->subject;
	TALLOC_CTX		*tmp;
	const struct imap_settings	*settings = imap_backend_settings();
	const char		*expunged = settings && settings->expunged_mailbox && *settings->expunged_mailbox
				    ? settings->expunged_mailbox : NULL;

	if (!subject || !*subject) {
		return false;
	}
	tmp = talloc_new(NULL);
	if (!tmp || imap_list(conn, tmp, &mbs, &n) != 0) {
		talloc_free(tmp);
		return false;
	}
	for (i = 0; i < n && i < MAX_ORIGINAL_SEARCH && !copied; i++) {
		if ((mbs[i].flags & (IMAP_MB_NOSELECT | IMAP_MB_NONEXISTENT)) || strcmp(mbs[i].name, f->mailbox) == 0 ||
		    (expunged && strcmp(mbs[i].name, expunged) == 0)) {
			continue;
		}
		src = imap_uid_by_message_id(conn, mbs[i].name, m->draft->message_id, subject, false);
		if (src && imap_uid_move(conn, mbs[i].name, &src, 1, f->mailbox, true, validity, uid) == 0 && *uid) {
			OC_DEBUG(3, "IMAP backend: mid 0x%"PRIx64" is a copy of UID %u of another mailbox\n", m->row.mid, src);
			copied = true;
		}
	}
	/* Outlook may send the source's delete first: the original is then the newest match of the
	   lazy_expunge mailbox (older matches there may be copies rebuilt before). */
	if (!copied && expunged && (src = imap_uid_by_message_id(conn, expunged, m->draft->message_id, subject, true)) &&
	    imap_uid_move(conn, expunged, &src, 1, f->mailbox, true, validity, uid) == 0 && *uid) {
		OC_DEBUG(3, "IMAP backend: mid 0x%"PRIx64" is a copy of UID %u of the expunged mailbox\n", m->row.mid, src);
		copied = true;
	}
	talloc_free(tmp);
	return copied;
}

/* The mailbox's ids for the named properties of a meeting response; 0 for one never mapped (then not set). */
static void meeting_tags(struct namedprops_context *np, uint32_t tags[IMAP_MT_COUNT])
{
	static const struct { const char *guid; uint32_t lid; uint16_t type; } names[IMAP_MT_COUNT] = {
		[IMAP_MT_GOID] = { PSETID_Meeting, 0x0003, PT_BINARY },
		[IMAP_MT_START] = { PSETID_Appointment, 0x820D, PT_SYSTIME },
		[IMAP_MT_END] = { PSETID_Appointment, 0x820E, PT_SYSTIME },
		[IMAP_MT_SEQUENCE] = { PSETID_Appointment, 0x8201, PT_LONG },
		[IMAP_MT_REPLACE_TIME] = { PSETID_Appointment, 0x8228, PT_SYSTIME },
	};
	struct MAPINAMEID nameid;
	uint16_t id;
	int i;

	for (i = 0; i < IMAP_MT_COUNT; i++) {
		memset(&nameid, 0, sizeof nameid);
		nameid.ulKind = MNID_ID;
		GUID_from_string(names[i].guid, &nameid.lpguid);
		nameid.kind.lid = names[i].lid;
		tags[i] = np && mapistore_namedprops_get_mapped_id(np, nameid, &id) == MAPISTORE_SUCCESS ?
			  ((uint32_t)id << 16) | names[i].type : 0;
	}
}

static enum mapistore_error save_draft(struct imap_message *m, struct imap_conn *conn)
{
	struct imap_folder	*f = m->folder;
	struct imap_draft	*d = m->draft;
	struct indexing_context	*ictx = f->ctx->ictx;
	uint32_t		old_uid = m->row.uid, validity = 0, uid = 0;
	char			*raw, *uri, *id, *old_uri;
	bool			soft;
	size_t			len = 0;
	enum mapistore_error	ret;

	if (!d->dirty && old_uid) {
		return MAPISTORE_SUCCESS;
	}
	if (!old_uid && d->sent && d->message_id && copy_original(m, conn, &validity, &uid)) {
		goto saved;
	}
	{	/* a meeting response carries its iTIP REPLY (Outlook sets the class and ids before saving) */
		uint32_t tags[IMAP_MT_COUNT];

		meeting_tags(f->ctx->nprops, tags);
		talloc_free(d->ical);
		d->ical = imap_meeting_reply(d, d, tags, f->ctx->username, time(NULL));
	}
	raw = imap_compose(m, d, f->ctx->username, d->from_name, time(NULL), true, &len);
	if (!raw) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	/* Every version, and the message finally sent, keep the first version's Message-ID. */
	if (!d->message_id && (id = strstr(raw, "\r\nMessage-ID: "))) {
		id += strlen("\r\nMessage-ID: ");
		d->message_id = talloc_strndup(d, id, strcspn(id, "\r"));
	}
	ret = imap_append(conn, f->mailbox, raw, len, d->sent ? IMAP_FLAG_SEEN : IMAP_FLAG_DRAFT | IMAP_FLAG_SEEN,
			  &validity, &uid);
	talloc_free(raw);
	if (ret) {
		return imap_conn_alive(conn) ? MAPISTORE_ERR_DENIED : MAPISTORE_ERR_CONN_REFUSED;
	}
	if (old_uid && imap_uid_expunge(conn, f->mailbox, &old_uid, 1)) {
		OC_DEBUG(1, "IMAP backend: the previous version of draft mid 0x%"PRIx64" stays in IMAP\n", m->row.mid);
	}
saved:
	uri = imap_message_uri(m, f, validity, uid);
	if (!uri) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	ret = ictx->get_uri(ictx, f->ctx->username, m, m->row.mid, &old_uri, &soft) == MAPISTORE_SUCCESS
		? ictx->update_fmid(ictx, f->ctx->username, m->row.mid, uri)
		: ictx->add_fmid(ictx, f->ctx->username, m->row.mid, uri);
	if (ret != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "IMAP backend: index update of draft mid 0x%"PRIx64" failed: %s\n", m->row.mid, mapistore_errstr(ret));
	}
	OC_DEBUG(3, "IMAP backend: draft mid 0x%"PRIx64" saved as UID %u (was %u) with %u attachment(s)\n",
		 m->row.mid, uid, old_uid, d->attachment_count);
	m->row.uid = uid;
	m->row.uidvalidity = validity;
	m->row.message_id = d->message_id;
	d->dirty = false;
	record_client_change(m);
	return MAPISTORE_SUCCESS;
}

/* A forwarded message Outlook wrote into a draft's attachment: the attachment becomes that message, as
   message/rfc822. Into received mail (a full upload of it) it is dropped, like the attachment. */
static enum mapistore_error save_embedded(struct imap_message *m)
{
	struct imap_attachment	*a = imap_draft_attachment_get(m->embedded_in);
	struct imap_draft	*d = m->draft, *pd = m->embedded_in->message->draft, copy;
	const struct SPropValue	*when = NULL;
	time_t			t = time(NULL);
	uint32_t		i;
	size_t			len = 0;
	char			*raw;

	if (!a || !pd) {
		return MAPISTORE_SUCCESS;
	}
	for (i = 0; d->props && i < d->props->cValues; i++) {
		if (d->props->lpProps[i].ulPropTag == PidTagClientSubmitTime ||
		    (!when && d->props->lpProps[i].ulPropTag == PidTagMessageDeliveryTime)) {
			when = &d->props->lpProps[i];
		}
	}
	if (when) {
		t = nt_time_to_unix(((uint64_t) when->value.ft.dwHighDateTime << 32) | when->value.ft.dwLowDateTime);
	}
	/* its recipients are history, never delivered: one that is no SMTP address drops only itself */
	copy = *d;
	copy.recipients = talloc_array(m, struct imap_recipient, d->recipient_count ? d->recipient_count : 1);
	if (!copy.recipients) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = 0, copy.recipient_count = 0; i < d->recipient_count; i++) {
		if (imap_valid_address(d->recipients[i].address)) {
			copy.recipients[copy.recipient_count++] = d->recipients[i];
		}
	}
	/* its own sender; the user's when Outlook gave none as SMTP */
	raw = imap_compose(pd, &copy, d->from_address, d->from_name, t, false, &len);
	if (!raw) {
		raw = imap_compose(pd, &copy, m->folder->ctx->username, NULL, t, false, &len);
	}
	talloc_free(copy.recipients);
	if (!raw) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	a->data = (uint8_t *) raw;
	a->size = len;
	a->mime_type = talloc_strdup(pd, "message/rfc822");
	if (!a->filename) {
		a->filename = talloc_asprintf(pd, "%s.eml", d->subject && d->subject[0] ? d->subject : "message");
	}
	pd->dirty = true;
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error save(void *message, TALLOC_CTX *mem_ctx)
{
	struct imap_message	*m = message;
	struct imap_conn	*conn;

	if (!m || m->type != IMAP_OBJ_MESSAGE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (m->embedded_in) {
		return save_embedded(m);
	}
	if (m->draft) {
		conn = imap_context_conn(m->folder->ctx);
		return conn ? save_draft(m, conn) : MAPISTORE_ERR_CONN_REFUSED;
	}
	if (!m->row.uid) {
		return MAPISTORE_SUCCESS;	/* an attached message: no IMAP flags to store */
	}
	if (!m->flags_add && !m->flags_remove) {
		record_client_change(m);
		return MAPISTORE_SUCCESS;
	}
	conn = imap_context_conn(m->folder->ctx);
	if (!conn) {
		return MAPISTORE_ERR_CONN_REFUSED;
	}
	if (imap_uid_set_flags(conn, m->folder->mailbox, m->row.uid, m->flags_add, m->flags_remove)) {
		return imap_conn_alive(conn) ? MAPISTORE_ERR_DENIED : MAPISTORE_ERR_CONN_REFUSED;
	}
	row_apply_flags(&m->row, m->flags_add, m->flags_remove);
	m->flags_add = m->flags_remove = 0;
	record_client_change(m);
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error open_attachment(void *message, TALLOC_CTX *mem_ctx, uint32_t number, void **attachment)
{
	return imap_message_open_attachment(message, mem_ctx, number, attachment);
}

static enum mapistore_error get_attachment_table(void *message, TALLOC_CTX *mem_ctx, void **table, uint32_t *count)
{
	return imap_message_get_attachment_table(message, mem_ctx, table, count);
}

/* The header block without its Bcc field (and that field's folded lines). */
static char *without_bcc(TALLOC_CTX *mem_ctx, const char *raw, size_t len, size_t *out_len)
{
	char	*out = talloc_array(mem_ctx, char, len + 1);
	size_t	i = 0, n = 0, eol;
	bool	skipping = false, in_headers = true;

	if (!out) {
		return NULL;
	}
	while (i < len) {
		const char *nl = memchr(raw + i, '\n', len - i);

		eol = nl ? (size_t) (nl - raw) + 1 : len;
		if (in_headers) {
			if (eol - i <= 2 && (raw[i] == '\r' || raw[i] == '\n')) {
				in_headers = false;
				skipping = false;
			} else if (raw[i] == ' ' || raw[i] == '\t') {
				/* a continuation belongs to the field before it */
			} else {
				skipping = eol - i >= 4 && strncasecmp(raw + i, "Bcc:", 4) == 0;
			}
		}
		if (!skipping) {
			memcpy(out + n, raw + i, eol - i);
			n += eol - i;
		}
		i = eol;
	}
	out[n] = '\0';
	*out_len = n;
	return out;
}

static char *sent_mailbox(struct imap_conn *conn, TALLOC_CTX *mem_ctx)
{
	struct imap_mailbox	*mbs;
	size_t			n, i;
	char			*name = NULL;

	if (imap_list(conn, mem_ctx, &mbs, &n) != MAPISTORE_SUCCESS) {
		return NULL;
	}
	for (i = 0; i < n && !name; i++) {
		if (mbs[i].flags & IMAP_MB_SENT) {
			name = talloc_steal(mem_ctx, mbs[i].name);
		}
	}
	talloc_free(mbs);
	return name;
}

/* Sends the stored draft through submission; on success files the bytes sent in Sent (or drops
   them on PidTagDeleteAfterSubmit) and removes the Outbox copy. On failure nothing moves. */
static enum mapistore_error submit(void *message, enum SubmitFlags flags)
{
	struct imap_message		*m = message;
	const struct imap_settings	*settings = imap_backend_settings();
	struct imap_folder		*f, sent_folder;
	struct indexing_context		*ictx;
	struct imap_draft		*d;
	struct imap_conn		*conn;
	struct imap_status		st;
	TALLOC_CTX			*tmp;
	const char			**rcpts;
	char				*raw, *wire, *sent, *uri;
	size_t				len = 0, wlen = 0;
	uint32_t			n, old_uid, validity = 0, uid = 0;
	int				code = 0, r;
	enum mapistore_error		ret;
	bool				filed = false;

	if (!m || m->type != IMAP_OBJ_MESSAGE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	f = m->folder;
	ictx = f->ctx->ictx;
	d = ensure_draft(m);
	if (!d) {
		return MAPISTORE_ERR_INVALID_DATA; /* received mail is not sent again */
	}
	/* No send-as: the message would leave as this user under another user's name. */
	if (d->from_address && strcasecmp(d->from_address, f->ctx->username) != 0) {
		OC_DEBUG(1, "IMAP backend: send as %s refused for %s\n", d->from_address, f->ctx->username);
		return MAPISTORE_ERR_DENIED;
	}
	conn = imap_context_conn(f->ctx);
	if (!settings || !conn) {
		return MAPISTORE_ERR_CONN_REFUSED;
	}
	if (d->dirty || !m->row.uid) {
		ret = save_draft(m, conn);
		if (ret != MAPISTORE_SUCCESS) {
			return ret;
		}
	}
	tmp = talloc_new(NULL);
	/* Sending to some of the recipients only would look like a success to the user. */
	n = (tmp && !d->unresolved) ? imap_draft_envelope(d, tmp, &rcpts) : 0;
	if (!n) {
		talloc_free(tmp);
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (imap_examine(conn, f->mailbox, &st) != MAPISTORE_SUCCESS || st.uidvalidity != m->row.uidvalidity ||
	    !(raw = fetch_body(tmp, conn, m->row.uid, &len)) || !(wire = without_bcc(tmp, raw, len, &wlen))) {
		talloc_free(tmp);
		return imap_conn_alive(conn) ? MAPISTORE_ERR_NOT_FOUND : MAPISTORE_ERR_CONN_REFUSED;
	}
	/* SOGo mailed this invitation when Outlook saved the meeting: a second one would be a duplicate */
	if (settings->calendar_schedules && imap_meeting_by_calendar(d)) {
		OC_DEBUG(3, "IMAP backend: meeting mid 0x%"PRIx64" left to SOGo's invitation, not submitted\n", m->row.mid);
		r = 0;
	} else {
		r = imap_smtp_send(settings, f->ctx->username, f->ctx->username, rcpts, n, wire, wlen, &code);
	}
	if (r != 0) {
		talloc_free(tmp);
		/* A refusal (5xx: sender, recipient, size) is final; transport and 4xx may pass later. */
		return (r == -1 && code >= 500) ? MAPISTORE_ERR_DENIED : MAPISTORE_ERR_CONN_REFUSED;
	}
	old_uid = m->row.uid;
	/* Outlook files its own copy after RopTransportSend: a second one would be a duplicate. */
	if (flags & MAPISTORE_SUBMIT_CLIENT_FILES_SENT) {
		d->delete_after_submit = true;
	}
	if (!d->delete_after_submit) {
		sent = sent_mailbox(conn, tmp);
		if (sent && imap_append(conn, sent, wire, wlen, IMAP_FLAG_SEEN, &validity, &uid) == 0) {
			sent_folder = *f;
			sent_folder.mailbox = sent;
			uri = imap_message_uri(tmp, &sent_folder, validity, uid);
			if (!uri || ictx->update_fmid(ictx, f->ctx->username, m->row.mid, uri) != MAPISTORE_SUCCESS) {
				OC_DEBUG(1, "IMAP backend: sent copy of mid 0x%"PRIx64" filed but not indexed\n", m->row.mid);
			}
			filed = true;
		} else {
			/* shortcut: the message left but its copy stays in the Outbox; upgrade with a retry queue
			   if this shows up. */
			OC_DEBUG(0, "IMAP backend: message sent, but its copy could not be filed in Sent\n");
		}
	}
	if ((filed || d->delete_after_submit) && imap_uid_expunge(conn, f->mailbox, &old_uid, 1)) {
		OC_DEBUG(1, "IMAP backend: sent message mid 0x%"PRIx64" stays in the Outbox\n", m->row.mid);
	}
	if (d->delete_after_submit) {
		ictx->del_fmid(ictx, f->ctx->username, m->row.mid, MAPISTORE_PERMANENT_DELETE);
	}
	m->row.draft = false;
	m->draft = NULL;
	talloc_free(tmp);
	return MAPISTORE_SUCCESS;
}

/* Before an ICS upload of the whole draft: only its Message-ID outlives the old content. */
static enum mapistore_error purge(void *message)
{
	struct imap_message	*m = message;
	struct imap_draft	*old, *d;

	if (!m || m->type != IMAP_OBJ_MESSAGE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	old = ensure_draft(m);
	if (!old) {
		return MAPISTORE_SUCCESS; /* received mail: its content is not rewritten */
	}
	d = talloc_zero(m, struct imap_draft);
	if (!d) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	d->message_id = old->message_id ? talloc_strdup(d, old->message_id) : NULL;
	if (old->message_id && !d->message_id) {
		talloc_free(d);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	d->dirty = true;
	m->draft = d;
	talloc_free(old);
	return MAPISTORE_SUCCESS;
}

_PUBLIC_ void imap_message_fill(struct mapistore_backend *backend)
{
	backend->message.submit = submit;
	backend->message.purge = purge;
	backend->folder.get_deleted_fmids = get_deleted_fmids;
	backend->message.get_message_data = imap_message_get_data;
	backend->message.set_read_flag = set_read_flag;
	backend->message.save = save;
	backend->message.modify_recipients = modify_recipients;
	backend->message.create_attachment = create_attachment;
	backend->folder.create_message = create_message;
	backend->properties.set_properties = set_properties;
	backend->message.open_attachment = open_attachment;
	backend->message.open_embedded_message = imap_message_open_embedded;
	backend->message.create_embedded_message = create_embedded_message;
	backend->message.get_attachment_table = get_attachment_table;
}
