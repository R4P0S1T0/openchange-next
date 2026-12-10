/*
   CardDAV mapistore backend: contacts and distribution lists as Outlook messages, and (CalDAV) appointments

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
 */

#include <string.h>
#include <strings.h>
#include <inttypes.h>
#include <time.h>

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "libmapi/libmapi_private.h"
#include "gen_ndr/ndr_property.h"
#include "dav_backend.h"
#include "dav_http.h"
#include "dav_fpstore.h"
#include "dav_tz.h"
#include "dav_recur.h"

/* Outlook shows a contact's picture from this attachment (MS-OXOCNTC 2.2.1.8). */
#define CONTACT_PICTURE "ContactPicture.jpg"

void dav_fp_card(const uint8_t *key, size_t key_len, const struct dav_card *c, uint64_t fp[DAV_F_COUNT])
{
	TALLOC_CTX	*tmp = talloc_new(NULL);
	int		f;

	for (f = 0; f < DAV_F_COUNT; f++) {
		fp[f] = dav_fp(key, key_len, f, tmp ? dav_field_get(tmp, c, f) : NULL);
	}
	talloc_free(tmp);
}

/* The listed card whose href ends with name. */
static struct dav_item *item_by_segment(struct dav_context *ctx, const char *name)
{
	size_t i;

	for (i = 0; i < ctx->nitems; i++) {
		if (strcmp(strrchr(ctx->items[i].norm, '/') + 1, name) == 0) return &ctx->items[i];
	}
	return NULL;
}

/* A list member names its card by "<UID>.vcf", the card's href in SOGo: the Message EntryID of
   that card in this folder (MS-OXCDATA 2.2.4.2), or NULL when the book has no such card. */
static struct Binary_r *entryid_for_uid(void *p, TALLOC_CTX *mem_ctx, const char *uid)
{
	struct dav_folder	*f = p;
	struct dav_item		*it = item_by_segment(f->ctx, talloc_asprintf(mem_ctx, "%s.vcf", uid));
	struct MessageEntryId	e;
	struct Binary_r		*b;
	DATA_BLOB		blob;

	if (!it && !(it = item_by_segment(f->ctx, uid))) return NULL;
	memset(&e, 0, sizeof e);
	e.ProviderUID = f->ctx->mailbox_guid;
	e.MessageType = eitLTPPrivateMessage;
	e.FolderDatabaseGuid = f->ctx->replica_guid;
	e.FolderGlobalCounter.value = f->fid >> 16;
	e.MessageDatabaseGuid = f->ctx->replica_guid;
	e.MessageGlobalCounter.value = it->mid >> 16;
	if (ndr_push_struct_blob(&blob, mem_ctx, &e, (ndr_push_flags_fn_t) ndr_push_MessageEntryId) != NDR_ERR_SUCCESS ||
	    !(b = talloc_zero(mem_ctx, struct Binary_r))) {
		return NULL;
	}
	b->cb = blob.length;
	b->lpb = talloc_steal(b, blob.data);
	return b;
}

static char *uid_for_entryid(void *p, TALLOC_CTX *mem_ctx, const struct Binary_r *bin)
{
	struct dav_folder	*f = p;
	struct MessageEntryId	*e = get_MessageEntryId(mem_ctx, discard_const_p(struct Binary_r, bin));
	uint64_t		counter;
	char			*name;
	size_t			i, n;

	if (!e || e->MessageType != eitLTPPrivateMessage || !GUID_equal(&e->ProviderUID, &f->ctx->mailbox_guid)) {
		return NULL;
	}
	counter = (uint64_t) e->MessageGlobalCounter.value & 0xFFFFFFFFFFFFULL;
	for (i = 0; i < f->ctx->nitems; i++) {
		if ((f->ctx->items[i].mid >> 16) != counter) continue;
		name = talloc_strdup(mem_ctx, strrchr(f->ctx->items[i].norm, '/') + 1);
		n = name ? strlen(name) : 0;
		if (n > 4 && strcasecmp(name + n - 4, ".vcf") == 0) name[n - 4] = '\0';
		return name;
	}
	return NULL;
}

void dav_folder_resolver(struct dav_folder *f, struct dav_member_resolver *r)
{
	r->ctx = f;
	r->entryid_for_uid = entryid_for_uid;
	r->uid_for_entryid = uid_for_entryid;
}

static bool has_photo(TALLOC_CTX *mem_ctx, struct dav_folder *f, const struct dav_card *card)
{
	void *v;

	return card && dav_card_get_prop(mem_ctx, card, &f->ctx->tags, NULL, PidTagAttachDataBinary, &v) == MAPISTORE_SUCCESS;
}

/* A contact's picture or a series' exceptions are its attachments: PidTagHasAttachments/mfHasAttach say so
   (Outlook writes both on a series with exceptions).
   shortcut: the pattern is rebuilt per call (rows ask too); cache it on the item when rows get slow */
static bool has_attachments(TALLOC_CTX *mem_ctx, struct dav_folder *f, const struct dav_card *card, const struct dav_ical *ical)
{
	struct AppointmentRecurrencePattern *arp;
	TALLOC_CTX *tmp;
	bool yes = false;

	if (!ical) return has_photo(mem_ctx, f, card);
	if (!(tmp = talloc_new(NULL))) return false;
	yes = dav_recur_exceptions(tmp, ical, &arp, NULL) == MAPISTORE_SUCCESS && arp && arp->ExceptionCount > 0;
	talloc_free(tmp);
	return yes;
}

void *dav_item_value(TALLOC_CTX *mem_ctx, struct dav_folder *f, uint64_t mid, const char *norm, const char *etag,
		     const struct dav_card *card, const struct dav_ical *ical, enum MAPITAGS tag)
{
	struct dav_member_resolver	r;
	void				*v;

	dav_folder_resolver(f, &r);

	switch (tag) {
	case PidTagMid:
		return dav_i8(mem_ctx, mid);
	case PidTagFolderId:
	case PidTagParentFolderId:
		return dav_i8(mem_ctx, f->fid);
	case PidTagChangeNumber:
	case PidTagChangeKey:
	case PidTagPredecessorChangeList:
	case PidTagLastModificationTime:
		/* the ETag is the card's version */
		return dav_change_value(mem_ctx, f->ctx, dav_item_uri(mem_ctx, f->ctx, norm), etag, tag);
	case PidTagMessageFlags:
		return dav_long(mem_ctx, MSGFLAG_READ | (has_attachments(mem_ctx, f, card, ical) ? MSGFLAG_HASATTACH : 0));
	case PidTagRead:
		return dav_bool(mem_ctx, true);
	case PidTagHasAttachments:
		return dav_bool(mem_ctx, has_attachments(mem_ctx, f, card, ical));
	case PidTagAttachDataBinary:
		return NULL;	/* the picture's bytes belong to its attachment */
	default:
		if (ical) {
			return dav_cal_get_prop(mem_ctx, ical, &f->ctx->cal_tags, dav_context_user_addrs(f->ctx), tag, &v)
			       == MAPISTORE_SUCCESS ? v : NULL;
		}
		return card && dav_card_get_prop(mem_ctx, card, &f->ctx->tags, &r, tag, &v) == MAPISTORE_SUCCESS ? v : NULL;
	}
}

/* Every merge field's fingerprint of an event: fp[DAV_C_*] (the rest 0). */
static void fp_event(const uint8_t *key, size_t key_len, const struct dav_ical *ic, const struct dav_icomp *vevent,
		     uint64_t fp[DAV_F_COUNT])
{
	TALLOC_CTX	*tmp = talloc_new(NULL);
	int		f;

	memset(fp, 0, DAV_F_COUNT * sizeof *fp);
	for (f = 0; f < DAV_C_COUNT; f++) {
		fp[f] = dav_fp(key, key_len, DAV_C_FP_ID(f), tmp && vevent ? dav_cfield_get(tmp, ic, vevent, f) : NULL);
	}
	talloc_free(tmp);
}

/* An override is one merge field: fp[0] over its mapped fields, as "<field>=<value>\n" lines (the rest 0). */
static void fp_override(const uint8_t *key, size_t key_len, const struct dav_ical *ic, const struct dav_icomp *ovr,
			uint64_t fp[DAV_F_COUNT])
{
	TALLOC_CTX	*tmp = talloc_new(NULL);
	char		*v[DAV_C_COUNT];
	int		f;

	for (f = 0; f < DAV_C_COUNT; f++) v[f] = tmp ? dav_cfield_get(tmp, ic, ovr, f) : NULL;
	memset(fp, 0, DAV_F_COUNT * sizeof *fp);
	fp[0] = dav_cal_override_fp(key, key_len, v);
	talloc_free(tmp);
}

/* The fingerprint row of an override: href "#" its RECURRENCE-ID as UTC YYYYMMDDTHHMMSSZ; NULL when unreadable.
   dav_fp_prune tells these rows by that exact suffix. */
static char *override_key(TALLOC_CTX *mem_ctx, const struct dav_ical *ic, const struct dav_icomp *ovr, const char *norm)
{
	struct dav_line	*l = dav_icomp_find(ovr, "RECURRENCE-ID", 0);
	int64_t		ft = l ? dav_tz_utc(ic, l) : 0;
	time_t		t = (time_t) (ft / 10000000LL - 11644473600LL);
	struct tm	tm;
	char		buf[20];

	if (!ft || !gmtime_r(&t, &tm) || !strftime(buf, sizeof buf, "%Y%m%dT%H%M%SZ", &tm)) return NULL;
	return talloc_asprintf(mem_ctx, "%s#%s", norm, buf);
}

/* The overrides of the version Outlook is now shown: one row each (Outlook's exceptions merge one by one); the rows of
   overrides it no longer has go. */
static enum mapistore_error record_overrides(struct dav_context *ctx, const struct dav_settings *st, const char *norm,
					     const char *etag, const struct dav_ical *ic)
{
	TALLOC_CTX		*tmp = talloc_new(NULL);
	struct dav_icomp	**ovr;
	uint64_t		fp[DAV_F_COUNT];
	enum mapistore_error	ret = tmp ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
	size_t			n = 0, i;
	char			*key;

	ovr = tmp ? dav_ical_overrides(tmp, ic, &n) : NULL;
	if (ret == MAPISTORE_SUCCESS) ret = dav_fp_delete_overrides(ctx->fp, ctx->username, norm);
	for (i = 0; ret == MAPISTORE_SUCCESS && i < n; i++) {
		if (!(key = override_key(tmp, ic, ovr[i], norm))) continue;
		fp_override(st->fp_key, st->fp_key_len, ic, ovr[i], fp);
		ret = dav_fp_put(ctx->fp, ctx->username, key, fp, etag);
	}
	talloc_free(tmp);
	return ret;
}

/* Fingerprints of the version Outlook is now shown: the last one shown (what a delete names) and one of the
   versions an upload's PredecessorChangeList can name as its base. */
static void record_fingerprints(struct dav_context *ctx, const char *norm, const char *etag, const struct dav_card *card,
				const struct dav_ical *ical)
{
	const struct dav_settings	*settings = dav_backend_settings();
	TALLOC_CTX			*tmp = talloc_new(NULL);
	uint64_t			fp[DAV_F_COUNT];
	struct Binary_r			*ck;
	enum mapistore_error		ret;

	if (ical) fp_event(settings->fp_key, settings->fp_key_len, ical, dav_ical_master(ical), fp);
	else dav_fp_card(settings->fp_key, settings->fp_key_len, card, fp);
	ret = dav_fp_put(ctx->fp, ctx->username, norm, fp, etag);
	if (ret == MAPISTORE_SUCCESS && ical) ret = record_overrides(ctx, settings, norm, etag, ical);
	ck = tmp ? dav_change_value(tmp, ctx, dav_item_uri(tmp, ctx, norm), etag, PidTagChangeKey) : NULL;
	if (ret == MAPISTORE_SUCCESS) {
		ret = ck ? dav_fp_version_put(ctx->fp, ctx->username, norm, ck, fp, etag) : MAPISTORE_ERR_NO_MEMORY;
	}
	if (ret != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "DAV backend: fingerprints not stored (%s)\n", mapistore_errstr(ret));
	}
	talloc_free(tmp);
}

static enum mapistore_error open_message(void *folder, TALLOC_CTX *mem_ctx, uint64_t mid, bool read_write,
					 void **messagep)
{
	struct dav_folder	*f = folder;
	struct dav_context	*ctx;
	struct dav_message	*m;
	struct dav_item		*it;
	struct dav_http		*h;
	char			*body = NULL, *etag = NULL;
	enum mapistore_error	ret;

	if (!f || f->type != DAV_OBJ_FOLDER || !messagep) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	ctx = f->ctx;
	if (!(it = dav_item_by_mid(ctx, mid))) {
		ret = dav_context_resync(ctx);
		if (ret != MAPISTORE_SUCCESS) return ret;
		if (!(it = dav_item_by_mid(ctx, mid)) && !(it = dav_item_by_alias(ctx, mid))) return MAPISTORE_ERR_NOT_FOUND;
	}
	if (!it->card && !it->ical) {
		h = dav_context_http(ctx, ctx);
		ret = h ? dav_get(h, ctx, it->href, &body, &etag) : MAPISTORE_ERR_CONN_REFUSED;
		talloc_free(h);
		if (ret == MAPISTORE_SUCCESS && !(dav_kind_ical(ctx->kind) ? (void *) (it->ical = dav_ical_parse(ctx, body, strlen(body)))
										 : (void *) (it->card = dav_card_parse(ctx, body, strlen(body))))) {
			ret = MAPISTORE_ERR_INVALID_DATA;
		}
		talloc_free(body);
		if (ret == MAPISTORE_SUCCESS && etag && strcmp(etag, it->etag) != 0) {
			talloc_free(it->etag);
			it->etag = talloc_steal(ctx, etag);
			etag = NULL;
		}
		talloc_free(etag);
		if (ret != MAPISTORE_SUCCESS) return ret;
	}
	m = talloc_zero(mem_ctx, struct dav_message);
	if (!m || !(m->href = talloc_strdup(m, it->norm)) || !(m->etag = talloc_strdup(m, it->etag)) ||
	    !(m->path = talloc_strdup(m, it->href)) || !talloc_reference(m, it->card ? (void *) it->card : (void *) it->ical)) {
		talloc_free(m);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	m->type = DAV_OBJ_MESSAGE;
	m->folder = f;
	m->mid = mid;
	m->card = it->card;
	m->ical = it->ical;
	{
		char *given_etag = NULL;

		if (dav_fp_get(ctx->fp, m, ctx->username, it->norm, m->given_fp, &given_etag) == MAPISTORE_SUCCESS &&
		    given_etag && strcmp(given_etag, it->etag) != 0) {
			struct dav_icomp **ovr;
			size_t n = 0, i;
			uint64_t fp[DAV_F_COUNT];

			m->has_given = true;
			/* the base of each occurrence Outlook uploads, as for the master: a row of an override the server
			   still has (one it dropped has no base either way) */
			ovr = it->ical ? dav_ical_overrides(m, it->ical, &n) : NULL;
			m->given_ovr = n ? talloc_zero_array(m, struct dav_given_ovr, n) : NULL;
			for (i = 0; m->given_ovr && i < n; i++) {
				char *key = override_key(m, it->ical, ovr[i], it->norm);
				if (key && dav_fp_get(ctx->fp, m, ctx->username, key, fp, &given_etag) == MAPISTORE_SUCCESS) {
					m->given_ovr[m->ngiven_ovr].key = key;
					m->given_ovr[m->ngiven_ovr++].fp = fp[0];
				}
			}
		}
	}
	record_fingerprints(ctx, it->norm, it->etag, it->card, it->ical);
	*messagep = m;
	return MAPISTORE_SUCCESS;
}

/* A value Outlook set, as a talloc chunk of its own: emsmdb talloc_reference()s every value it gets, and a
   pointer into the row (&value.l, &value.bin...) aborted the daemon with "Bad talloc magic value". */
static void *pending_value(TALLOC_CTX *mem_ctx, struct SPropValue *p)
{
	union SPropValue_CTR *v;
	struct SPropValue copy;
	uint16_t type = p->ulPropTag & 0xffff;

	if (type == PT_UNICODE || type == PT_STRING8) {	/* the value is the string itself */
		return p->value.lpszW ? talloc_strdup(mem_ctx, p->value.lpszW) : NULL;
	}
	v = talloc_zero(mem_ctx, union SPropValue_CTR);
	if (!v) return NULL;
	mapi_copy_spropvalues(v, p, &copy, 1);	/* inner arrays and strings parented to v */
	*v = copy.value;
	return v;
}

static int64_t ft_value(const struct FILETIME *ft);

/* An exception Outlook creates to delete one occurrence, read before it sets anything: the occurrence as the series
   shows it, its times moved to the occurrence (lab 2026-12-04: Outlook read the empty exception, found no class nor
   change key, and gave up the delete without a word). shortcut: the series' values otherwise, a GOID without the
   instance date; give the occurrence its own when Outlook needs them. */
static void *new_exception_value(TALLOC_CTX *mem_ctx, struct dav_message *e, enum MAPITAGS tag)
{
	struct dav_message		*s = e->series;
	const struct dav_cal_tags	*t = &s->folder->ctx->cal_tags;
	enum MAPITAGS			tg = (enum MAPITAGS) (tag & 0xFFFF0000);
	struct FILETIME			*start, *v;
	int64_t				at;

	if (tag == PidTagMessageClass) return talloc_strdup(mem_ctx, "IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}");
	if (!s->href) return NULL;
	v = dav_item_value(mem_ctx, s->folder, s->mid, s->href, s->etag, s->card, s->ical, tag);
	if (!v || !e->rid || !(tag == PidTagStartDate || tag == PidTagEndDate || tg == (enum MAPITAGS) (t->start_whole & 0xFFFF0000) ||
			       tg == (enum MAPITAGS) (t->end_whole & 0xFFFF0000))) {
		return v;
	}
	start = dav_item_value(mem_ctx, s->folder, s->mid, s->href, s->etag, s->card, s->ical, PidTagStartDate);
	if (start) {
		at = ft_value(v) + (e->rid - ft_value(start));
		v->dwLowDateTime = (uint32_t) at;
		v->dwHighDateTime = (uint32_t) (at >> 32);
	}
	return v;
}

enum mapistore_error dav_message_properties(struct dav_message *m, TALLOC_CTX *mem_ctx, uint16_t count,
					    enum MAPITAGS *tags, struct mapistore_property_data *data)
{
	uint16_t i;
	uint32_t j;

	for (i = 0; i < count; i++) {
		data[i].data = NULL;
		if (m->ovr) {	/* an exception's embedded message */
			data[i].error = dav_cal_get_exception_prop(mem_ctx, m->ical, m->ovr, &m->folder->ctx->cal_tags,
								   dav_context_user_addrs(m->folder->ctx), tags[i], &data[i].data);
			continue;
		}
		/* not saved yet: what Outlook set */
		for (j = 0; !m->href && m->props && j < m->props->cValues; j++) {
			if ((enum MAPITAGS) m->props->lpProps[j].ulPropTag == tags[i]) {
				data[i].data = pending_value(mem_ctx, &m->props->lpProps[j]);
			}
		}
		if (m->href && m->held_cn && (tags[i] == PidTagChangeNumber || tags[i] == PidTagChangeKey ||
					      tags[i] == PidTagPredecessorChangeList)) {
			/* Outlook holds its own write, not the merge stored after it: the next sync brings that */
			data[i].data = mapistore_change_value(mem_ctx, m->folder->ctx->username,
							      dav_item_uri(mem_ctx, m->folder->ctx, m->href),
							      &m->folder->ctx->replica_guid, m->held_cn, 0, tags[i]);
		} else if (m->href) {
			data[i].data = dav_item_value(mem_ctx, m->folder, m->mid, m->href, m->etag, m->card, m->ical, tags[i]);
		} else if (!data[i].data && m->series && m->att) {
			data[i].data = new_exception_value(mem_ctx, m, tags[i]);
		}
		data[i].error = data[i].data ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
	}
	return MAPISTORE_SUCCESS;
}

/* A series' exceptions, as its pattern lists them (none for a single event, an unsupported series or an exception). */
static uint32_t message_exceptions(struct dav_message *m)
{
	struct AppointmentRecurrencePattern	*arp;
	struct dav_icomp			**exc;

	if (!m->exc_read && m->ical && !m->ovr) {
		m->exc_read = true;
		if (dav_recur_exceptions(m, m->ical, &arp, &exc) == MAPISTORE_SUCCESS) {
			m->arp = arp;
			m->exc = exc;
		}
	}
	return m->arp ? m->arp->ExceptionCount : 0;
}

static void *exception_prop(TALLOC_CTX *mem_ctx, struct dav_message *m, uint32_t number, uint32_t tag)
{
	void *v;

	return dav_cal_get_exception_prop(mem_ctx, m->ical, m->exc[number], &m->folder->ctx->cal_tags,
					  dav_context_user_addrs(m->folder->ctx), tag, &v) == MAPISTORE_SUCCESS ? v : NULL;
}

/* UTC original start of an exception (its RECURRENCE-ID); 0 when unreadable. */
static int64_t exception_start(struct dav_message *m, uint32_t number)
{
	TALLOC_CTX	*tmp = talloc_new(NULL);
	struct FILETIME	*ft = tmp ? exception_prop(tmp, m, number, m->folder->ctx->cal_tags.exception_replace_time) : NULL;
	int64_t		t = ft ? ((int64_t) ft->dwHighDateTime << 32) | ft->dwLowDateTime : 0;

	talloc_free(tmp);
	return t;
}

/* minutes since 1601 (the pattern's local wall clock) as a FILETIME */
static struct FILETIME *local_ft(TALLOC_CTX *mem_ctx, uint32_t min)
{
	struct FILETIME	*ft = talloc(mem_ctx, struct FILETIME);
	uint64_t	t = (uint64_t) min * 600000000ULL;

	if (ft) {
		ft->dwLowDateTime = (uint32_t) t;
		ft->dwHighDateTime = (uint32_t) (t >> 32);
	}
	return ft;
}

/* An attachment's PidTagRecordKey: its number, unique in the message. Outlook asks it of the exception it creates
   to delete one occurrence, and without it gave up without a word (lab 2026-12-04). */
static struct Binary_r *attachment_record_key(TALLOC_CTX *mem_ctx, uint32_t number)
{
	struct Binary_r	*b = talloc_zero(mem_ctx, struct Binary_r);

	if (b && (b->lpb = talloc_memdup(b, &number, sizeof number))) {
		b->cb = sizeof number;
		return b;
	}
	talloc_free(b);
	return NULL;
}

/* An exception attachment ([MS-OXOCAL] 2.2.10.1): hidden, its embedded message the override. */
static enum mapistore_error exception_properties(struct dav_message *m, uint32_t number, TALLOC_CTX *mem_ctx, uint16_t count,
						 enum MAPITAGS *tags, struct mapistore_property_data *data)
{
	struct ExceptionInfo	*e = number < message_exceptions(m) ? &m->arp->ExceptionInfo[number] : NULL;
	uint16_t		i;

	for (i = 0; i < count; i++) {
		void *v = NULL;

		switch (e || tags[i] == PidTagRecordKey || tags[i] == PidTagAttachNumber ? tags[i] : 0) {
		case PidTagRecordKey:			v = attachment_record_key(mem_ctx, number); break;
		case PidTagAttachNumber:		v = dav_long(mem_ctx, number); break;
		case PidTagAttachMethod:		v = dav_long(mem_ctx, afEmbeddedMessage); break;
		case PidTagAttachmentFlags:		v = dav_long(mem_ctx, 0x2); break; /* afException */
		case PidTagAttachFlags:			v = dav_long(mem_ctx, 0); break;
		case PidTagRenderingPosition:		v = dav_long(mem_ctx, 0xFFFFFFFF); break;
		case PidTagAttachmentLinkId:		v = dav_long(mem_ctx, 0); break;
		case PidTagAttachmentHidden:		v = dav_bool(mem_ctx, true); break;
		case PidTagExceptionStartTime:		v = local_ft(mem_ctx, e->StartDateTime); break;
		case PidTagExceptionEndTime:		v = local_ft(mem_ctx, e->EndDateTime); break;
		/* local wall clock like the pattern's OriginalStartDate, as Outlook writes it (lab capture 2026-11-30);
		   UTC here made Outlook refuse the series with MAPI_E_BAD_VALUE. The embedded message's
		   PidLidExceptionReplaceTime stays UTC. */
		case PidTagExceptionReplaceTime:	v = local_ft(mem_ctx, e->OriginalStartDate); break;
		case PidTagDisplayName:			v = exception_prop(mem_ctx, m, number, PidTagSubject); break;
		default:				break;
		}
		data[i].data = v;
		data[i].error = v ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
	}
	return MAPISTORE_SUCCESS;
}

enum mapistore_error dav_attachment_properties(struct dav_message *m, uint32_t number, TALLOC_CTX *mem_ctx, uint16_t count,
					       enum MAPITAGS *tags, struct mapistore_property_data *data)
{
	struct Binary_r	*photo = NULL;
	uint16_t	i;

	if (m->ical) return exception_properties(m, number, mem_ctx, count, tags, data);
	if (m->card) dav_card_get_prop(mem_ctx, m->card, &m->folder->ctx->tags, NULL, PidTagAttachDataBinary, (void **) &photo);
	for (i = 0; i < count; i++) {
		void *v;

		switch (tags[i]) {
		case PidTagAttachNumber:		v = dav_long(mem_ctx, 0); break;
		case PidTagRecordKey:			v = attachment_record_key(mem_ctx, 0); break;
		case PidTagAttachMethod:		v = dav_long(mem_ctx, 1); break; /* afByValue */
		case PidTagAttachSize:			v = photo ? dav_long(mem_ctx, photo->cb) : NULL; break;
		case PidTagRenderingPosition:		v = dav_long(mem_ctx, 0xFFFFFFFF); break;
		case PidTagAttachFlags:			v = dav_long(mem_ctx, 0); break;
		case PidTagAttachmentHidden:
		case PidTagAttachmentContactPhoto:	v = dav_bool(mem_ctx, true); break;
		case PidTagAttachLongFilename:
		case PidTagAttachFilename:
		case PidTagDisplayName:			v = talloc_strdup(mem_ctx, CONTACT_PICTURE); break;
		case PidTagAttachExtension:		v = talloc_strdup(mem_ctx, ".jpg"); break;
		case PidTagAttachDataBinary:		v = photo; break;
		default:				v = NULL; break;
		}
		data[i].data = v;
		data[i].error = v ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
	}
	return MAPISTORE_SUCCESS;
}

/* Recipient columns: SMTP addresses only, so emsmdb never searches the directory by name. */
static const enum MAPITAGS recipient_columns[] = {
	PidTagDisplayName, PidTagEmailAddress, PidTagAddressType, PidTagSmtpAddress, PidTagRecipientDisplayName,
	PidTagEntryId, PidTagRecipientTrackStatus,
};

/* Attendees as recipients (the organizer is the sender); none: no recipients. */
static enum mapistore_error attendee_recipients(struct mapistore_message *msg, const struct dav_cal_attendee *a, size_t n)
{
	size_t			i;
	void			**d;

	if (!n) return MAPISTORE_SUCCESS;
	msg->columns->aulPropTag = talloc_memdup(msg->columns, recipient_columns, sizeof recipient_columns);
	msg->recipients = talloc_zero_array(msg, struct mapistore_message_recipient, n);
	if (!msg->columns->aulPropTag || !msg->recipients) return MAPISTORE_ERR_NO_MEMORY;
	msg->columns->cValues = sizeof recipient_columns / sizeof recipient_columns[0];
	for (i = 0; i < n; i++) {
		if (!(d = talloc_zero_array(msg->recipients, void *, msg->columns->cValues))) return MAPISTORE_ERR_NO_MEMORY;
		d[0] = d[4] = talloc_strdup(d, a[i].name ? a[i].name : "");
		d[1] = d[3] = talloc_strdup(d, a[i].email ? a[i].email : "");
		d[2] = talloc_strdup(d, "SMTP");
		d[5] = dav_one_off(d, a[i].name, a[i].email);
		if (!(d[6] = talloc_memdup(d, &a[i].track, sizeof a[i].track))) return MAPISTORE_ERR_NO_MEMORY;
		msg->recipients[i].type = a[i].type;
		msg->recipients[i].data = d;
	}
	msg->recipients_count = n;
	return MAPISTORE_SUCCESS;
}

/* Contacts carry no recipients; an appointment's are its attendees. */
static enum mapistore_error get_message_data(void *object, TALLOC_CTX *mem_ctx, struct mapistore_message **msgp)
{
	struct dav_message		*m = object;
	struct mapistore_message	*msg;
	void				*name = NULL;
	size_t				n = 0;
	struct dav_cal_attendee		*a;

	if (!m || m->type != DAV_OBJ_MESSAGE || !msgp) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	msg = talloc_zero(mem_ctx, struct mapistore_message);
	if (msg && m->ovr) {
		dav_cal_get_exception_prop(msg, m->ical, m->ovr, &m->folder->ctx->cal_tags, dav_context_user_addrs(m->folder->ctx),
					   PidTagNormalizedSubject, &name);
	} else if (msg) {
		name = dav_item_value(msg, m->folder, m->mid, m->href, m->etag, m->card, m->ical,
				      dav_kind_ical(m->folder->ctx->kind) ? PidTagNormalizedSubject : PidTagDisplayName);
	}
	if (!msg || !(msg->subject_prefix = talloc_strdup(msg, "")) ||
	    !(msg->normalized_subject = name ? name : talloc_strdup(msg, "")) || !(msg->columns = talloc_zero(msg, struct SPropTagArray))) {
		talloc_free(msg);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	/* shortcut: an exception's embedded message has no recipients; give it the override's ATTENDEEs when the write path needs them */
	a = m->ical ? (m->ovr ? NULL : dav_cal_attendees(msg, m->ical, &n)) : (n = m->nrcpt, m->rcpt);
	if (attendee_recipients(msg, a, a ? n : 0) != MAPISTORE_SUCCESS) {
		talloc_free(msg);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	*msgp = msg;
	return MAPISTORE_SUCCESS;
}

/* Outlook's attendee list: read back before the first save (Outlook's online answer copies the meeting to a new
   item, ReloadCachedInformation), written as ATTENDEEs of the user's own meeting when it is sent (attendees_put). */
static enum mapistore_error modify_recipients(void *object, struct SPropTagArray *columns, uint16_t count,
					      struct mapistore_message_recipient *recipients)
{
	struct dav_message	*m = object;
	struct dav_cal_attendee	*a;
	int			smtp = -1;
	uint32_t		i, j;

	if (!m || m->type != DAV_OBJ_MESSAGE || !columns || columns->cValues < 2 || (count && !recipients)) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	for (j = 2; j < columns->cValues; j++) {
		if (columns->aulPropTag[j] == PidTagSmtpAddress) smtp = j;
	}
	/* shortcut: the list replaces the previous one (CopyTo's whole list; ModifyRecipients' row ids ignored) */
	if (!(a = talloc_zero_array(m, struct dav_cal_attendee, count ? count : 1))) return MAPISTORE_ERR_NO_MEMORY;
	for (i = 0; i < count; i++) {
		void **d = recipients[i].data;

		a[i].name = talloc_strdup(a, d && d[0] ? d[0] : "");
		a[i].email = talloc_strdup(a, d && smtp >= 0 && d[smtp] ? d[smtp] : d && d[1] ? d[1] : "");
		a[i].type = recipients[i].type;
		if (!a[i].name || !a[i].email) {
			talloc_free(a);
			return MAPISTORE_ERR_NO_MEMORY;
		}
	}
	talloc_free(m->rcpt);
	m->rcpt = a;
	m->nrcpt = count;
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error get_attachment_table(void *object, TALLOC_CTX *mem_ctx, void **tablep, uint32_t *row_count)
{
	struct dav_message	*m = object;
	struct dav_table	*t;

	if (!m || m->type != DAV_OBJ_MESSAGE || !tablep || !row_count) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	t = talloc_zero(mem_ctx, struct dav_table);
	if (!t) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	t->type = DAV_OBJ_TABLE;
	t->folder = m->folder;
	t->message = m;
	t->table_type = MAPISTORE_ATTACHMENT_TABLE;
	t->row_count = m->ical ? message_exceptions(m) : has_photo(t, m->folder, m->card) ? 1 : 0;
	*tablep = t;
	*row_count = t->row_count;
	return MAPISTORE_SUCCESS;
}

static enum mapistore_error open_attachment(void *object, TALLOC_CTX *mem_ctx, uint32_t number, void **attachment)
{
	struct dav_message	*m = object;
	struct dav_attachment	*a;

	if (!m || m->type != DAV_OBJ_MESSAGE || !attachment) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (m->ical ? number >= message_exceptions(m) : number != 0 || !has_photo(m, m->folder, m->card)) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	a = talloc_zero(mem_ctx, struct dav_attachment);
	if (!a) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	a->type = DAV_OBJ_ATTACHMENT;
	a->message = m;
	a->number = number;
	a->exception_start = m->ical ? exception_start(m, number) : 0;
	*attachment = a;
	return MAPISTORE_SUCCESS;
}

/* An exception's embedded message ([MS-OXOCAL] 2.2.10.1): the series' object, showing its override.
   shortcut: its MID is the series' (emsmdb records it in the sync's ID set; a new one would read as a deleted
   message on the next sync), give it its own when Outlook needs one. */
static enum mapistore_error open_embedded_message(void *object, TALLOC_CTX *mem_ctx, void **embedded, uint64_t *mid,
						  struct mapistore_message **msgp)
{
	struct dav_attachment	*a = object;
	struct dav_message	*m, *e;
	uint32_t		i, n;
	enum mapistore_error	ret;

	if (!a || a->type != DAV_OBJ_ATTACHMENT || !embedded || !mid || !msgp) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	m = a->message;
	n = a->exception_start ? message_exceptions(m) : 0;
	for (i = 0; i < n && exception_start(m, i) != a->exception_start; i++);
	if (i == n) {
		return MAPISTORE_ERR_NOT_FOUND;
	}
	e = talloc_zero(mem_ctx, struct dav_message);
	if (!e || !talloc_reference(e, m->ical)) {
		talloc_free(e);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	e->type = DAV_OBJ_MESSAGE;
	e->folder = m->folder;
	e->mid = m->mid;
	e->ical = m->ical;
	e->ovr = m->exc[i];
	e->exc_read = true;
	e->rid = a->exception_start;
	if (!(e->series = talloc_reference(e, m))) {
		talloc_free(e);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	ret = get_message_data(e, mem_ctx, msgp);
	if (ret != MAPISTORE_SUCCESS) {
		talloc_free(e);
		return ret;
	}
	*embedded = e;
	*mid = m->mid;
	return MAPISTORE_SUCCESS;
}

/* ---- write ---- */

static enum mapistore_error create_message(void *folder, TALLOC_CTX *mem_ctx, uint64_t mid, uint8_t associated,
					   void **messagep)
{
	struct dav_folder	*f = folder;
	struct dav_message	*m;

	if (!f || f->type != DAV_OBJ_FOLDER || !messagep) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (associated) {
		return MAPISTORE_ERR_DENIED;	/* FAI (views, rules) have no vCard form */
	}
	m = talloc_zero(mem_ctx, struct dav_message);
	if (!m) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	m->type = DAV_OBJ_MESSAGE;
	m->folder = f;
	m->mid = mid;
	*messagep = m;
	return MAPISTORE_SUCCESS;
}

static bool row_has(const struct SRow *row, uint32_t tag)
{
	uint32_t i;

	for (i = 0; i < row->cValues; i++) if ((uint32_t) row->lpProps[i].ulPropTag == tag) return true;
	return false;
}

/* Outlook's properties so far, a later value of a tag replacing the earlier one. */
static enum mapistore_error message_set_properties(struct dav_message *m, struct SRow *row)
{
	uint32_t	n = m->props ? m->props->cValues : 0, i;
	struct SRow	*props = talloc_zero(m, struct SRow);

	if (!props || !(props->lpProps = talloc_array(props, struct SPropValue, n + row->cValues))) {
		talloc_free(props);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = 0; i < n; i++) {
		if (row_has(row, m->props->lpProps[i].ulPropTag)) continue;
		mapi_copy_spropvalues(props, &m->props->lpProps[i], &props->lpProps[props->cValues++], 1);
	}
	mapi_copy_spropvalues(props, row->lpProps, &props->lpProps[props->cValues], row->cValues);
	props->cValues += row->cValues;
	talloc_free(m->props);
	m->props = props;
	/* ICS uploads carry Outlook's change key and PCL: kept for the change it is making. */
	for (i = 0; i < row->cValues; i++) {
		const struct SPropValue *p = &row->lpProps[i];
		struct Binary_r **dst = p->ulPropTag == PidTagChangeKey ? &m->client_ck
					: p->ulPropTag == PidTagPredecessorChangeList ? &m->client_pcl : NULL;

		if (!dst) continue;
		talloc_free(*dst);
		if (!(*dst = mapistore_binary_dup(m, &p->value.bin))) return MAPISTORE_ERR_NO_MEMORY;
	}
	return MAPISTORE_SUCCESS;
}

/* Only the contact picture is kept (PidTagAttachmentContactPhoto); other attachments have no vCard form. */
static enum mapistore_error attachment_set_properties(struct dav_attachment *a, struct SRow *row)
{
	uint32_t i;

	for (i = 0; i < row->cValues; i++) {
		const struct SPropValue *p = &row->lpProps[i];

		if (p->ulPropTag == PidTagAttachDataBinary) {
			talloc_free(a->data);
			if (!(a->data = mapistore_binary_dup(a, &p->value.bin))) return MAPISTORE_ERR_NO_MEMORY;
		} else if (p->ulPropTag == PidTagAttachmentContactPhoto && p->value.b) {
			a->message->photo = a;
		}
		/* PidTagExceptionReplaceTime is Outlook's local wall clock; the embedded message's PidLidExceptionReplaceTime
		   (UTC) wins when Outlook sets it. To delete one occurrence it sets only this one: in the series' zone. */
		else if (p->ulPropTag == PidTagExceptionReplaceTime && a->message->ical && talloc_parent(a) == (void *) a->message) {
			struct dav_icomp	*mc = dav_ical_master(a->message->ical);
			struct dav_line		*l = mc ? dav_icomp_find(mc, "DTSTART", 0) : NULL;
			char			*tz = l ? dav_line_param(NULL, l, "TZID") : NULL;

			a->exception_start = dav_tz_wall_utc(a->message->ical, tz, ft_value(&p->value.ft));
			talloc_free(tz);
		}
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
	case DAV_OBJ_MESSAGE:		return message_set_properties(object, row);
	case DAV_OBJ_ATTACHMENT:	return attachment_set_properties(object, row);
	case DAV_OBJ_FOLDER:		return dav_folder_set_properties(object, row);
	default:			return MAPISTORE_ERR_INVALID_PARAMETER;
	}
}

static enum mapistore_error create_attachment(void *object, TALLOC_CTX *mem_ctx, void **attachment, uint32_t *aid)
{
	struct dav_message	*m = object;
	struct dav_attachment	*a;

	if (!m || m->type != DAV_OBJ_MESSAGE || !attachment || !aid) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (!(a = talloc_zero(m, struct dav_attachment))) {
		return MAPISTORE_ERR_NO_MEMORY;
	}
	a->type = DAV_OBJ_ATTACHMENT;
	a->message = m;
	/* an appointment's: a new exception, numbered after the ones the series has (it reports none of theirs) */
	a->number = dav_kind_ical(m->folder->ctx->kind) ? message_exceptions(m) + m->nnew_att++ : 0;
	*attachment = a;
	*aid = a->number;
	return MAPISTORE_SUCCESS;
}

/* An exception of a series: its override goes with the pattern Outlook saves next, which no longer lists it
   ([MS-OXOCAL] 3.1.4.5.3); nothing to do before. shortcut: a contact's picture is not removed this way (Outlook's
   "Remove Picture" then still fails), do it if that's needed. */
static enum mapistore_error delete_attachment(void *object, uint32_t aid)
{
	struct dav_message	*m = object;

	if (!m || m->type != DAV_OBJ_MESSAGE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (!m->ical) {
		return m->card && has_photo(m, m->folder, m->card) && aid == 0 ? MAPISTORE_ERR_NOT_IMPLEMENTED : MAPISTORE_ERR_NOT_FOUND;
	}
	return aid < message_exceptions(m) + m->nnew_att ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NOT_FOUND;
}

/* The embedded message of an exception attachment Outlook creates: written into the series' override on the
   series' save, never an item of its own. */
static enum mapistore_error create_embedded_message(void *object, TALLOC_CTX *mem_ctx, void **embedded,
						    struct mapistore_message **msgp)
{
	struct dav_attachment		*a = object;
	struct dav_message		*e;
	struct mapistore_message	*msg;

	if (!a || a->type != DAV_OBJ_ATTACHMENT || !embedded || !msgp) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	if (!dav_kind_ical(a->message->folder->ctx->kind)) {
		return MAPISTORE_ERR_DENIED;
	}
	e = talloc_zero(mem_ctx, struct dav_message);
	msg = e ? talloc_zero(mem_ctx, struct mapistore_message) : NULL;
	if (!msg || !(e->series = talloc_reference(e, a->message)) || !(msg->subject_prefix = talloc_strdup(msg, "")) ||
	    !(msg->normalized_subject = talloc_strdup(msg, "")) || !(msg->columns = talloc_zero(msg, struct SPropTagArray))) {
		talloc_free(msg);
		talloc_free(e);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	e->type = DAV_OBJ_MESSAGE;
	e->folder = a->message->folder;
	e->mid = a->message->mid;
	/* a new attachment is the series' child, alive as long as e's reference; it may name its occurrence later */
	e->att = talloc_parent(a) == (void *) a->message ? a : NULL;
	e->rid = a->exception_start;
	e->exc_read = true;
	*embedded = e;
	*msgp = msg;
	return MAPISTORE_SUCCESS;
}

/* ICS upload (MS-OXCFXICS 2.2.3.2.4.2): the properties that follow are the whole message. */
static enum mapistore_error purge(void *object)
{
	struct dav_message *m = object;

	if (!m || m->type != DAV_OBJ_MESSAGE) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	m->full = true;
	m->photo = NULL;
	return MAPISTORE_SUCCESS;
}

static bool same(const char *a, const char *b)
{
	return !a || !*a ? !b || !*b : b && strcmp(a, b) == 0;
}

static char *new_uid(TALLOC_CTX *mem_ctx)
{
	struct GUID g = GUID_random();

	return GUID_string(mem_ctx, &g);
}

/* What Outlook wrote, the picture's bytes as PidTagAttachDataBinary. */
static struct SRow *outlook_row(TALLOC_CTX *mem_ctx, struct dav_message *m)
{
	struct SRow	*row = talloc_zero(mem_ctx, struct SRow);
	uint32_t	n = m->props ? m->props->cValues : 0;

	if (!row || !(row->lpProps = talloc_array(row, struct SPropValue, n + 1))) {
		talloc_free(row);
		return NULL;
	}
	if (n) memcpy(row->lpProps, m->props->lpProps, n * sizeof *row->lpProps);
	row->cValues = n;
	if (m->photo && m->photo->data) {
		set_SPropValue_proptag(&row->lpProps[row->cValues++], PidTagAttachDataBinary, m->photo->data);
	}
	return row;
}

static void outlook_fields(TALLOC_CTX *mem_ctx, struct dav_message *m, struct SRow *row, const struct dav_card *server,
			   char *v[DAV_F_COUNT], bool p[DAV_F_COUNT])
{
	struct dav_member_resolver	r;
	int				f;

	dav_folder_resolver(m->folder, &r);
	dav_props_to_fields(mem_ctx, row, &m->folder->ctx->tags, &r, server, v, p);
	for (f = 0; m->full && f < DAV_F_COUNT; f++) {
		/* a whole message: what it lacks, Outlook removed (a picture too big to sync is no removal) */
		if (!p[f] && !(f == DAV_F_PHOTO && row_has(row, PidTagAttachDataBinary))) {
			p[f] = true;
			v[f] = NULL;
		}
	}
}

static time_t outlook_time(struct SRow *row, time_t now)
{
	uint32_t i;

	for (i = 0; i < row->cValues; i++) {
		const struct FILETIME *ft = &row->lpProps[i].value.ft;
		uint64_t nt = ((uint64_t) ft->dwHighDateTime << 32) | ft->dwLowDateTime;

		if (row->lpProps[i].ulPropTag == PidTagLastModificationTime && nt / 10000000ULL > 11644473600ULL) {
			return (time_t) (nt / 10000000ULL - 11644473600ULL);
		}
	}
	return now;
}

/* When the server's version was made: its REV (UTC), else the server's DAV:getlastmodified, else when this
   process first saw its ETag. */
static time_t server_time(struct dav_context *ctx, struct dav_http *h, const char *path, const struct dav_card *c,
			  const char *norm, const char *etag)
{
	struct dav_line	*l = dav_card_find(c, "REV", NULL, 0);
	char		d[15];
	const char	*s;
	size_t		k = 0;
	struct tm	tm;
	time_t		t;

	for (s = l ? l->value : ""; *s && k < 14; s++) if (*s >= '0' && *s <= '9') d[k++] = *s;
	d[k] = '\0';
	memset(&tm, 0, sizeof tm);
	if (k >= 8 && sscanf(d, "%4d%2d%2d%2d%2d%2d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec) >= 3) {
		tm.tm_year -= 1900;
		tm.tm_mon -= 1;
		return timegm(&tm);
	}
	return (t = dav_last_modified(h, path)) ? t : dav_etag_time(ctx, norm, etag);
}

/* Members Outlook added: EMAIL and FN on their CARD line, and for a free address the stub card SOGo's web
   UI makes (FN + EMAIL), which the line then names. stubs (email, uid pairs) survive a retried merge. */
static enum mapistore_error complete_members(struct dav_message *m, struct dav_http *h, TALLOC_CTX *mem_ctx,
					     struct dav_card *c, struct SRow *row, char ***stubs, size_t *nstubs)
{
	struct dav_context		*ctx = m->folder->ctx;
	struct dav_member_resolver	r;
	struct dav_member		*mem;
	struct dav_line			*l;
	struct dav_card			*stub;
	size_t				n, i, j;
	char				*email, *fn, *body;
	enum mapistore_error		ret;

	if (strcmp(dav_card_kind(c), "VLIST") != 0) return MAPISTORE_SUCCESS;
	dav_folder_resolver(m->folder, &r);
	if (dav_props_members(mem_ctx, row, &ctx->tags, &r, &mem, &n)) dav_list_complete(c, mem, n);
	for (i = 0; (l = dav_card_find(c, "CARD", NULL, i)); i++) {
		if (*l->value || !(email = dav_line_param(mem_ctx, l, "EMAIL")) || !*email) continue;
		for (j = 0; j < *nstubs && strcasecmp((*stubs)[2 * j], email) != 0; j++);
		if (j == *nstubs) {
			fn = dav_line_param(mem_ctx, l, "FN");
			*stubs = talloc_realloc(mem_ctx, *stubs, char *, 2 * j + 2);
			if (!*stubs || !((*stubs)[2 * j] = email) || !((*stubs)[2 * j + 1] = new_uid(mem_ctx))) return MAPISTORE_ERR_NO_MEMORY;
			body = talloc_asprintf(mem_ctx, "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:%s\r\nEND:VCARD\r\n", (*stubs)[2 * j + 1]);
			if (!body || !(stub = dav_card_parse(mem_ctx, body, strlen(body)))) return MAPISTORE_ERR_NO_MEMORY;
			dav_field_set(stub, DAV_F_FN, fn && *fn ? fn : email);
			dav_card_set(stub, "EMAIL", "work", 0, dav_text_escape(mem_ctx, email));
			ret = dav_put(h, mem_ctx, talloc_asprintf(mem_ctx, "%s%s.vcf", ctx->book_href, (*stubs)[2 * j + 1]),
				      dav_card_render(mem_ctx, stub), NULL, NULL, true, NULL);
			if (ret != MAPISTORE_SUCCESS) return ret;
			(*nstubs)++;
		}
		talloc_free(l->value);
		if (!(l->value = talloc_asprintf(c, "%s.vcf", (*stubs)[2 * j + 1]))) return MAPISTORE_ERR_NO_MEMORY;
		l->touched = true;
	}
	return MAPISTORE_SUCCESS;
}

/* PUT with If-Match, or as a new card; REV, when the card keeps one, tells when. */
static enum mapistore_error put_card(struct dav_http *h, TALLOC_CTX *mem_ctx, const char *path, struct dav_card *c,
				     const char *if_match, time_t now, char **etag)
{
	char		rev[32];
	struct tm	tm;
	char		*body;

	if (dav_card_find(c, "REV", NULL, 0) && gmtime_r(&now, &tm) && strftime(rev, sizeof rev, "%Y%m%dT%H%M%SZ", &tm)) {
		dav_card_set(c, "REV", NULL, 0, rev);
	}
	if (!(body = dav_card_render(mem_ctx, c))) return MAPISTORE_ERR_NO_MEMORY;
	return dav_put(h, mem_ctx, path, body, NULL, if_match, !if_match, etag);
}

static const char *message_class(struct SRow *row)
{
	uint32_t i;

	for (i = 0; i < row->cValues; i++) {
		if (row->lpProps[i].ulPropTag == PidTagMessageClass) return row->lpProps[i].value.lpszW;
		if (row->lpProps[i].ulPropTag == PidTagMessageClass_string8) return row->lpProps[i].value.lpszA;
	}
	return NULL;
}

/* A new card, or Outlook's version again after another client deleted it: at a fresh href (SOGo ignores
   If-None-Match and would overwrite), the UID kept. */
static enum mapistore_error create_put(struct dav_message *m, struct dav_http *h, TALLOC_CTX *mem_ctx, struct SRow *row,
				       char *v[DAV_F_COUNT], bool p[DAV_F_COUNT], char ***stubs, size_t *nstubs,
				       time_t now, struct dav_card **cardp, char **pathp, char **etag)
{
	const char	*klass = message_class(row);
	struct dav_line	*uid = m->card ? dav_card_find(m->card, "UID", NULL, 0) : NULL;
	char		*name = new_uid(mem_ctx), *body;
	struct dav_card	*c;
	int		f;
	enum mapistore_error ret;

	if (!name) return MAPISTORE_ERR_NO_MEMORY;
	if (m->card) body = dav_card_render(mem_ctx, m->card);
	else if (klass && strncasecmp(klass, "IPM.DistList", 12) == 0) body = talloc_asprintf(mem_ctx, "BEGIN:VLIST\r\nUID:%s\r\nVERSION:1.0\r\nEND:VLIST\r\n", name);
	else body = talloc_asprintf(mem_ctx, "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:%s\r\nN:;;;;\r\nEND:VCARD\r\n", name);
	if (!body || !(c = dav_card_parse(mem_ctx, body, strlen(body)))) return MAPISTORE_ERR_NO_MEMORY;
	if (!uid) dav_card_set(c, "UID", NULL, 0, name);
	outlook_fields(mem_ctx, m, row, c, v, p);
	for (f = 0; f < DAV_F_COUNT; f++) {
		if (p[f] && dav_field_applies(c, f)) dav_field_set(c, f, v[f]);
	}
	ret = complete_members(m, h, mem_ctx, c, row, stubs, nstubs);
	*pathp = talloc_asprintf(mem_ctx, "%s%s.vcf", m->folder->ctx->book_href, name);
	if (ret == MAPISTORE_SUCCESS) ret = *pathp ? put_card(h, mem_ctx, *pathp, c, NULL, now, etag) : MAPISTORE_ERR_NO_MEMORY;
	*cardp = c;
	return ret;
}

/* GET the current card, merge Outlook's write into it, PUT it back if it did not change meanwhile. */
static enum mapistore_error merge_put(struct dav_message *m, struct dav_http *h, TALLOC_CTX *mem_ctx, struct SRow *row,
				      char *v[DAV_F_COUNT], bool p[DAV_F_COUNT], char ***stubs, size_t *nstubs,
				      time_t now, struct dav_card **cardp, char **etag)
{
	const struct dav_settings	*st = dav_backend_settings();
	uint64_t			fp[DAV_F_COUNT];
	const uint64_t			*base = NULL;
	char				*body, *current, *base_etag, today[11];
	struct dav_card			*c;
	struct tm			tm;
	enum mapistore_error		ret;

	ret = dav_get(h, mem_ctx, m->path, &body, &current);
	if (ret != MAPISTORE_SUCCESS) return ret;
	if (!current || !(c = dav_card_parse(mem_ctx, body, strlen(body)))) return MAPISTORE_ERR_INVALID_DATA;
	outlook_fields(mem_ctx, m, row, c, v, p);
	/* The base: the newest version the upload's PredecessorChangeList names (none: no base, so a stale
	   client never silently reverts another's synced edit); online without one, the version opened. */
	if (m->client_pcl) {
		if (dav_fp_version_get(m->folder->ctx->fp, mem_ctx, m->folder->ctx->username, m->href, m->client_pcl, fp,
				       &base_etag) == MAPISTORE_SUCCESS) {
			base = fp;
		}
	} else if (m->has_given) {
		base = m->given_fp;
	} else if (!m->full && m->card) {
		dav_fp_card(st->fp_key, st->fp_key_len, m->card, fp);
		base = fp;
	}
	strftime(today, sizeof today, "%Y-%m-%d", localtime_r(&now, &tm));
	ret = dav_merge(mem_ctx, c, (const char **) v, p, base, outlook_time(row, now),
			server_time(m->folder->ctx, h, m->path, c, m->href, current), st->fp_key, st->fp_key_len, today);
	if (ret == MAPISTORE_SUCCESS) ret = complete_members(m, h, mem_ctx, c, row, stubs, nstubs);
	if (ret == MAPISTORE_SUCCESS) ret = put_card(h, mem_ctx, m->path, c, current, now, etag);
	*cardp = c;
	return ret;
}

/* Whether the stored card is what Outlook holds: then Outlook's own change keys stand for it. */
static bool outlook_holds(TALLOC_CTX *mem_ctx, const struct dav_card *stored, const struct dav_card *opened,
			  char *v[DAV_F_COUNT], bool p[DAV_F_COUNT])
{
	char	*a;
	int	f;

	for (f = 0; f < DAV_F_COUNT; f++) {
		if (!dav_field_applies(stored, f)) continue;
		a = p[f] ? v[f] : opened ? dav_field_get(mem_ctx, opened, f) : NULL;
		if (f == DAV_F_LIST_MEMBERS && p[f]) a = dav_members_normalize(mem_ctx, stored, a);
		if (!same(a, dav_field_get(mem_ctx, stored, f))) return false;
	}
	return true;
}

/* ---- appointments ---- */

/* An exception Outlook saved (its embedded message), kept on the series until the series is saved. */
struct dav_exc_write {
	int64_t		rid;	/* UTC original start of the occurrence */
	struct SRow	*props;
};

static int64_t ft_value(const struct FILETIME *ft)
{
	return ((int64_t) ft->dwHighDateTime << 32) | ft->dwLowDateTime;
}

static struct SRow *row_dup(TALLOC_CTX *mem_ctx, const struct SRow *row)
{
	struct SRow *r = talloc_zero(mem_ctx, struct SRow);

	if (!r || !(r->lpProps = talloc_array(r, struct SPropValue, row ? row->cValues + 1 : 1))) {
		talloc_free(r);
		return NULL;
	}
	if (row) {
		mapi_copy_spropvalues(r, row->lpProps, r->lpProps, row->cValues);
		r->cValues = row->cValues;
	}
	return r;
}

/* An exception's embedded message saved: its properties wait on the series for the series' save (the occurrence's
   override is part of the series' object). */
static enum mapistore_error exception_save(struct dav_message *e)
{
	struct dav_message		*s = e->series;
	const struct SPropValue		*p = e->props ? dav_prop_find(e->props, e->folder->ctx->cal_tags.exception_replace_time) : NULL;
	int64_t				rid = p ? ft_value(&p->value.ft) : e->att ? e->att->exception_start : e->rid;
	struct dav_exc_write		*w;
	size_t				i;

	if (!rid) {
		/* Outlook online deleting one occurrence saves its new exception empty, then drops the occurrence from the
		   pattern (lab 2026-12-04): nothing to write */
		OC_DEBUG(1, "DAV backend: exception of mid 0x%"PRIx64" names no occurrence; not written\n", s->mid);
		return MAPISTORE_SUCCESS;
	}
	for (i = 0; i < s->nexc_w && s->exc_w[i].rid != rid; i++);
	if (i == s->nexc_w) {
		if (!(w = talloc_realloc(s, s->exc_w, struct dav_exc_write, s->nexc_w + 1))) return MAPISTORE_ERR_NO_MEMORY;
		s->exc_w = w;
		s->exc_w[s->nexc_w++].props = NULL;
	}
	talloc_free(s->exc_w[i].props);
	s->exc_w[i].rid = rid;
	return (s->exc_w[i].props = row_dup(s, e->props)) ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
}

static struct dav_ical *ical_copy(TALLOC_CTX *mem_ctx, const struct dav_ical *ic)
{
	char *text = dav_ical_render(mem_ctx, ic);

	return text ? dav_ical_parse(mem_ctx, text, strlen(text)) : NULL;
}

static int64_t rid_of(const struct dav_ical *ic, const struct dav_icomp *o)
{
	struct dav_line *l = dav_icomp_find(o, "RECURRENCE-ID", 0);

	return l ? dav_tz_utc(ic, l) : 0;
}

/* The object as an exception message's base: its override at rid as the master (the master when it has none). */
static struct dav_ical *occurrence_base(TALLOC_CTX *mem_ctx, const struct dav_ical *ic, int64_t rid)
{
	struct dav_ical		*c = ical_copy(mem_ctx, ic);
	struct dav_icomp	**o;
	size_t			n, i;

	o = c ? dav_ical_overrides(mem_ctx, c, &n) : NULL;
	for (i = 0; o && i < n; i++) {
		if (rid_of(c, o[i]) != rid) continue;
		dav_icomp_remove_child(c->root, dav_ical_master(c));
		dav_icomp_remove(o[i], "RECURRENCE-ID", 0);
		break;
	}
	return c;
}

/* The pattern Outlook sent: the RULE it gives the object and each exception's RECURRENCE-ID. false: none sent (or not
   one for this object). */
static bool blob_rule(TALLOC_CTX *mem_ctx, const struct dav_ical *ic, struct SRow *row, const struct dav_cal_tags *t,
		      char **rule, int64_t **starts, size_t *n)
{
	const struct SPropValue			*p = dav_prop_find(row, t->recur), *on = dav_prop_find(row, t->recurring);
	struct AppointmentRecurrencePattern	*arp;
	struct dav_ical				*c;
	struct dav_icomp			*m;
	struct dav_line				*ds;

	*n = 0;
	if (!p || (on && !on->value.b) || !ic) return false;
	arp = get_AppointmentRecurrencePattern(mem_ctx, (struct Binary_r *) &p->value.bin);
	c = arp ? ical_copy(mem_ctx, ic) : NULL;
	m = c ? dav_ical_master(c) : NULL;
	ds = m ? dav_icomp_find(m, "DTSTART", 0) : NULL;
	if (!ds || dav_recur_from_mapi(mem_ctx, c, arp, dav_line_param(mem_ctx, ds, "TZID"), starts, n) != MAPISTORE_SUCCESS) return false;
	*rule = dav_cfield_get(mem_ctx, c, m, DAV_C_RULE);
	return true;
}

/* Outlook's dismiss of a reminder: ReminderSet off with the signal time (its own, else the series') already past.
   shortcut: dismiss is told apart from "reminder off" by the signal time; a reminder turned off after it fired is
   treated as a dismiss — revisit if users report it */
static bool dismissed(const struct SRow *row, const struct SRow *series, const struct dav_cal_tags *t)
{
	const struct SPropValue	*on = dav_prop_find(row, t->reminder_set), *sig = dav_prop_find(row, t->reminder_signal_time);

	if (!sig && series) sig = dav_prop_find(series, t->reminder_signal_time);
	return on && !on->value.b && sig && ft_value(&sig->value.ft) / 10000000LL - 11644473600LL <= (int64_t) time(NULL);
}

/* Outlook's dismiss of a series' reminder: it moves the signal time on to the next occurrence, past the one due. */
static bool moved_on(TALLOC_CTX *mem, struct dav_context *ctx, const struct dav_message *m, const struct SRow *row)
{
	const struct SPropValue	*sig = dav_prop_find(row, ctx->cal_tags.reminder_signal_time);
	void			*cur = NULL;
	int64_t			now = ((int64_t) time(NULL) + 11644473600LL) * 10000000LL;

	if (!sig || !m->ical || dav_cal_get_prop(mem, m->ical, &ctx->cal_tags, dav_context_user_addrs(ctx),
						 ctx->cal_tags.reminder_signal_time, &cur) != MAPISTORE_SUCCESS) return false;
	return ft_value(cur) <= now && ft_value(&sig->value.ft) > ft_value(cur);
}

/* Outlook's dismiss of a single event (lab): ReminderSet off and the signal time absent or "never" (4501-01-01,
   [MS-OXOCAL] 2.2.1.20), while the stored event's reminder is already due. */
static bool dismissed_stored(TALLOC_CTX *mem, struct dav_context *ctx, const struct dav_message *m, const struct SRow *row)
{
	const struct SPropValue	*on = dav_prop_find(row, ctx->cal_tags.reminder_set);
	const struct SPropValue	*sig = dav_prop_find(row, ctx->cal_tags.reminder_signal_time);
	void			*cur = NULL;
	int64_t			now = ((int64_t) time(NULL) + 11644473600LL) * 10000000LL;

	if (!on || on->value.b || (sig && ft_value(&sig->value.ft) != 0x0CB34557A3DD4000LL) || !m->ical ||
	    dav_cal_get_prop(mem, m->ical, &ctx->cal_tags, dav_context_user_addrs(ctx),
			     ctx->cal_tags.reminder_signal_time, &cur) != MAPISTORE_SUCCESS) return false;
	return ft_value(cur) <= now;
}

/* Outlook's exceptions against server: each one it saved (its fields), each other its pattern lists (unchanged) and,
   when it sent its pattern, each override of server it no longer has (removed). base[i]: its "#" row, 0 if none.
   shortcut: an override's base is its row for the version Outlook was last shown, not the version its PCL names;
   version the "#" rows if a stale offline client ever reverts an occurrence edited elsewhere. */
static struct dav_cal_override *exception_entries(TALLOC_CTX *mem_ctx, struct dav_message *m, const struct dav_ical *server,
						  const char *norm, bool sent, const int64_t *starts, size_t nstarts,
						  uint64_t **basep, size_t *np)
{
	struct dav_context		*ctx = m->folder->ctx;
	struct AppointmentRecurrencePattern *arp;
	struct dav_cal_override		*o;
	struct dav_icomp		**so = NULL;
	uint64_t			fp[DAV_F_COUNT], *base;
	size_t				n = 0, nso = 0, i, j;
	char				*etag;

	/* the overrides Outlook can have as exceptions: one whose RECURRENCE-ID is no occurrence it never saw */
	if (sent && dav_recur_exceptions(mem_ctx, server, &arp, &so) == MAPISTORE_SUCCESS) nso = arp->ExceptionCount;
	o = talloc_zero_array(mem_ctx, struct dav_cal_override, m->nexc_w + nstarts + nso + 1);
	base = talloc_zero_array(mem_ctx, uint64_t, m->nexc_w + nstarts + nso + 1);
	if (!o || !base) return NULL;
	for (i = 0; i < m->nexc_w; i++, n++) {
		o[n].rid = m->exc_w[i].rid;
		dav_cal_props_to_fields(mem_ctx, m->exc_w[i].props, &ctx->cal_tags, occurrence_base(mem_ctx, server, o[n].rid),
					o[n].values, o[n].present);
		/* an occurrence's dismissed reminder is no write either */
		if (dismissed(m->exc_w[i].props, m->props, &ctx->cal_tags)) o[n].present[DAV_C_ALARM] = false;
	}
	for (i = 0; i < nstarts; i++) {
		for (j = 0; j < n && o[j].rid != starts[i]; j++);
		if (j < n) continue;
		o[n++].rid = starts[i];
	}
	for (i = 0; i < nso; i++) {
		int64_t rid = rid_of(server, so[i]);

		for (j = 0; j < nstarts && starts[j] != rid; j++);
		if (j < nstarts || !rid) continue;
		o[n].rid = rid;
		o[n++].removed = true;
	}
	for (i = 0; norm && i < n; i++) {
		struct timespec	ts = { .tv_sec = (time_t) (o[i].rid / 10000000LL - 11644473600LL) };
		struct tm	tm;
		char		buf[20];

		char		*key;
		size_t		k;

		if (!gmtime_r(&ts.tv_sec, &tm) || !strftime(buf, sizeof buf, "%Y%m%dT%H%M%SZ", &tm) ||
		    !(key = talloc_asprintf(mem_ctx, "%s#%s", norm, buf))) continue;
		if (m->has_given) {	/* the open before this upload recorded the server's rows */
			for (k = 0; k < m->ngiven_ovr && strcmp(m->given_ovr[k].key, key) != 0; k++);
			if (k < m->ngiven_ovr) base[i] = m->given_ovr[k].fp;
		} else if (dav_fp_get(ctx->fp, mem_ctx, ctx->username, key, fp, &etag) == MAPISTORE_SUCCESS) {
			base[i] = fp[0];
		}
	}
	*basep = base;
	*np = n;
	return o;
}

/* Outlook's zone in the object, for a WHEN of a zone it does not have yet. */
static void add_zone(TALLOC_CTX *mem_ctx, struct dav_ical *ic, struct SRow *row, const struct dav_cal_tags *t, const char *when)
{
	const char		*w = when ? strchr(when, '/') : NULL, *tz = w ? strchr(w + 1, '/') : NULL, *k = tz ? strrchr(when, '/') : NULL;
	const char		*vtzid = NULL;
	char			*tzid, *vtz, *text;
	struct dav_ical		*z;
	struct dav_icomp	*c, **ch;
	struct dav_line		*l;
	unsigned		i;

	if (!k || k <= tz + 1) return;	/* no zone (a TZID has '/' of its own) */
	tzid = talloc_strndup(mem_ctx, tz + 1, k - tz - 1);
	for (i = 0; tzid && (c = dav_ical_child(ic->root, "VTIMEZONE", i)); i++) {
		if ((l = dav_icomp_find(c, "TZID", 0)) && strcmp(l->value, tzid) == 0) return;
	}
	vtz = tzid ? dav_cal_vtimezone(mem_ctx, row, t, &vtzid) : NULL;
	text = vtz ? talloc_asprintf(mem_ctx, "BEGIN:VCALENDAR\r\n%sEND:VCALENDAR\r\n", vtz) : NULL;
	z = text ? dav_ical_parse(mem_ctx, text, strlen(text)) : NULL;
	c = z ? dav_ical_child(z->root, "VTIMEZONE", 0) : NULL;
	if (!c || !vtzid || strcmp(vtzid, tzid) != 0 || !(ch = talloc_realloc(ic->root, ic->root->children, struct dav_icomp *, ic->root->nchildren + 1))) {
		OC_DEBUG(1, "DAV backend: zone %s not added\n", tzid ? tzid : "?");
		return;
	}
	/* before the events, after the calendar's own lines */
	memmove(ch + 1, ch, ic->root->nchildren * sizeof *ch);
	ch[0] = talloc_steal(ic->root, c);
	c->at = ic->root->nchildren ? ch[1]->at : ic->root->nlines;
	ic->root->children = ch;
	ic->root->nchildren++;
}

/* When the server's version was made: its LAST-MODIFIED, else the server's DAV:getlastmodified (CalDAV clients
   need not write LAST-MODIFIED, and Outlook's offline edits carry no time of their own: lab), else when this
   process first saw its ETag. */
static time_t event_time(struct dav_context *ctx, struct dav_http *h, const char *path, const struct dav_ical *ic,
			 const char *norm, const char *etag)
{
	struct dav_line	*l = dav_icomp_find(dav_ical_master(ic), "LAST-MODIFIED", 0);
	struct tm	tm;
	time_t		t;

	memset(&tm, 0, sizeof tm);
	if (l && sscanf(l->value, "%4d%2d%2dT%2d%2d%2dZ", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec) == 6) {
		tm.tm_year -= 1900;
		tm.tm_mon -= 1;
		return timegm(&tm);
	}
	return (t = dav_last_modified(h, path)) ? t : dav_etag_time(ctx, norm, etag);
}

/* Fields Outlook may not change: someone else's meeting keeps its organizer's subject, place, time and rule; a series
   Outlook cannot show keeps its time and rule. */
static unsigned locked_fields(struct dav_context *ctx, const struct dav_ical *ic)
{
	struct dav_icomp	*m = dav_ical_master(ic);
	struct dav_line		*org = m ? dav_icomp_find(m, "ORGANIZER", 0) : NULL;
	unsigned		locked = 0;

	if (org && !dav_cal_is_user(org->value, ctx->username, dav_context_user_addrs(ctx))) {
		locked |= 1u << DAV_C_SUMMARY | 1u << DAV_C_LOCATION | 1u << DAV_C_WHEN | 1u << DAV_C_RULE;
	}
	if (dav_cal_unsupported(ic)) locked |= 1u << DAV_C_WHEN | 1u << DAV_C_RULE;
	return locked;
}

/* The user's own meeting sent (PidLidFInvited) or already sent before: Outlook's attendee list, which SOGo invites.
   A meeting only saved, not sent, invites no one yet. */
static void attendees_put(TALLOC_CTX *mem_ctx, struct dav_message *m, struct dav_ical *ic, struct SRow *row)
{
	struct dav_context	*ctx = m->folder->ctx;
	const struct SPropValue	*inv = dav_prop_find(row, ctx->cal_tags.f_invited);
	struct dav_icomp	*master = dav_ical_master(ic);

	if (!m->rcpt || !master || !((inv && inv->value.b) || dav_icomp_find(master, "ATTENDEE", 0))) return;
	dav_cal_set_attendees(mem_ctx, ic, m->rcpt, m->nrcpt, ctx->username, NULL, dav_context_user_addrs(ctx));
}

/* Outlook's Accept, Tentative or Decline: the user's PARTSTAT, which SOGo passes on to the organizer. */
static void response_put(TALLOC_CTX *mem_ctx, struct dav_context *ctx, struct dav_ical *ic, struct SRow *row)
{
	const struct SPropValue *p = dav_prop_find(row, ctx->cal_tags.response_status);

	if (p) dav_cal_set_response(mem_ctx, ic, dav_context_user_addrs(ctx), p->value.l);
}

struct event_write {
	char			*v[DAV_C_COUNT];
	bool			p[DAV_C_COUNT];
	bool			sent;		/* Outlook sent its pattern */
	bool			ack;		/* Outlook dismissed the reminder due */
	int64_t			*starts;
	size_t			nstarts;
	time_t			now;
	char			today[11];
};

/* GET the current event, merge Outlook's write into it, PUT it back if it did not change meanwhile (nothing to
   write: no PUT). */
static enum mapistore_error event_merge_put(struct dav_message *m, struct dav_http *h, TALLOC_CTX *mem_ctx, struct SRow *row,
					    struct event_write *w, struct dav_ical **icp, char **etag)
{
	const struct dav_settings	*st = dav_backend_settings();
	struct dav_context		*ctx = m->folder->ctx;
	struct dav_cal_override		*ovr;
	uint64_t			fp[DAV_F_COUNT], *base_ovr;
	const uint64_t			*base = NULL;
	char				*body, *current, *base_etag, *out;
	struct dav_ical			*ic;
	size_t				n;
	enum mapistore_error		ret;

	ret = dav_get(h, mem_ctx, m->path, &body, &current);
	if (ret != MAPISTORE_SUCCESS) return ret;
	if (!current || !(ic = dav_ical_parse(mem_ctx, body, strlen(body))) || !dav_ical_master(ic)) return MAPISTORE_ERR_INVALID_DATA;
	/* the base, as for a contact (see merge_put) */
	if (m->client_pcl) {
		if (dav_fp_version_get(ctx->fp, mem_ctx, ctx->username, m->href, m->client_pcl, fp, &base_etag) == MAPISTORE_SUCCESS) base = fp;
	} else if (m->has_given) {
		base = m->given_fp;
	} else if (!m->full && m->ical) {
		fp_event(st->fp_key, st->fp_key_len, m->ical, dav_ical_master(m->ical), fp);
		base = fp;
	}
	if (w->p[DAV_C_WHEN]) add_zone(mem_ctx, ic, row, &ctx->cal_tags, w->v[DAV_C_WHEN]);
	ovr = exception_entries(mem_ctx, m, ic, m->href, w->sent, w->starts, w->nstarts, &base_ovr, &n);
	if (!ovr) return MAPISTORE_ERR_NO_MEMORY;
	ret = dav_cal_merge(mem_ctx, ic, (const char **) w->v, w->p, base, ovr, n, base_ovr, outlook_time(row, w->now),
			    event_time(ctx, h, m->path, ic, m->href, current), st->fp_key, st->fp_key_len, w->today, locked_fields(ctx, ic));
	if (ret != MAPISTORE_SUCCESS) return ret;
	response_put(mem_ctx, ctx, ic, row);
	attendees_put(mem_ctx, m, ic, row);
	if (w->ack) dav_cal_acknowledge(ic, w->now);
	*icp = ic;
	if (!(out = dav_ical_render(mem_ctx, ic))) return MAPISTORE_ERR_NO_MEMORY;
	if (strcmp(out, body) == 0) {
		*etag = current;	/* nothing to write (a dismissed reminder, an unchanged upload) */
		return MAPISTORE_SUCCESS;
	}
	return dav_put(h, mem_ctx, m->path, out, "text/calendar; charset=utf-8", current, false, etag);
}

/* A new event, or Outlook's version again after another client deleted it (the UID kept): at a fresh href. */
static enum mapistore_error event_create(struct dav_message *m, struct dav_http *h, TALLOC_CTX *mem_ctx, struct SRow *row,
					 struct event_write *w, struct dav_ical **icp, char **pathp, char **etag)
{
	const struct dav_settings	*st = dav_backend_settings();
	struct dav_context		*ctx = m->folder->ctx;
	const struct SPropValue		*goid = dav_prop_find(row, ctx->cal_tags.global_object_id);
	struct dav_cal_override		*ovr;
	struct dav_icomp		*master;
	uint64_t			fp[DAV_F_COUNT], *base_ovr;
	const char			*tzid = NULL;
	char				*name = new_uid(mem_ctx), *uid, *vtz = NULL, *body, *rule;
	struct dav_ical			*ic, *base = m->ical;
	struct dav_ical			*gone;
	size_t				n, i;
	enum mapistore_error		ret;

	if (!name) return MAPISTORE_ERR_NO_MEMORY;
	uid = !m->ical && goid ? dav_cal_uid(mem_ctx, &goid->value.bin) : NULL;
	/* Outlook's Accept wrote someone else's meeting it just deleted as a new item: the meeting again, organizer and
	   attendees kept, the user's answer set (SOGo took the delete for a decline; this answer replaces it) */
	if (uid && *uid && (gone = dav_gone_meeting_take(mem_ctx, ctx, uid))) base = gone;
	if (base) {
		ic = ical_copy(mem_ctx, base);
	} else {
		const char *comp = ctx->kind == DAV_KIND_TASKS ? "VTODO" : "VEVENT";

		if (w->p[DAV_C_WHEN] && w->v[DAV_C_WHEN] && !strstr(w->v[DAV_C_WHEN], "//")) vtz = dav_cal_vtimezone(mem_ctx, row, &ctx->cal_tags, &tzid);
		body = talloc_asprintf(mem_ctx, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//openchange-next//dav//EN\r\n%s"
				       "BEGIN:%s\r\nUID:%s\r\nDTSTAMP:19700101T000000Z\r\nEND:%s\r\nEND:VCALENDAR\r\n",
				       vtz ? vtz : "", comp, uid && *uid ? uid : name, comp);
		ic = body ? dav_ical_parse(mem_ctx, body, strlen(body)) : NULL;
		/* the time first: the pattern is read against it */
		if (ic && w->p[DAV_C_WHEN]) dav_cfield_set(ic, dav_ical_master(ic), DAV_C_WHEN, w->v[DAV_C_WHEN]);
		if (ic && blob_rule(mem_ctx, ic, row, &ctx->cal_tags, &rule, &w->starts, &w->nstarts)) {
			w->sent = true;
			w->p[DAV_C_RULE] = true;
			w->v[DAV_C_RULE] = rule;
		}
	}
	if (!ic || !(master = dav_ical_master(ic))) return MAPISTORE_ERR_NO_MEMORY;
	if (w->p[DAV_C_WHEN]) add_zone(mem_ctx, ic, row, &ctx->cal_tags, w->v[DAV_C_WHEN]);
	/* what the object already says is the base: every value Outlook sent is its own */
	fp_event(st->fp_key, st->fp_key_len, ic, master, fp);
	ovr = exception_entries(mem_ctx, m, ic, NULL, w->sent, w->starts, w->nstarts, &base_ovr, &n);
	if (!ovr) return MAPISTORE_ERR_NO_MEMORY;
	for (i = 0; i < n; i++) {
		struct dav_icomp **so;
		size_t nso, k;
		uint64_t ofp[DAV_F_COUNT];

		so = dav_ical_overrides(mem_ctx, ic, &nso);
		for (k = 0; k < nso; k++) {
			if (rid_of(ic, so[k]) != ovr[i].rid) continue;
			fp_override(st->fp_key, st->fp_key_len, ic, so[k], ofp);
			base_ovr[i] = ofp[0];
		}
	}
	/* recreated: someone else's meeting or a series Outlook cannot show keeps its restrictions */
	ret = dav_cal_merge(mem_ctx, ic, (const char **) w->v, w->p, fp, ovr, n, base_ovr, outlook_time(row, w->now), 0,
			    st->fp_key, st->fp_key_len, w->today, base ? locked_fields(ctx, ic) : 0);
	if (ret != MAPISTORE_SUCCESS) return ret;
	response_put(mem_ctx, ctx, ic, row);
	attendees_put(mem_ctx, m, ic, row);
	*icp = ic;
	*pathp = talloc_asprintf(mem_ctx, "%s%s.ics", ctx->book_href, name);
	body = dav_ical_render(mem_ctx, ic);
	if (!*pathp || !body) return MAPISTORE_ERR_NO_MEMORY;
	if (base && base != m->ical) {
		/* SOGo passes an attendee's answer on to the organizer only when it changes an event it has (lab):
		   the meeting as it was, then Outlook's version */
		char *first = dav_ical_render(mem_ctx, base), *first_etag = NULL;

		if (!first) return MAPISTORE_ERR_NO_MEMORY;
		ret = dav_put(h, mem_ctx, *pathp, first, "text/calendar; charset=utf-8", NULL, true, &first_etag);
		if (ret != MAPISTORE_SUCCESS || !strcmp(first, body)) {
			*etag = first_etag;
			return ret;
		}
		return dav_put(h, mem_ctx, *pathp, body, "text/calendar; charset=utf-8", first_etag, false, etag);
	}
	return dav_put(h, mem_ctx, *pathp, body, "text/calendar; charset=utf-8", NULL, true, etag);
}

/* Whether the stored event is what Outlook holds: its fields, and each occurrence as Outlook has it. */
static bool event_holds(TALLOC_CTX *mem_ctx, struct dav_message *m, const struct dav_ical *stored, const struct event_write *w)
{
	const struct dav_settings	*st = dav_backend_settings();
	struct dav_icomp		*sm = dav_ical_master(stored), *om = m->ical ? dav_ical_master(m->ical) : NULL;
	struct dav_icomp		**so, **oo;
	uint64_t			a[DAV_F_COUNT], b[DAV_F_COUNT];
	size_t				nso, noo = 0, i, j, k;
	int				f;
	bool				found;

	for (f = 0; f < DAV_C_COUNT; f++) {
		if (!same(w->p[f] ? w->v[f] : om ? dav_cfield_get(mem_ctx, m->ical, om, f) : NULL, dav_cfield_get(mem_ctx, stored, sm, f))) return false;
	}
	so = dav_ical_overrides(mem_ctx, stored, &nso);
	oo = m->ical ? dav_ical_overrides(mem_ctx, m->ical, &noo) : NULL;
	for (i = 0; i < nso; i++) {
		int64_t rid = rid_of(stored, so[i]);

		for (k = 0; k < m->nexc_w && m->exc_w[k].rid != rid; k++);
		if (k < m->nexc_w) continue;	/* Outlook's own write of it */
		for (j = 0; j < noo && rid_of(m->ical, oo[j]) != rid; j++);
		if (j == noo) return false;
		fp_override(st->fp_key, st->fp_key_len, stored, so[i], a);
		fp_override(st->fp_key, st->fp_key_len, m->ical, oo[j], b);
		if (a[0] != b[0]) return false;
	}
	for (j = 0; j < noo; j++) {	/* gone, and not by Outlook */
		int64_t rid = rid_of(m->ical, oo[j]);

		for (i = 0, found = false; i < nso; i++) found |= rid_of(stored, so[i]) == rid;
		for (k = 0; !found && k < w->nstarts; k++) if (w->starts[k] == rid) return false;
		if (!found && !w->sent) return false;
	}
	return true;
}

/* Outlook's write of an appointment (and the exceptions it saved) into SOGo, merged field by field. */
static enum mapistore_error event_save(struct dav_message *m)
{
	struct dav_context		*ctx = m->folder->ctx;
	const struct dav_cal_tags	*t = &ctx->cal_tags;
	struct event_write		w;
	struct dav_http			*h;
	struct dav_ical			*ic = NULL, *got;
	struct SRow			*row;
	TALLOC_CTX			*tmp;
	char				*path, *etag = NULL, *body, *norm, *rule;
	struct tm			tm;
	int				attempt;
	unsigned			k;
	static const enum dav_cfield	whole[] = { DAV_C_SUMMARY, DAV_C_LOCATION, DAV_C_DESCRIPTION, DAV_C_CATEGORIES, DAV_C_CLASS };
	enum mapistore_error		ret = MAPISTORE_ERR_NOT_FOUND;

	if (m->path && !m->props && !m->nexc_w && !m->full) {
		return MAPISTORE_SUCCESS;	/* nothing written since the last save */
	}
	memset(&w, 0, sizeof w);
	w.now = time(NULL);
	strftime(w.today, sizeof w.today, "%Y-%m-%d", localtime_r(&w.now, &tm));
	tmp = talloc_new(NULL);
	row = tmp ? (m->props ? m->props : row_dup(tmp, NULL)) : NULL;
	h = row ? dav_context_http(ctx, tmp) : NULL;
	if (!h) {
		talloc_free(tmp);
		return row ? MAPISTORE_ERR_CONN_REFUSED : MAPISTORE_ERR_NO_MEMORY;
	}
	if (ctx->kind == DAV_KIND_TASKS) dav_task_props_to_fields(tmp, row, t, m->ical, w.v, w.p);
	else dav_cal_props_to_fields(tmp, row, t, m->ical, w.v, w.p);
	/* a reminder switched off after it fired is Outlook's dismiss, not "no reminder": the alarm stays, ACKNOWLEDGED
	   (or the reminder is back each time Outlook downloads the event again) */
	w.ack = dismissed(row, NULL, t) || dismissed_stored(tmp, ctx, m, row);
	if (w.ack) w.p[DAV_C_ALARM] = false;
	else w.ack = moved_on(tmp, ctx, m, row);
	/* a whole message: what it lacks, Outlook removed */
	for (k = 0; m->full && k < sizeof whole / sizeof whole[0]; k++) {
		if (!w.p[whole[k]]) {
			w.p[whole[k]] = true;
			w.v[whole[k]] = NULL;
		}
	}
	if (m->ical && blob_rule(tmp, m->ical, row, t, &rule, &w.starts, &w.nstarts)) w.sent = true;
	/* Outlook's answer to someone else's meeting in online mode writes a new item with the meeting's UID before
	   it deletes the one it had (lab; SOGo refuses a second event with that UID): it is the meeting, changed. The
	   new item takes its href, and the delete of the old one then finds nothing to remove. */
	if (!m->path && !m->ical) {
		const struct SPropValue	*goid = dav_prop_find(row, t->global_object_id);
		char			*uid = goid ? dav_cal_uid(tmp, &goid->value.bin) : NULL;
		struct dav_item		*same = uid && *uid ? dav_item_by_uid(ctx, uid) : NULL;

		if (same && same->ical && dav_cal_organized_by_other(same->ical, dav_context_user_addrs(ctx))) {
			/* as open_message fills them */
			if (!(m->href = talloc_strdup(m, same->norm)) || !(m->etag = talloc_strdup(m, same->etag)) ||
			    !(m->path = talloc_strdup(m, same->href)) || !talloc_reference(m, same->ical)) {
				talloc_free(tmp);
				return MAPISTORE_ERR_NO_MEMORY;
			}
			m->ical = same->ical;
		}
	}
	path = m->path;
	/* changed again meanwhile (412): merged again, at most 3 times */
	for (attempt = 0; path && attempt < 4; attempt++) {
		ret = event_merge_put(m, h, tmp, row, &w, &ic, &etag);
		if (ret != MAPISTORE_ERR_CONFLICT) break;
	}
	if (ret == MAPISTORE_ERR_NOT_FOUND) {
		ret = event_create(m, h, tmp, row, &w, &ic, &path, &etag);
	}
	if (ret != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "DAV backend: mid 0x%"PRIx64" not saved (%s)\n", m->mid, mapistore_errstr(ret));
		talloc_free(tmp);
		return ret;
	}
	/* no ETag in the answer: the stored version tells it */
	if (!etag && dav_get(h, tmp, path, &body, &etag) == MAPISTORE_SUCCESS && (got = dav_ical_parse(tmp, body, strlen(body)))) {
		ic = got;
	}
	norm = dav_href_norm(tmp, path);
	if (!etag || !norm) {
		OC_DEBUG(1, "DAV backend: mid 0x%"PRIx64" saved without an ETag; the next sync shows it\n", m->mid);
		dav_context_resync(ctx);
		talloc_free(tmp);
		return MAPISTORE_SUCCESS;
	}
	dav_change_record(ctx, dav_item_uri(tmp, ctx, norm), etag, m->client_ck, m->client_pcl,
			  !event_holds(tmp, m, ic, &w), &m->held_cn);
	ret = dav_item_put(ctx, m->mid, path, etag, NULL, ic);
	if (ret != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "DAV backend: index of mid 0x%"PRIx64" not updated (%s)\n", m->mid, mapistore_errstr(ret));
	}
	record_fingerprints(ctx, norm, etag, NULL, ic);
	/* the message is now the stored version: a later save merges from it */
	path = talloc_strdup(m, path);	/* may be m->path */
	talloc_free(m->href);
	talloc_free(m->etag);
	talloc_free(m->path);
	if (m->ical) talloc_unlink(m, m->ical);
	m->href = talloc_strdup(m, norm);
	m->etag = talloc_strdup(m, etag);
	m->path = path;
	m->ical = talloc_reference(m, ic) ? ic : NULL;
	m->full = false;
	m->exc_read = false;
	m->arp = NULL;
	m->exc = NULL;
	TALLOC_FREE(m->exc_w);
	m->nexc_w = 0;
	TALLOC_FREE(m->props);
	TALLOC_FREE(m->client_ck);
	TALLOC_FREE(m->client_pcl);
	talloc_free(tmp);
	return m->href && m->etag && m->path && m->ical ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
}

/* Outlook's write into SOGo, merged field by field with what other clients wrote (see dav_merge.c). */
static enum mapistore_error save(void *message, TALLOC_CTX *mem_ctx)
{
	struct dav_message		*m = message;
	const struct dav_settings	*st = dav_backend_settings();
	struct dav_context		*ctx;
	struct dav_http			*h;
	struct dav_card			*c = NULL, *got;
	struct SRow			*row;
	TALLOC_CTX			*tmp;
	char				*v[DAV_F_COUNT], *path, *etag = NULL, *body, *norm, **stubs = NULL;
	bool				p[DAV_F_COUNT];
	size_t				nstubs = 0;
	time_t				now = time(NULL);
	int				attempt;
	enum mapistore_error		ret = MAPISTORE_ERR_NOT_FOUND;

	if (!m || m->type != DAV_OBJ_MESSAGE || !st) {
		return MAPISTORE_ERR_INVALID_PARAMETER;
	}
	ctx = m->folder->ctx;
	if (m->series) return exception_save(m);
	if (dav_kind_ical(ctx->kind)) return event_save(m);
	tmp = talloc_new(NULL);
	row = tmp ? outlook_row(tmp, m) : NULL;
	h = row ? dav_context_http(ctx, tmp) : NULL;
	if (!h) {
		talloc_free(tmp);
		return row ? MAPISTORE_ERR_CONN_REFUSED : MAPISTORE_ERR_NO_MEMORY;
	}
	path = m->path;
	if (path && !m->props && !m->photo && !m->full) {
		talloc_free(tmp);
		return MAPISTORE_SUCCESS;	/* nothing written since the last save */
	}
	/* changed again meanwhile (412): merged again, at most 3 times */
	for (attempt = 0; path && attempt < 4; attempt++) {
		ret = merge_put(m, h, tmp, row, v, p, &stubs, &nstubs, now, &c, &etag);
		if (ret != MAPISTORE_ERR_CONFLICT) break;
	}
	if (ret == MAPISTORE_ERR_NOT_FOUND) {
		ret = create_put(m, h, tmp, row, v, p, &stubs, &nstubs, now, &c, &path, &etag);
	}
	if (ret != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "DAV backend: mid 0x%"PRIx64" not saved (%s)\n", m->mid, mapistore_errstr(ret));
		talloc_free(tmp);
		return ret;
	}
	/* no ETag in the answer: the stored version tells it */
	if (!etag && dav_get(h, tmp, path, &body, &etag) == MAPISTORE_SUCCESS && (got = dav_card_parse(tmp, body, strlen(body)))) {
		c = got;
	}
	norm = dav_href_norm(tmp, path);
	if (!etag || !norm) {
		OC_DEBUG(1, "DAV backend: mid 0x%"PRIx64" saved without an ETag; the next sync shows it\n", m->mid);
		dav_context_resync(ctx);
		talloc_free(tmp);
		return MAPISTORE_SUCCESS;
	}
	dav_change_record(ctx, dav_item_uri(tmp, ctx, norm), etag, m->client_ck, m->client_pcl,
			  !outlook_holds(tmp, c, m->card, v, p), &m->held_cn);
	ret = dav_item_put(ctx, m->mid, path, etag, c, NULL);
	if (ret != MAPISTORE_SUCCESS) {
		OC_DEBUG(1, "DAV backend: index of mid 0x%"PRIx64" not updated (%s)\n", m->mid, mapistore_errstr(ret));
	}
	record_fingerprints(ctx, norm, etag, c, NULL);
	/* the message is now the stored version: a later save merges from it */
	path = talloc_strdup(m, path);	/* may be m->path */
	talloc_free(m->href);
	talloc_free(m->etag);
	talloc_free(m->path);
	if (m->card) talloc_unlink(m, m->card);
	m->href = talloc_strdup(m, norm);
	m->etag = talloc_strdup(m, etag);
	m->path = path;
	m->card = talloc_reference(m, c) ? c : NULL;
	m->full = false;
	m->photo = NULL;
	TALLOC_FREE(m->props);
	TALLOC_FREE(m->client_ck);
	TALLOC_FREE(m->client_pcl);
	talloc_free(tmp);
	return m->href && m->etag && m->path && m->card ? MAPISTORE_SUCCESS : MAPISTORE_ERR_NO_MEMORY;
}

void dav_message_fill(struct mapistore_backend *backend)
{
	backend->folder.open_message = open_message;
	backend->folder.create_message = create_message;
	backend->message.save = save;
	backend->message.purge = purge;
	backend->message.create_attachment = create_attachment;
	backend->message.delete_attachment = delete_attachment;
	backend->properties.set_properties = set_properties;
	backend->message.get_message_data = get_message_data;
	backend->message.modify_recipients = modify_recipients;
	backend->message.get_attachment_table = get_attachment_table;
	backend->message.open_attachment = open_attachment;
	backend->message.open_embedded_message = open_embedded_message;
	backend->message.create_embedded_message = create_embedded_message;
}
