/*
   CardDAV mapistore backend: no network, no server.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/stat.h>
#include <time.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <curl/curl.h>

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "libmapi/libmapi_private.h"
#include "dav_backend.h"
#include "dav_vcard.h"
#include "dav_ical.h"
#include "dav_tz.h"
#include "dav_recur.h"
#include "dav_cal.h"
#include "dav_map.h"
#include "dav_http.h"
#include "dav_fpstore.h"
#include "mapiproxy/libmapistore/backends/namedprops_backend.h"
#include "gen_ndr/ndr_property.h"

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "dav backend check failed at %d: %s\n", __LINE__, #c); \
    return 1; \
} } while (0)

enum mapistore_error mapistore_backend_registered(const char *);

static TALLOC_CTX *root;
static const char *fixture, *vcf_dir, *carddav_fake;

static int write_file(const char *path, size_t len, mode_t mode)
{
    FILE *f = fopen(path, "w");
    size_t i;
    if (!f) return 1;
    for (i = 0; i < len; i++) fputc('A' + (int)(i % 26), f);
    fclose(f);
    return chmod(path, mode);
}

static int test_inert_when_unconfigured(void)
{
    struct mapistore_backend b;
    struct mapistore_contexts_list *l = (void *)1;
    void *ctx = NULL;
    memset(&b, 0, sizeof b);
    CHECK(mapistore_backend_init_defaults(&b) == MAPISTORE_SUCCESS);
    dav_backend_fill(&b);
    CHECK(b.backend.init() == MAPISTORE_SUCCESS);
    CHECK(dav_backend_settings() == NULL);
    CHECK(b.backend.list_contexts("u", NULL, root, &l) == MAPISTORE_SUCCESS && l == NULL);
    CHECK(b.backend.create_context(root, NULL, NULL, "dav://u/", &ctx) == MAPISTORE_ERR_NOT_AVAILABLE);
    return 0;
}

static int test_settings_key_file(void)
{
    char *path = talloc_asprintf(root, "%s/fp.key", fixture);
    struct loadparm_context *lp = loadparm_init(root);
    struct dav_settings *s;
    CHECK(path && lp);
    CHECK(dav_settings_load(root, lp) == NULL); /* no dav_url */
    CHECK(lpcfg_set_cmdline(lp, "mapistore:dav_url", "https://sogo.invalid/dav/%u/Contacts/"));
    CHECK(dav_settings_load(root, lp) == NULL); /* no key file configured */
    CHECK(lpcfg_set_cmdline(lp, "mapistore:dav_fingerprint_key_file", path));
    CHECK(dav_settings_load(root, lp) == NULL); /* missing */
    if (write_file(path, 32, 0644)) return 1;
    CHECK(dav_settings_load(root, lp) == NULL); /* group/world readable */
    CHECK(chmod(path, 0600) == 0);
    if (write_file(path, 31, 0600)) return 1;
    CHECK(dav_settings_load(root, lp) == NULL); /* too short */
    if (write_file(path, 40, 0600)) return 1;
    CHECK((s = dav_settings_load(root, lp)) != NULL);
    CHECK(strcmp(s->url_template, "https://sogo.invalid/dav/%u/Contacts/") == 0);
    CHECK(s->fp_key_len == 40 && memcmp(s->fp_key, "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMN", 40) == 0);
    CHECK(s->cal_template == NULL); /* dav_calendar_url unset: the calendar side is inert */
    CHECK(lpcfg_set_cmdline(lp, "mapistore:dav_calendar_url", "https://sogo.invalid/dav/%u/Calendar/"));
    CHECK((s = dav_settings_load(root, lp)) != NULL);
    CHECK(s->cal_template && strcmp(s->cal_template, "https://sogo.invalid/dav/%u/Calendar/") == 0);
    CHECK(strcmp(s->url_template, "https://sogo.invalid/dav/%u/Contacts/") == 0);
    CHECK(DAV_KIND_CONTACTS != DAV_KIND_CALENDAR && strcmp(DAV_CALENDAR_URI, "dav://calendar/") == 0);
    CHECK(lpcfg_set_cmdline(lp, "mapistore:dav_url", ""));
    CHECK(dav_settings_load(root, lp) == NULL); /* empty = unset: inert */
    return 0;
}

static int test_backend_registers(void)
{
    CHECK(mapistore_init_backend() == MAPISTORE_SUCCESS);
    CHECK(mapistore_backend_registered("dav") == MAPISTORE_SUCCESS);
    return 0;
}

static int freed_calls, freed_zero;

static void cred_free_hook(const char *buf, size_t len)
{
    size_t i;
    freed_calls++;
    freed_zero = len > 0;
    for (i = 0; i < len; i++) if (buf[i]) freed_zero = 0;
}

static int test_cred_refcount(void)
{
    struct mapistore_backend b;

    memset(&b, 0, sizeof b);
    CHECK(mapistore_backend_init_defaults(&b) == MAPISTORE_SUCCESS);
    CHECK(b.backend.set_credentials("other", "x") == MAPISTORE_SUCCESS);	/* defaults: no-op */
    CHECK(b.backend.forget_credentials("other") == MAPISTORE_SUCCESS);
    dav_backend_fill(&b);
    dav_cred_set_free_hook(cred_free_hook);
    CHECK(dav_cred_get("alice") == NULL);
    CHECK(b.backend.set_credentials("alice", "s3cret") == MAPISTORE_SUCCESS);
    CHECK(b.backend.set_credentials("alice", "s3cret") == MAPISTORE_SUCCESS);
    CHECK(b.backend.set_credentials("bob", "other") == MAPISTORE_SUCCESS);
    CHECK(b.backend.forget_credentials("alice") == MAPISTORE_SUCCESS);
    CHECK(freed_calls == 0);
    CHECK(dav_cred_get("alice") && strcmp(dav_cred_get("alice"), "s3cret") == 0);
    CHECK(b.backend.forget_credentials("alice") == MAPISTORE_SUCCESS);
    CHECK(freed_calls == 1 && freed_zero);
    CHECK(dav_cred_get("alice") == NULL);
    CHECK(strcmp(dav_cred_get("bob"), "other") == 0);
    CHECK(b.backend.set_credentials("bob", "changed") == MAPISTORE_SUCCESS);	/* newest verified password wins */
    CHECK(freed_calls == 2 && freed_zero && strcmp(dav_cred_get("bob"), "changed") == 0);
    CHECK(b.backend.forget_credentials("bob") == MAPISTORE_SUCCESS);
    CHECK(freed_calls == 2 && dav_cred_get("bob"));
    CHECK(b.backend.forget_credentials("alice") == MAPISTORE_SUCCESS);	/* unknown: nothing to do */
    CHECK(freed_calls == 2);
    CHECK(b.backend.forget_credentials("bob") == MAPISTORE_SUCCESS);
    CHECK(freed_calls == 3 && freed_zero && dav_cred_get("bob") == NULL);
    dav_cred_set_free_hook(NULL);
    return 0;
}


static char *slurp(const char *name, size_t *len)
{
    char *path = talloc_asprintf(root, "%s/%s", vcf_dir, name), *buf;
    FILE *f = path ? fopen(path, "rb") : NULL;
    size_t n;
    if (!f) return NULL;
    buf = talloc_array(root, char, 65536);
    n = fread(buf, 1, 65535, f);
    fclose(f);
    buf[n] = '\0';
    *len = n;
    return buf;
}

static int roundtrip(const char *name, const char *kind)
{
    size_t len, i;
    char *in = slurp(name, &len), *lf, *out;
    struct dav_card *c;
    CHECK(in);
    c = dav_card_parse(root, in, len);
    CHECK(c && strcmp(dav_card_kind(c), kind) == 0);
    out = dav_card_render(root, c);
    CHECK(out && strcmp(out, in) == 0);
    /* same card with bare LF endings renders as CRLF */
    lf = talloc_array(root, char, len + 1);
    for (i = 0, len = 0; in[i]; i++) if (in[i] != '\r') lf[len++] = in[i];
    c = dav_card_parse(root, lf, len);
    CHECK(c && (out = dav_card_render(root, c)) && strcmp(out, in) == 0);
    return 0;
}

static int test_vcard_roundtrip_untouched(void)
{
    CHECK(roundtrip("contact_full.vcf", "VCARD") == 0);
    CHECK(roundtrip("list.vlf", "VLIST") == 0);
    CHECK(dav_card_parse(root, "BEGIN:VEVENT\r\nEND:VEVENT\r\n", 26) == NULL);
    CHECK(dav_card_parse(root, "hello", 5) == NULL);
    CHECK(dav_card_parse(root, "BEGIN:VCARD\r\nFN:x\r\n", 19) == NULL); /* no END */
    return 0;
}

static int test_vcard_folding_utf8(void)
{
    char note[512] = "NOTE:", *out, *p, *card;
    struct dav_card *c;
    struct dav_line *l;
    int i;
    for (i = 0; i < 100; i++) strcat(note, i % 2 ? "\xc3\xa7" : "\xc3\xa3"); /* 200 octets of ç/ã */
    c = dav_card_parse(root, "BEGIN:VCARD\r\nFN:x\r\nEND:VCARD\r\n", 30);
    CHECK(c);
    dav_card_set(c, "NOTE", NULL, 0, note + 5);
    out = dav_card_render(root, c);
    CHECK(out);
    for (p = out; *p; ) {
        char *e = strstr(p, "\r\n");
        CHECK(e && e - p <= 75);
        /* a fold must start on a character boundary */
        if (*p == ' ') CHECK(((unsigned char)p[1] & 0xC0) != 0x80);
        p = e + 2;
    }
    card = talloc_strdup(root, out);
    c = dav_card_parse(root, card, strlen(card));
    CHECK(c && (l = dav_card_find(c, "NOTE", NULL, 0)) && strcmp(l->value, note + 5) == 0);
    return 0;
}

static int test_vcard_escape(void)
{
    char *u = dav_text_unescape(root, "a\\,b\\;c\\nd\\\\e"), *e;
    CHECK(strcmp(u, "a,b;c\nd\\e") == 0);
    e = dav_text_escape(root, u);
    CHECK(strcmp(e, "a\\,b\\;c\\nd\\\\e") == 0);
    return 0;
}

static int test_vcard_set_keeps_unknown(void)
{
    size_t len;
    char *in = slurp("contact_full.vcf", &len), *out;
    struct dav_card *c = dav_card_parse(root, in, len);
    struct dav_line *l;
    CHECK(c);
    CHECK((l = dav_card_find(c, "TEL", "cell", 0)) && strcmp(l->value, "+55 11 90000-0001") == 0);
    CHECK((l = dav_card_find(c, "tel", "WORK", 0)) && strstr(l->value, "0002"));
    CHECK(dav_card_find(c, "TEL", "fax", 1) == NULL);
    dav_card_set(c, "TEL", "cell", 0, "+55 11 98888-7777");
    dav_card_set(c, "TEL", "pager", 0, "123");              /* new line */
    dav_card_set(c, "EMAIL", "OTHER", 0, NULL);             /* remove */
    out = dav_card_render(root, c);
    CHECK(strstr(out, "TEL;TYPE=CELL,VOICE,pref:+55 11 98888-7777\r\n"));
    CHECK(strstr(out, "TEL;TYPE=pager:123\r\n"));
    CHECK(!strstr(out, "outra@exemplo.test"));
    CHECK(strstr(out, "X-PHONE-CUSTOM;X-FOO=bar:valor desconhecido\r\n"));
    CHECK(strstr(out, "X-ABUID:11111111-2222-3333-4444-555555555555:ABPerson\r\n"));
    CHECK(strstr(out, "ITEM1.X-ABLABEL:Ramal Custom\r\n"));
    CHECK(strstr(out, "PHOTO;TYPE=PNG;ENCODING=b:iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAD\r\n UlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==\r\n"));
    CHECK(strstr(out, "NOTE:Linha um\\nLinha dois com acentua\xc3\xa7\xc3\xa3o: \xc3\xa7\xc3\xa3o\\, \xc3\xa3\\; fim.\\nLinha tres\r\n"));
    return 0;
}

static int test_vlist_parse(void)
{
    size_t len;
    char *in = slurp("list.vlf", &len);
    struct dav_card *c = dav_card_parse(root, in, len);
    struct dav_line *l;
    CHECK(c && strcmp(dav_card_kind(c), "VLIST") == 0);
    CHECK((l = dav_card_find(c, "CARD", NULL, 0)));
    CHECK(l->nparams == 2 && strcmp(l->params[0], "EMAIL=conceicao@exemplo.test") == 0 && strncmp(l->params[1], "FN=Dra.", 7) == 0);
    CHECK(strcmp(l->value, "16F4F4-6AFC4800-5-3CFB6140.vcf") == 0); /* unfolded */
    CHECK((l = dav_card_find(c, "CARD", NULL, 2)) && strcmp(l->value, "16F4F4-6AFC4800-9-3CFB6140.vcf") == 0);
    CHECK(dav_card_find(c, "CARD", NULL, 3) == NULL);
    CHECK((l = dav_card_find(c, "FN", NULL, 0)) && strcmp(l->value, "Lista Exemplo") == 0);
    CHECK(dav_card_find(c, "VERSION", NULL, 0));
    return 0;
}

static int test_vcard_trailing_data_rejected(void)
{
    const char *two = "BEGIN:VCARD\r\nFN:a\r\nEND:VCARD\r\nBEGIN:VCARD\r\nFN:b\r\nEND:VCARD\r\n";
    const char *blank = "BEGIN:VCARD\r\nFN:a\r\nEND:VCARD\r\n\r\n\n";
    const char *junk = "BEGIN:VCARD\r\nFN:a\r\nEND:VCARD\r\nX-JUNK:1";
    CHECK(dav_card_parse(root, two, strlen(two)) == NULL);
    CHECK(dav_card_parse(root, junk, strlen(junk)) == NULL);
    CHECK(dav_card_parse(root, blank, strlen(blank)) != NULL);
    return 0;
}

/* Fake mapped ids for the PidLid properties. */
static const struct dav_named_tags fake_tags = {
    .email_address = { 0x81000000 | PT_UNICODE, 0x81010000 | PT_UNICODE, 0x81020000 | PT_UNICODE },
    .email_display_name = { 0x81030000 | PT_UNICODE, 0x81040000 | PT_UNICODE, 0x81050000 | PT_UNICODE },
    .email_address_type = { 0x81060000 | PT_UNICODE, 0x81070000 | PT_UNICODE, 0x81080000 | PT_UNICODE },
    .file_under = 0x81090000 | PT_UNICODE, .has_picture = 0x810A0000 | PT_BOOLEAN,
    .work_street = 0x810B0000 | PT_UNICODE, .work_city = 0x810C0000 | PT_UNICODE,
    .work_state = 0x810D0000 | PT_UNICODE, .work_postal_code = 0x810E0000 | PT_UNICODE,
    .work_country = 0x810F0000 | PT_UNICODE, .work_po_box = 0x81100000 | PT_UNICODE,
    .dl_name = 0x81110000 | PT_UNICODE, .dl_members = 0x81120000 | PT_MV_BINARY,
    .dl_one_off_members = 0x81130000 | PT_MV_BINARY, .dl_checksum = 0x81140000 | PT_LONG,
    .email_original_display_name = { 0x81150000 | PT_UNICODE, 0x81160000 | PT_UNICODE, 0x81170000 | PT_UNICODE },
    .email_original_entryid = { 0x81180000 | PT_BINARY, 0x81190000 | PT_BINARY, 0x811A0000 | PT_BINARY },
    .abp_email_list = 0x811B0000 | PT_MV_LONG, .abp_array_type = 0x811C0000 | PT_LONG,
};

#define M5 "16F4F4-6AFC4800-5-3CFB6140"
#define M7 "16F4F4-6AFC4800-7-3CFB6140"
#define M9 "16F4F4-6AFC4800-9-3CFB6140"

/* ctx: number of known members (2: the free address -9 has no contact, 3: all known). */
static struct Binary_r *fake_eid(void *ctx, TALLOC_CTX *mem, const char *uid)
{
    const char *known[] = { M5, M7, M9 };
    int i, n = *(int *)ctx;
    for (i = 0; i < n; i++) {
        if (strcmp(uid, known[i]) == 0) {
            struct Binary_r *b = talloc(mem, struct Binary_r);
            b->lpb = (uint8_t *)talloc_asprintf(b, "EID-%s", uid);
            b->cb = strlen((char *)b->lpb);
            return b;
        }
    }
    return NULL;
}

static char *fake_uid(void *ctx, TALLOC_CTX *mem, const struct Binary_r *b)
{
    if (b->cb < 5 || memcmp(b->lpb, "EID-", 4) != 0) return NULL;
    return talloc_strndup(mem, (char *)b->lpb + 4, b->cb - 4);
}

static struct dav_card *load_card(const char *name)
{
    size_t len;
    char *in = slurp(name, &len);
    return in ? dav_card_parse(root, in, len) : NULL;
}

static const char *str_prop(const struct dav_card *c, const struct dav_member_resolver *r, uint32_t tag)
{
    void *v = NULL;
    if (dav_card_get_prop(root, c, &fake_tags, r, tag, &v) != MAPISTORE_SUCCESS) return NULL;
    return v;
}

static uint32_t contact_tags[] = {
    PidTagMessageClass, PidTagDisplayName, PidTagSurname, PidTagGivenName, PidTagMiddleName,
    PidTagDisplayNamePrefix, PidTagGeneration, PidTagBusinessTelephoneNumber, PidTagHomeTelephoneNumber,
    PidTagMobileTelephoneNumber, PidTagBusinessFaxNumber, PidTagCompanyName, PidTagDepartmentName, PidTagTitle,
    PidTagHomeAddressStreet, PidTagHomeAddressCity, PidTagHomeAddressStateOrProvince, PidTagHomeAddressPostalCode,
    PidTagHomeAddressCountry, PidTagHomeAddressPostOfficeBox, PidTagBody, PidTagBirthday, PidTagBusinessHomePage,
    PidTagAttachDataBinary, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};

/* Every property the card yields, as an SRow (what Outlook would send back unchanged). */
static struct SRow *card_row(const struct dav_card *c, const struct dav_member_resolver *r)
{
    const struct dav_named_tags *t = &fake_tags;
    uint32_t named[] = { t->email_address[0], t->email_address[1], t->email_address[2], t->email_display_name[0],
                         t->email_address_type[0], t->file_under, t->has_picture, t->work_street, t->work_city,
                         t->work_state, t->work_postal_code, t->work_country, t->work_po_box, t->dl_name,
                         t->dl_members, t->dl_one_off_members, t->dl_checksum };
    struct SRow *row = talloc_zero(root, struct SRow);
    size_t i, n = 24;
    memcpy(contact_tags + n, named, sizeof named);
    n += sizeof named / sizeof named[0];
    row->lpProps = talloc_zero_array(row, struct SPropValue, n);
    for (i = 0; i < n; i++) {
        void *v = NULL;
        if (dav_card_get_prop(row, c, t, r, contact_tags[i], &v) != MAPISTORE_SUCCESS) continue;
        set_SPropValue_proptag(&row->lpProps[row->cValues++], contact_tags[i], v);
    }
    return row;
}

static int test_map_contact_full(void)
{
    struct dav_card *c = load_card("contact_full.vcf");
    struct FILETIME *ft;
    struct Binary_r *photo;
    uint8_t *b;
    void *v;
    uint64_t nt;
    struct tm tm = { .tm_year = 85, .tm_mon = 2, .tm_mday = 27 };
    CHECK(c);
    CHECK(!strcmp(str_prop(c, NULL, PidTagMessageClass), "IPM.Contact"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagDisplayName), "Dra. Concei\xc3\xa7\xc3\xa3o \xc3\x82ngela Exemplo"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagSurname), "Exemplo"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagGivenName), "Concei\xc3\xa7\xc3\xa3o \xc3\x82ngela"));
    CHECK(str_prop(c, NULL, PidTagMiddleName) == NULL);
    CHECK(!strcmp(str_prop(c, NULL, PidTagDisplayNamePrefix), "Dra."));
    CHECK(str_prop(c, NULL, PidTagGeneration) == NULL);
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.file_under), "Exemplo, Concei\xc3\xa7\xc3\xa3o \xc3\x82ngela"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.email_address[0]), "conceicao@exemplo.test"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.email_address[1]), "conceicao.casa@exemplo.test"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.email_address[2]), "outra@exemplo.test"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.email_display_name[0]),
                  "Dra. Concei\xc3\xa7\xc3\xa3o \xc3\x82ngela Exemplo (conceicao@exemplo.test)"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.email_address_type[2]), "SMTP"));
    /* what Outlook's contacts address book and the form title need (MS-OXOCNTC 2.2.1.2.x) */
    CHECK(!strcmp(str_prop(c, NULL, PidTagSubject), "Dra. Concei\xc3\xa7\xc3\xa3o \xc3\x82ngela Exemplo"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.email_original_display_name[1]), "conceicao.casa@exemplo.test"));
    CHECK(dav_card_get_prop(root, c, &fake_tags, NULL, fake_tags.email_original_entryid[0], &v) == MAPISTORE_SUCCESS
          && ((struct Binary_r *) v)->cb > 20);
    CHECK(dav_card_get_prop(root, c, &fake_tags, NULL, fake_tags.abp_array_type, &v) == MAPISTORE_SUCCESS
          && *(uint32_t *) v == 7);
    CHECK(dav_card_get_prop(root, c, &fake_tags, NULL, fake_tags.abp_email_list, &v) == MAPISTORE_SUCCESS
          && ((struct LongArray_r *) v)->cValues == 3 && ((struct LongArray_r *) v)->lpl[2] == 2);
    CHECK(!strcmp(str_prop(c, NULL, PidTagBusinessTelephoneNumber), "+55 11 3000-0002"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagHomeTelephoneNumber), "+55 11 3000-0003"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagMobileTelephoneNumber), "+55 11 90000-0001"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagBusinessFaxNumber), "+55 11 3000-0004"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagCompanyName), "Empresa Exemplo Ltda"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagDepartmentName), "Diretoria"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagTitle), "Diretora"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.work_street), "Rua das Palmeiras, 100"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.work_city), "S\xc3\xa3o Paulo"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.work_state), "SP"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.work_postal_code), "01000-000"));
    CHECK(!strcmp(str_prop(c, NULL, fake_tags.work_country), "Brasil"));
    CHECK(str_prop(c, NULL, fake_tags.work_po_box) == NULL);
    CHECK(!strcmp(str_prop(c, NULL, PidTagHomeAddressStreet), "Avenida A\xc3\xa7\x61\xc3\xad 200\nFundos"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagHomeAddressCity), "Curitiba"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagBody),
                  "Linha um\nLinha dois com acentua\xc3\xa7\xc3\xa3o: \xc3\xa7\xc3\xa3o, \xc3\xa3; fim.\nLinha tres"));
    CHECK(!strcmp(str_prop(c, NULL, PidTagBusinessHomePage), "https://exemplo.test/"));
    CHECK(dav_card_get_prop(root, c, &fake_tags, NULL, PidTagBirthday, &v) == MAPISTORE_SUCCESS);
    ft = v;
    nt = ((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime;
    CHECK(nt == ((uint64_t)timegm(&tm) + 11644473600ULL) * 10000000ULL);
    CHECK(dav_card_get_prop(root, c, &fake_tags, NULL, fake_tags.has_picture, &v) == MAPISTORE_SUCCESS);
    b = v;
    CHECK(*b == 1);
    CHECK(dav_card_get_prop(root, c, &fake_tags, NULL, PidTagAttachDataBinary, &v) == MAPISTORE_SUCCESS);
    photo = v;
    CHECK(photo->cb == 70 && !memcmp(photo->lpb, "\x89PNG\r\n\x1a\n", 8) && !memcmp(photo->lpb + 62, "IEND", 4));
    CHECK(dav_card_get_prop(root, c, &fake_tags, NULL, fake_tags.dl_members, &v) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(dav_card_get_prop(root, c, &fake_tags, NULL, PidTagSubjectPrefix, &v) == MAPISTORE_ERR_NOT_FOUND);
    return 0;
}

static int same_fields(char *a[DAV_F_COUNT], char *b[DAV_F_COUNT])
{
    int f;
    for (f = 0; f < DAV_F_COUNT; f++) {
        if (!a[f] != !b[f] || (a[f] && strcmp(a[f], b[f]))) {
            fprintf(stderr, "field %d: [%s] vs [%s]\n", f, a[f] ? a[f] : "(null)", b[f] ? b[f] : "(null)");
            return 1;
        }
    }
    return 0;
}

static int test_map_props_to_fields_roundtrip(void)
{
    struct dav_card *c = load_card("contact_full.vcf"), *n;
    char *orig[DAV_F_COUNT], *again[DAV_F_COUNT], *props[DAV_F_COUNT], *out;
    bool present[DAV_F_COUNT];
    int f;
    CHECK(c);
    for (f = 0; f < DAV_F_COUNT; f++) orig[f] = dav_field_get(root, c, f);
    CHECK(orig[DAV_F_ADR_WORK] && !strcmp(orig[DAV_F_ADR_WORK], "\n\nRua das Palmeiras\\, 100\nS\xc3\xa3o Paulo\nSP\n01000-000\nBrasil"));
    CHECK(orig[DAV_F_BDAY] && !strcmp(orig[DAV_F_BDAY], "1985-03-27"));
    CHECK(orig[DAV_F_PHOTO] && orig[DAV_F_LIST_NAME] == NULL);
    /* fields -> new card -> fields */
    n = dav_card_parse(root, "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:x\r\nEND:VCARD\r\n", 44);
    CHECK(n);
    for (f = 0; f < DAV_F_COUNT; f++) dav_field_set(n, f, orig[f]);
    out = dav_card_render(root, n);
    CHECK(out && (n = dav_card_parse(root, out, strlen(out))));
    for (f = 0; f < DAV_F_COUNT; f++) again[f] = dav_field_get(root, n, f);
    CHECK(same_fields(orig, again) == 0);
    /* card -> MAPI properties -> fields: what Outlook sends back unchanged maps to the same fields */
    dav_props_to_fields(root, card_row(c, NULL), &fake_tags, NULL, NULL, props, present);
    CHECK(present[DAV_F_FN] && present[DAV_F_ADR_HOME] && present[DAV_F_PHOTO] && !present[DAV_F_LIST_MEMBERS]);
    CHECK(same_fields(orig, props) == 0);
    /* a partial address from Outlook keeps the components it did not send */
    {
        struct SPropValue p;
        struct SRow row = { .cValues = 1, .lpProps = &p };
        set_SPropValue_proptag(&p, fake_tags.work_city, "Campinas");
        dav_props_to_fields(root, &row, &fake_tags, NULL, c, props, present);
        CHECK(present[DAV_F_ADR_WORK] && !present[DAV_F_FN]);
        CHECK(!strcmp(props[DAV_F_ADR_WORK], "\n\nRua das Palmeiras\\, 100\nCampinas\nSP\n01000-000\nBrasil"));
    }
    return 0;
}

static int test_field_set_no_line_injection(void)
{
    struct dav_card *c = dav_card_parse(root, "BEGIN:VCARD\r\nVERSION:3.0\r\nEND:VCARD\r\n", 37);
    struct dav_member m = { "mailto:a@b.test", "x\r\nTEL:evil", "a@b.test\r\nTEL:evil" };
    struct dav_card *l = dav_card_parse(root, "BEGIN:VLIST\r\nEND:VLIST\r\n", 24);
    char *out;
    int f;
    CHECK(c && l);
    for (f = 0; f < DAV_F_COUNT; f++) {
        if (f == DAV_F_PHOTO) continue;
        dav_field_set(c, f, "x\r\nTEL:evil");
    }
    dav_field_set(c, DAV_F_PHOTO, "AAAA\r\nTEL:evil");
    out = dav_card_render(root, c);
    CHECK(out && (c = dav_card_parse(root, out, strlen(out))));
    CHECK(dav_card_find(c, "TEL", NULL, 4) == NULL); /* only the 4 mapped TEL lines */
    for (f = 0; f < (int)c->nlines; f++) CHECK(strcasecmp(c->lines[f].name, "TEL") || !strstr(c->lines[f].value, "evil") || strstr(c->lines[f].value, "\\n"));
    dav_list_set_members(l, NULL, &m, 1);
    dav_field_set(l, DAV_F_LIST_MEMBERS, "uid1\r\nTEL:evil");
    out = dav_card_render(root, l);
    CHECK(out && (l = dav_card_parse(root, out, strlen(out))));
    CHECK(dav_card_find(l, "TEL", NULL, 0) == NULL);
    return 0;
}

/* MS-OXOCNTC 4.x example list: PidLidDistributionListMembers (a one-off and a wrapped contact EntryID)
   with PidLidDistributionListChecksum 0xD4B0223A (algorithm of 3.1.5.11: polynomial 0xEDB88320, seed 0). */
static int dist_list_crc_vector(void)
{
    static const char *hex =
        "00000000812b1fa4bea310199d6e00dd010f540200000180540068006f006d00610073002000480061006d0062006f00720067"
        "00000053004d005400500000007500730065007200310040006500780061006d0070006c0065002e0063006f006d000000"
        "00000000c091add3519dcf11a4a900aa0047faa4c300000000c242428260001647ada95c0777b74be20700612a7bab49f64e"
        "4b9c52dbfb5a53aa1c000000f04ea60000612a7bab49f64e4b9c52dbfb5a53aa1c000000f0d5b00000";
    uint8_t buf[256];
    size_t i, n = strlen(hex) / 2;
    unsigned x;
    CHECK(n == 191);
    for (i = 0; i < n; i++) { CHECK(sscanf(hex + 2 * i, "%2x", &x) == 1); buf[i] = x; }
    CHECK(calculateCRC(buf, 0, n) == 0xD4B0223A);
    return 0;
}

static int test_map_list_members(void)
{
    struct dav_card *c = load_card("list.vlf"), *e;
    int two = 2, three = 3;
    struct dav_member_resolver r = { &two, fake_eid, fake_uid };
    struct BinaryArray_r *m, *o;
    struct OneOffEntryId *oo;
    struct dav_member *mem;
    char *fields[DAV_F_COUNT], *in, *out;
    bool present[DAV_F_COUNT];
    size_t n, i, len, total = 0;
    uint8_t *cat;
    void *v;
    static const uint8_t wrap[] = { 0, 0, 0, 0, 0xC0, 0x91, 0xAD, 0xD3, 0x51, 0x9D, 0xCF, 0x11, 0xA4, 0xA9, 0x00,
                                    0xAA, 0x00, 0x47, 0xFA, 0xA4, 0xC3 };
    static const uint8_t oneoff[] = { 0, 0, 0, 0, 0x81, 0x2B, 0x1F, 0xA4, 0xBE, 0xA3, 0x10, 0x19, 0x9D, 0x6E, 0x00,
                                      0xDD, 0x01, 0x0F, 0x54, 0x02 };
    CHECK(c);
    CHECK(!strcmp(str_prop(c, &r, PidTagMessageClass), "IPM.DistList"));
    CHECK(!strcmp(str_prop(c, &r, fake_tags.dl_name), "Lista Exemplo"));
    CHECK(!strcmp(str_prop(c, &r, PidTagDisplayName), "Lista Exemplo"));
    CHECK(!strcmp(dav_field_get(root, c, DAV_F_LIST_MEMBERS), M5 "\n" M7 "\n" M9));
    CHECK(dav_card_get_prop(root, c, &fake_tags, &r, fake_tags.dl_members, &v) == MAPISTORE_SUCCESS);
    m = v;
    CHECK(m->cValues == 3);
    CHECK(m->lpbin[0].cb == sizeof wrap + 4 + strlen(M5) && !memcmp(m->lpbin[0].lpb, wrap, sizeof wrap)
          && !memcmp(m->lpbin[0].lpb + sizeof wrap, "EID-" M5, 4 + strlen(M5)));
    CHECK(!memcmp(m->lpbin[1].lpb + sizeof wrap, "EID-" M7, 4 + strlen(M7)));
    /* free address (no contact): one-off entry with its name and address */
    CHECK(!memcmp(m->lpbin[2].lpb, oneoff, sizeof oneoff));
    CHECK((oo = get_OneOffEntryId(root, &m->lpbin[2])));
    CHECK(!strcmp(oo->DisplayName.lpszW, "Livre Exemplo") && !strcmp(oo->EmailAddress.lpszW, "livre@exemplo.test")
          && !strcmp(oo->AddressType.lpszW, "SMTP"));
    CHECK(dav_card_get_prop(root, c, &fake_tags, &r, fake_tags.dl_one_off_members, &v) == MAPISTORE_SUCCESS);
    o = v;
    CHECK(o->cValues == 3 && (oo = get_OneOffEntryId(root, &o->lpbin[1])));
    CHECK(!strcmp(oo->EmailAddress.lpszW, "conceicao.casa@exemplo.test"));
    for (i = 0; i < 3; i++) total += m->lpbin[i].cb;
    cat = talloc_array(root, uint8_t, total);
    for (i = 0, total = 0; i < 3; i++) { memcpy(cat + total, m->lpbin[i].lpb, m->lpbin[i].cb); total += m->lpbin[i].cb; }
    CHECK(dav_card_get_prop(root, c, &fake_tags, &r, fake_tags.dl_checksum, &v) == MAPISTORE_SUCCESS);
    CHECK(*(uint32_t *)v == calculateCRC(cat, 0, total));
    CHECK(dist_list_crc_vector() == 0);
    /* MAPI -> members: the free address comes back as mailto: (Task 7 makes its stub card) */
    CHECK(dav_props_members(root, card_row(c, &r), &fake_tags, &r, &mem, &n) && n == 3);
    CHECK(!strcmp(mem[0].key, M5) && !strcmp(mem[0].email, "conceicao@exemplo.test"));
    CHECK(!strcmp(mem[2].key, "mailto:livre@exemplo.test") && !strcmp(mem[2].name, "Livre Exemplo"));
    dav_props_to_fields(root, card_row(c, &r), &fake_tags, &r, NULL, fields, present);
    CHECK(present[DAV_F_LIST_MEMBERS] && !strcmp(fields[DAV_F_LIST_MEMBERS], M5 "\n" M7 "\nmailto:livre@exemplo.test"));
    CHECK(present[DAV_F_LIST_NAME] && !strcmp(fields[DAV_F_LIST_NAME], "Lista Exemplo"));
    /* the mailto: member Outlook sends back is SOGo's -9 line (same EMAIL): kept verbatim, nothing added */
    in = slurp("list.vlf", &len);
    dav_list_set_members(c, &r, mem, n);
    CHECK(!strcmp(dav_card_render(root, c), in));
    /* a new free address from Outlook becomes a CARD line with an empty value (Task 7 makes the stub);
       a member Outlook removed goes */
    mem[1].key = "mailto:nova@exemplo.test";
    mem[1].email = "nova@exemplo.test";
    mem[1].name = "Nova";
    dav_list_set_members(c, &r, mem, n);
    out = dav_card_render(root, c);
    CHECK(strstr(out, "CARD;EMAIL=nova@exemplo.test;FN=Nova:\r\n") && !strstr(out, "-7-") && strstr(out, "-9-")
          && strstr(out, "-5-"));
    {
        /* Outlook names a contact member by its e-mail display name "Name (address)": the address goes */
        struct Binary_r one[2] = { *dav_one_off(root, "Nome Sobrenome (NOME@exemplo.test)", "nome@exemplo.test"),
                                   *dav_one_off(root, "Outro (x@y.test)", "outro@exemplo.test") };
        struct SPropValue pv = { .ulPropTag = fake_tags.dl_one_off_members, .value.MVbin = { 2, one } };
        struct SRow row = { .cValues = 1, .lpProps = &pv };
        struct dav_member *nm;
        size_t nn;

        CHECK(dav_props_members(root, &row, &fake_tags, NULL, &nm, &nn) && nn == 2);
        CHECK(!strcmp(nm[0].name, "Nome Sobrenome") && !strcmp(nm[1].name, "Outro (x@y.test)"));
    }
    /* a member Outlook was never shown (no contact, no EMAIL) survives an Outlook write */
    in = talloc_asprintf(root, "BEGIN:VLIST\r\nCARD:unseen-uid.vcf\r\nCARD;EMAIL=a@b.test:gone.vcf\r\nFN:L\r\nEND:VLIST\r\n");
    c = dav_card_parse(root, in, strlen(in));
    CHECK(c);
    CHECK(dav_card_get_prop(root, c, &fake_tags, &r, fake_tags.dl_members, &v) == MAPISTORE_SUCCESS
          && ((struct BinaryArray_r *)v)->cValues == 1);
    dav_list_set_members(c, &r, mem, 0);
    out = dav_card_render(root, c);
    CHECK(strstr(out, "CARD:unseen-uid.vcf\r\n") && !strstr(out, "gone"));
    /* every member known: Outlook's list gives back exactly SOGo's member lines */
    r.ctx = &three;
    c = load_card("list.vlf");
    in = slurp("list.vlf", &len);
    CHECK(dav_props_members(root, card_row(c, &r), &fake_tags, &r, &mem, &n) && n == 3);
    dav_list_set_members(c, &r, mem, n);
    CHECK(!strcmp(dav_card_render(root, c), in));
    e = dav_card_parse(root, "BEGIN:VLIST\r\nEND:VLIST\r\n", 24);
    dav_list_set_members(e, &r, mem, n);
    for (i = 0; i < 3; i++) {
        struct dav_line *a = dav_card_find(c, "CARD", NULL, i), *b = dav_card_find(e, "CARD", NULL, i);
        CHECK(a && b && !strcmp(a->value, b->value) && a->nparams == 2 && b->nparams == 2
              && !strcmp(a->params[0], b->params[0]) && !strcmp(a->params[1], b->params[1]));
    }
    return 0;
}

/* A list with no members (Outlook saves one): no member properties at all, as Exchange gives; an empty
   multivalued property makes Outlook fail the whole folder's sync (E_INVALIDARG). */
static int test_map_list_empty(void)
{
    static const char in[] = "BEGIN:VLIST\r\nUID:e\r\nVERSION:1.0\r\nFN:Vazia\r\nEND:VLIST\r\n";
    struct dav_card *c = dav_card_parse(root, in, strlen(in));
    int two = 2;
    struct dav_member_resolver r = { &two, fake_eid, fake_uid };
    void *v;

    CHECK(c);
    CHECK(!strcmp(str_prop(c, &r, PidTagMessageClass), "IPM.DistList"));
    CHECK(dav_card_get_prop(root, c, &fake_tags, &r, fake_tags.dl_members, &v) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(dav_card_get_prop(root, c, &fake_tags, &r, fake_tags.dl_one_off_members, &v) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(dav_card_get_prop(root, c, &fake_tags, &r, fake_tags.dl_checksum, &v) == MAPISTORE_SUCCESS && *(uint32_t *)v == 0);
    return 0;
}

static int test_photo_cap(void)
{
    struct SPropValue p[2];
    struct SRow row = { .cValues = 2, .lpProps = p };
    struct Binary_r big = { .cb = 2 * 1024 * 1024 };
    char *fields[DAV_F_COUNT];
    bool present[DAV_F_COUNT];
    big.lpb = talloc_zero_array(root, uint8_t, big.cb);
    set_SPropValue_proptag(&p[0], PidTagDisplayName, "Foto Grande");
    set_SPropValue_proptag(&p[1], PidTagAttachDataBinary, &big);
    dav_props_to_fields(root, &row, &fake_tags, NULL, NULL, fields, present);
    CHECK(!present[DAV_F_PHOTO] && present[DAV_F_FN] && !strcmp(fields[DAV_F_FN], "Foto Grande"));
    big.cb = DAV_PHOTO_MAX;
    set_SPropValue_proptag(&p[1], PidTagAttachDataBinary, &big); /* copies the Binary_r */
    dav_props_to_fields(root, &row, &fake_tags, NULL, NULL, fields, present);
    CHECK(present[DAV_F_PHOTO] && fields[DAV_F_PHOTO]);
    return 0;
}

/* ---- CardDAV client against carddav_fake.py on 127.0.0.1 ---- */

static pid_t fake_pid;
static char fake_base[128];

static void fake_stop(void)
{
    if (fake_pid > 0) {
        kill(fake_pid, SIGTERM);
        waitpid(fake_pid, NULL, 0);
        fake_pid = 0;
    }
}

static int fake_start_mode(const char *mode, const char *home)
{
    char *portfile = talloc_asprintf(root, "%s/fake.port", fixture);
    char *state = talloc_asprintf(root, "%s/fake.state", fixture);
    int i, port = 0;
    FILE *f;

    unlink(portfile);
    fake_pid = fork();
    if (fake_pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (mode) execl("/usr/bin/python3", "python3", "-I", carddav_fake, mode, portfile, state, (char *)NULL);
        else execl("/usr/bin/python3", "python3", "-I", carddav_fake, portfile, state, (char *)NULL);
        _exit(127);
    }
    for (i = 0; i < 100 && !port; i++) {
        usleep(50000);
        if ((f = fopen(portfile, "r"))) {
            if (fscanf(f, "%d", &port) != 1) port = 0;
            fclose(f);
        }
    }
    if (!port) return 1;
    snprintf(fake_base, sizeof fake_base, "http://127.0.0.1:%d%s", port, home);
    return 0;
}

static int fake_start(void)
{
    return fake_start_mode(NULL, "/dav/u/Contacts/");
}

/* POST to a test-control endpoint of the fake. */
static int ctl(const char *what)
{
    CURL *c = curl_easy_init();
    char url[256];
    long st = 0;

    snprintf(url, sizeof url, "%.*s/_ctl/%s", (int)(strstr(fake_base, "/dav/") - fake_base), fake_base, what);
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, "");
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, fwrite);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, fopen("/dev/null", "w"));
    curl_easy_perform(c);
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &st);
    curl_easy_cleanup(c);
    return st == 200 ? 0 : 1;
}

#define BOOK "/dav/u/Contacts/personal/"
#define VC(n) "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:" n "\r\nFN:" n "\r\nEND:VCARD\r\n"

static struct dav_http *client(const char *pw)
{
    return dav_http_new(root, fake_base, "u", pw);
}

static int test_http_list_books(void)
{
    struct dav_http *h;
    struct dav_book *b;
    size_t n;

    CHECK(!fake_start());
    h = client("p");
    CHECK(dav_list_books(h, root, DAV_KIND_CONTACTS, &b, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(!strcmp(b[0].href, BOOK) && !strcmp(b[0].segment, "personal"));
    CHECK(!strcmp(b[0].displayname, "Personal") && b[0].sync_token);
    CHECK(dav_mkcol_book(h, DAV_KIND_CONTACTS, "/dav/u/Contacts/work/", "Trab & Co") == MAPISTORE_SUCCESS);
    CHECK(dav_mkcol_book(h, DAV_KIND_CONTACTS, "/dav/u/Contacts/work/", "x") == MAPISTORE_ERR_EXIST);
    CHECK(dav_rename_book(h, "/dav/u/Contacts/work/", "Trabalho") == MAPISTORE_SUCCESS);
    CHECK(dav_list_books(h, root, DAV_KIND_CONTACTS, &b, &n) == MAPISTORE_SUCCESS && n == 2 && !strcmp(b[1].displayname, "Trabalho"));
    CHECK(dav_delete_book(h, "/dav/u/Contacts/work/") == MAPISTORE_SUCCESS);
    CHECK(dav_list_books(h, root, DAV_KIND_CONTACTS, &b, &n) == MAPISTORE_SUCCESS && n == 1);
    talloc_free(h);
    fake_stop();
    return 0;
}

#define CAL "/dav/u/Calendar/personal/"
#define VE(n) "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:" n "\r\nSUMMARY:" n "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

static int test_http_list_calendars(void)
{
    struct dav_http *h;
    struct dav_book *b;
    size_t n;

    CHECK(!fake_start_mode("--caldav", "/dav/u/Calendar/"));
    h = client("p");
    /* personal (VEVENT+VTODO) and a VTODO-only calendar: one */
    CHECK(dav_list_books(h, root, DAV_KIND_CALENDAR, &b, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(!strcmp(b[0].href, CAL) && !strcmp(b[0].segment, "personal") && b[0].sync_token);
    CHECK(dav_mkcol_book(h, DAV_KIND_CALENDAR, "/dav/u/Calendar/work/", "Trabalho") == MAPISTORE_SUCCESS);
    CHECK(dav_list_books(h, root, DAV_KIND_CALENDAR, &b, &n) == MAPISTORE_SUCCESS && n == 2);	/* no component set = all */
    CHECK(!strcmp(b[1].segment, "work") && !strcmp(b[1].displayname, "Trabalho"));
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_mkcalendar(void)
{
    struct dav_http *h;

    CHECK(!fake_start_mode("--caldav", "/dav/u/Calendar/"));
    h = client("p");
    CHECK(dav_mkcol_book(h, DAV_KIND_CALENDAR, "/dav/u/Calendar/x/", "Trab & Co") == MAPISTORE_SUCCESS);
    CHECK(dav_mkcol_book(h, DAV_KIND_CALENDAR, "/dav/u/Calendar/x/", "again") == MAPISTORE_ERR_EXIST);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_calendar_multiget(void)
{
    struct dav_http *h;
    char *hrefs[2] = { CAL "a.ics", CAL "zz.ics" }, **bodies, **etags, *et;

    CHECK(!fake_start_mode("--caldav", "/dav/u/Calendar/"));
    h = client("p");
    CHECK(dav_put(h, root, CAL "a.ics", VE("a"), "text/calendar; charset=utf-8", NULL, true, &et) == MAPISTORE_SUCCESS && et);
    CHECK(dav_multiget(h, root, DAV_KIND_CALENDAR, CAL, hrefs, 2, &bodies, &etags) == MAPISTORE_SUCCESS);
    CHECK(bodies[0] && strstr(bodies[0], "UID:a") && etags[0] && !strcmp(etags[0], et) && !bodies[1] && !etags[1]);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_calendar_sync_token(void)
{
    struct dav_http *h;
    struct dav_change *ch;
    char *tok, *tok2, *tok3;
    size_t n;
    bool full;

    CHECK(!fake_start_mode("--caldav", "/dav/u/Calendar/"));
    h = client("p");
    CHECK(dav_put(h, root, CAL "a.ics", VE("a"), "text/calendar", NULL, true, NULL) == MAPISTORE_SUCCESS);
    CHECK(dav_put(h, root, CAL "b.ics", VE("b"), "text/calendar", NULL, true, NULL) == MAPISTORE_SUCCESS);
    CHECK(dav_sync(h, root, CAL, NULL, &ch, &n, &tok, &full) == MAPISTORE_SUCCESS && n == 2 && full && tok);
    CHECK(!ctl("edit?path=" CAL "a.ics"));
    CHECK(dav_sync(h, root, CAL, tok, &ch, &n, &tok2, &full) == MAPISTORE_SUCCESS);
    CHECK(n == 1 && !full && !strcmp(ch[0].href, CAL "a.ics") && ch[0].etag && strcmp(tok, tok2));
    CHECK(!ctl("delete?path=" CAL "b.ics"));
    CHECK(dav_sync(h, root, CAL, tok2, &ch, &n, &tok3, &full) == MAPISTORE_SUCCESS);
    CHECK(n == 1 && !strcmp(ch[0].href, CAL "b.ics") && !ch[0].etag);
    /* SOGo ignores If-Match on DELETE; the client checks the ETag itself */
    CHECK(dav_delete(h, CAL "a.ics", "\"stale\"") == MAPISTORE_ERR_CONFLICT);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_user_addresses(void)
{
    struct dav_http *h;
    char **a;
    size_t n;

    CHECK(!fake_start_mode("--caldav", "/dav/u/Calendar/"));
    h = client("p");
    CHECK(dav_user_addresses(h, root, &a, &n) == MAPISTORE_SUCCESS && n == 2);
    CHECK(!strcmp(a[0], "mailto:u@example.com") && !strcmp(a[1], "mailto:u.alias@example.com"));
    CHECK(!ctl("noprincipal"));
    CHECK(dav_user_addresses(h, root, &a, &n) == MAPISTORE_SUCCESS && n == 0);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_freebusy(void)
{
    struct dav_http *h;
    char *reply;

    CHECK(!fake_start_mode("--caldav", "/dav/u/Calendar/"));
    h = client("p");
    CHECK(dav_freebusy(h, root, "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\n"
                       "ATTENDEE:mailto:ana@example.com\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
                       &reply) == MAPISTORE_SUCCESS);
    CHECK(strstr(reply, "<C:recipient>mailto:ana@example.com</C:recipient>") != NULL);
    CHECK(strstr(reply, "FREEBUSY:20261209T120000Z/20261209T130000Z") != NULL);
    CHECK(dav_freebusy(h, root, "not a calendar", &reply) == MAPISTORE_ERR_INVALID_DATA && reply == NULL);
    CHECK(!ctl("noprincipal"));
    CHECK(dav_freebusy(h, root, "BEGIN:VFREEBUSY", &reply) == MAPISTORE_ERR_NOT_FOUND);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_sync_incremental(void)
{
    struct dav_http *h;
    struct dav_change *ch;
    char *etag_a, *etag_b, *tok, *tok2, *tok3, *body, *e2;
    size_t n;
    bool full;

    CHECK(!fake_start());
    h = client("p");
    CHECK(dav_put(h, root, BOOK "a.vcf", VC("a"), "text/vcard; charset=utf-8", NULL, true, &etag_a) == MAPISTORE_SUCCESS && etag_a);
    CHECK(dav_put(h, root, BOOK "b.vcf", VC("b"), "text/vcard; charset=utf-8", NULL, true, &etag_b) == MAPISTORE_SUCCESS);
    CHECK(etag_b && strcmp(etag_a, etag_b)); /* still valid after the next request */
    CHECK(dav_sync(h, root, BOOK, NULL, &ch, &n, &tok, &full) == MAPISTORE_SUCCESS);
    CHECK(n == 2 && full && tok && ch[0].etag && ch[1].etag);
    CHECK(!ctl("edit?path=" BOOK "a.vcf"));
    CHECK(dav_sync(h, root, BOOK, tok, &ch, &n, &tok2, &full) == MAPISTORE_SUCCESS);
    CHECK(n == 1 && !full && !strcmp(ch[0].href, BOOK "a.vcf") && ch[0].etag && strcmp(ch[0].etag, etag_a));
    CHECK(strcmp(tok, tok2));
    CHECK(!ctl("delete?path=" BOOK "b.vcf"));
    CHECK(dav_sync(h, root, BOOK, tok2, &ch, &n, &tok3, &full) == MAPISTORE_SUCCESS);
    CHECK(n == 1 && !strcmp(ch[0].href, BOOK "b.vcf") && ch[0].etag == NULL);
    /* GET and multiget */
    CHECK(dav_get(h, root, BOOK "a.vcf", &body, &e2) == MAPISTORE_SUCCESS && strstr(body, "X-EDITED") && e2);
    {
        char *hrefs[2] = { BOOK "a.vcf", BOOK "zz.vcf" };
        char **bodies, **etags;
        CHECK(dav_multiget(h, root, DAV_KIND_CONTACTS, BOOK, hrefs, 2, &bodies, &etags) == MAPISTORE_SUCCESS);
        CHECK(bodies[0] && strstr(bodies[0], "UID:a") && etags[0] && !strcmp(etags[0], e2) && !bodies[1] && !etags[1]);
    }
    CHECK(dav_get(h, root, BOOK "b.vcf", &body, NULL) == MAPISTORE_ERR_NOT_FOUND);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_sync_invalid_token_full(void)
{
    struct dav_http *h;
    struct dav_change *ch;
    char *tok, *tok2;
    size_t n;
    bool full;

    CHECK(!fake_start());
    h = client("p");
    CHECK(dav_put(h, root, BOOK "a.vcf", VC("a"), NULL, NULL, true, NULL) == MAPISTORE_SUCCESS);
    CHECK(dav_sync(h, root, BOOK, NULL, &ch, &n, &tok, &full) == MAPISTORE_SUCCESS);
    CHECK(!ctl("invalidate_token"));
    CHECK(dav_sync(h, root, BOOK, tok, &ch, &n, &tok2, &full) == MAPISTORE_SUCCESS);
    CHECK(full && n == 1 && ch[0].etag && tok2);
    /* SOGo answers an unknown token with 207: no error, tombstones for what is gone */
    CHECK(dav_sync(h, root, BOOK, "bogus", &ch, &n, &tok2, &full) == MAPISTORE_SUCCESS && !full);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_put_if_match_412(void)
{
    struct dav_http *h;
    char *etag, *e2;

    CHECK(!fake_start());
    h = client("p");
    CHECK(dav_put(h, root, BOOK "a.vcf", VC("a"), NULL, NULL, true, &etag) == MAPISTORE_SUCCESS);
    CHECK(dav_put(h, root, BOOK "a.vcf", VC("a2"), NULL, "\"nope\"", false, NULL) == MAPISTORE_ERR_CONFLICT);
    CHECK(dav_put(h, root, BOOK "a.vcf", VC("a2"), NULL, etag, false, &e2) == MAPISTORE_SUCCESS && e2 && strcmp(e2, etag));
    CHECK(dav_delete(h, BOOK "a.vcf", etag) == MAPISTORE_ERR_CONFLICT);
    CHECK(dav_delete(h, BOOK "a.vcf", e2) == MAPISTORE_SUCCESS);
    CHECK(dav_delete(h, BOOK "a.vcf", NULL) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(dav_put(h, root, BOOK "a.vcf", "x", "text/x\r\nX: y", NULL, false, NULL) == MAPISTORE_ERR_INVALID_PARAMETER);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_put_if_none_match_exists(void)
{
    struct dav_http *h;

    CHECK(!fake_start());
    h = client("p");
    CHECK(dav_put(h, root, BOOK "a.vcf", VC("a"), NULL, NULL, true, NULL) == MAPISTORE_SUCCESS);
    CHECK(dav_put(h, root, BOOK "a.vcf", VC("a"), NULL, NULL, true, NULL) == MAPISTORE_ERR_CONFLICT);
    talloc_free(h);
    fake_stop();
    return 0;
}

/* The captured SOGo responses (anonymized) served by the fake. */
static int test_http_sogo_fixtures(void)
{
    struct dav_http *h;
    struct dav_book *b;
    struct dav_change *ch;
    char *tok, **bodies, **etags, *hrefs[2] = { "/SOGo/dav/u/Contacts/personal/c1.vcf", "/SOGo/dav/u/Contacts/personal/c9.vcf" };
    char q[512];
    size_t n;
    bool full;

    CHECK(!fake_start());
    /* the captured paths are SOGo's: the client's home must be the one they live under */
    snprintf(q, sizeof q, "%.*s/SOGo/dav/u/Contacts/", (int)(strstr(fake_base, "/dav/") - fake_base), fake_base);
    h = dav_http_new(root, q, "u", "p");
    snprintf(q, sizeof q, "serve?file=%s/propfind_books.xml", vcf_dir);
    CHECK(!ctl(q));
    CHECK(dav_list_books(h, root, DAV_KIND_CONTACTS, &b, &n) == MAPISTORE_SUCCESS && n == 1);	/* the GAL directory is left out */
    CHECK(!strcmp(b[0].segment, "personal") && !strcmp(b[0].displayname, "Personal") && !strcmp(b[0].sync_token, "1794920267"));
    snprintf(q, sizeof q, "serve?file=%s/sync_incr.xml", vcf_dir);
    CHECK(!ctl(q));
    CHECK(dav_sync(h, root, "/SOGo/dav/u/Contacts/personal/", "1794920281", &ch, &n, &tok, &full) == MAPISTORE_SUCCESS);
    CHECK(n == 2 && !full && !strcmp(tok, "1794920281"));
    CHECK(!strcmp(ch[0].etag, "\"gcs00000002\"") && ch[1].etag == NULL);
    snprintf(q, sizeof q, "serve?file=%s/multiget.xml", vcf_dir);
    CHECK(!ctl(q));
    CHECK(dav_multiget(h, root, DAV_KIND_CONTACTS, "/SOGo/dav/u/Contacts/personal/", hrefs, 2, &bodies, &etags) == MAPISTORE_SUCCESS);
    CHECK(strstr(bodies[0], "UID:c1") && strstr(bodies[0], "END:VCARD") && !strcmp(etags[0], "\"gcs00000002\"") && !bodies[1]);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_href_norm(void)
{
    CHECK(!strcmp(dav_href_norm(root, "/a/b%40c/"), "/a/b@c"));
    CHECK(!strcmp(dav_href_norm(root, "http://h:1/a/%62.vcf"), "/a/b.vcf"));
    CHECK(!strcmp(dav_href_norm(root, "/a/x%2fy"), "/a/x%2Fy"));	/* an encoded slash stays one segment */
    CHECK(!strcmp(dav_href_norm(root, "/"), "/"));
    CHECK(dav_href_norm(root, "/a/../b") == NULL && dav_href_norm(root, "/a/%2e%2E/b") == NULL);
    CHECK(dav_href_norm(root, "/a/./b") == NULL && dav_href_norm(root, "/a/%00") == NULL);
    return 0;
}

/* A card named like its book is a card; hrefs outside the book, or escaping it, are ignored. */
static int test_http_hrefs_under_book(void)
{
    static const char sync_xml[] = "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\">"
        "<D:response><D:href>/dav/u/Contacts/personal/</D:href><D:propstat><D:prop><D:getetag>\"b\"</D:getetag></D:prop>"
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/dav/u/Contacts/personal/personal</D:href><D:propstat><D:prop><D:getetag>\"1\"</D:getetag></D:prop>"
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/dav/u/Contacts/other/x.vcf</D:href><D:propstat><D:prop><D:getetag>\"2\"</D:getetag></D:prop>"
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/dav/u/Contacts/personal/../other/y.vcf</D:href><D:propstat><D:prop><D:getetag>\"3\"</D:getetag></D:prop>"
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/dav/u/Contacts/personal/a%20b.vcf</D:href><D:propstat><D:prop><D:getetag>\"4\"</D:getetag>"
        "<C:address-data xmlns:C=\"urn:ietf:params:xml:ns:carddav\">BEGIN:VCARD</C:address-data></D:prop>"
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:sync-token>9</D:sync-token></D:multistatus>";
    char *path = talloc_asprintf(root, "%s/hrefs.xml", fixture), q[512], *tok, **bodies, **etags;
    char *want[2] = { BOOK "a b.vcf", BOOK "other.vcf" };
    struct dav_http *h;
    struct dav_change *ch;
    size_t n;
    bool full;
    FILE *f = fopen(path, "w");

    CHECK(f && fputs(sync_xml, f) >= 0 && fclose(f) == 0);
    CHECK(!fake_start());
    h = client("p");
    snprintf(q, sizeof q, "serve?file=%s", path);
    CHECK(!ctl(q));
    CHECK(dav_sync(h, root, BOOK, "1", &ch, &n, &tok, &full) == MAPISTORE_SUCCESS);
    CHECK(n == 2 && !strcmp(ch[0].href, BOOK "personal") && !strcmp(ch[1].href, BOOK "a%20b.vcf"));
    CHECK(dav_multiget(h, root, DAV_KIND_CONTACTS, BOOK, want, 2, &bodies, &etags) == MAPISTORE_SUCCESS);
    CHECK(bodies[0] && !strcmp(etags[0], "\"4\"") && !bodies[1]);
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_401_denied(void)
{
    struct dav_http *h;
    struct dav_book *b;
    size_t n;

    CHECK(!fake_start());
    h = client("wrong");
    CHECK(dav_list_books(h, root, DAV_KIND_CONTACTS, &b, &n) == MAPISTORE_ERR_DENIED);
    CHECK(!dav_http_new(root, "ftp://127.0.0.1/", "u", "p"));
    talloc_free(h);
    fake_stop();
    return 0;
}

static int test_http_timeout_conn_refused(void)
{
    struct dav_http *h;
    struct dav_book *b;
    size_t n;
    time_t t0;

    CHECK(!fake_start());
    h = client("p");
    CHECK(!ctl("fail?code=503"));
    CHECK(dav_list_books(h, root, DAV_KIND_CONTACTS, &b, &n) == MAPISTORE_ERR_CONN_REFUSED);
    CHECK(!ctl("fail?code=0") && !ctl("slow?secs=20"));
    t0 = time(NULL);
    CHECK(dav_list_books(h, root, DAV_KIND_CONTACTS, &b, &n) == MAPISTORE_ERR_CONN_REFUSED);
    CHECK(time(NULL) - t0 <= 17);
    talloc_free(h);
    fake_stop();
    return 0;
}

/* ---- the backend through the mapistore API, against the fake ---- */

/* In-memory mapistore indexing: fmid <-> URI, as the TDB/MySQL backends keep it. */
struct fake_index { uint64_t fmid[512]; char *uri[512]; size_t n; uint64_t next; };
static struct fake_index fidx = { .next = 0x100 };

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
    if (fidx.n == 512) return MAPISTORE_ERR_NO_MEMORY;
    fidx.fmid[fidx.n] = fmid;
    fidx.uri[fidx.n++] = talloc_strdup(root, uri);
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
static enum mapistore_error fi_list_folders(struct indexing_context *c, const char *u, TALLOC_CTX *mem, uint32_t *n,
                                           uint64_t **fmids, char ***uris)
{
    size_t i;
    *n = 0;
    *fmids = talloc_array(mem, uint64_t, fidx.n + 1);
    *uris = talloc_array(mem, char *, fidx.n + 1);
    for (i = 0; i < fidx.n; i++) {
        if (fidx.uri[i][strlen(fidx.uri[i]) - 1] != '/') continue;
        (*fmids)[*n] = fidx.fmid[i];
        (*uris)[(*n)++] = fidx.uri[i];
    }
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error fi_list_uris(struct indexing_context *c, const char *u, const char *prefix, TALLOC_CTX *mem,
                                        uint32_t *n, uint64_t **fmids, char ***uris)
{
    size_t i;
    *n = 0;
    *fmids = talloc_array(mem, uint64_t, fidx.n + 1);
    *uris = talloc_array(mem, char *, fidx.n + 1);
    for (i = 0; i < fidx.n; i++) {
        if (strncmp(fidx.uri[i], prefix, strlen(prefix)) != 0) continue;
        (*fmids)[*n] = fidx.fmid[i];
        (*uris)[(*n)++] = fidx.uri[i];
    }
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error fi_allocate(struct indexing_context *c, const char *u, uint64_t *fmid)
{
    *fmid = fidx.next++;
    return MAPISTORE_SUCCESS;
}
static enum mapistore_error fi_del_fmid(struct indexing_context *c, const char *u, uint64_t fmid, uint8_t flags)
{
    size_t i;
    for (i = 0; i < fidx.n; i++) {
        if (fidx.fmid[i] == fmid) {
            fidx.fmid[i] = fidx.fmid[--fidx.n];
            fidx.uri[i] = fidx.uri[fidx.n];
            return MAPISTORE_SUCCESS;
        }
    }
    return MAPISTORE_SUCCESS;
}
static struct indexing_context ictx = { .add_fmid = fi_add_fmid, .del_fmid = fi_del_fmid, .update_fmid = fi_update_fmid, .list_folders = fi_list_folders, .list_uris = fi_list_uris, .get_uri = fi_get_uri, .get_fmid = fi_get_fmid,
                                        .allocate_fmid = fi_allocate };

/* Named properties: the mapped ID of a PSETID_Address LID is the LID itself. */
static enum mapistore_error np_get_mapped_id(struct namedprops_context *np, struct MAPINAMEID nameid, uint16_t *id)
{
    *id = nameid.kind.lid;
    return MAPISTORE_SUCCESS;
}
static struct namedprops_context fake_np = { .get_mapped_id = np_get_mapped_id };
static struct mapistore_context fake_mstore = { .nprops_ctx = &fake_np };
static struct mapistore_connection_info dav_conn = { .username = "u", .mstore_ctx = &fake_mstore,
    .replica_guid = { .time_low = 0x11223344, .time_mid = 0x5566, .time_hi_and_version = 0x7788 } };
static struct mapistore_backend B;
static struct dav_settings test_settings;
static uint8_t test_key[32] = "0123456789abcdef0123456789abcdef";

#define EMAIL1 ((0x8083u << 16) | PT_UNICODE)
#define HAS_PICTURE ((0x8015u << 16) | PT_BOOLEAN)
#define DL_MEMBERS ((0x8055u << 16) | PT_MV_BINARY)

/* The fake running, the backend configured for it and the user's password known. */
static int backend_up_with(const char *mode, const char *home)
{
    CHECK(!fake_start_mode(mode, home));
    test_settings.url_template = talloc_asprintf(root, "%.*s/dav/%%u/%s",
                                                 (int)(strstr(fake_base, "/dav/") - fake_base), fake_base, home + strlen("/dav/u/"));
    /* --caldav: dav_url names the calendar home too, which holds no address book */
    test_settings.cal_template = mode ? test_settings.url_template : NULL;
    test_settings.fp_key = test_key;
    test_settings.fp_key_len = sizeof test_key;
    dav_backend_set_settings(&test_settings);
    dav_backend_set_sync_window(0);	/* each read sees the fake's latest state */
    memset(&B, 0, sizeof B);
    CHECK(mapistore_backend_init_defaults(&B) == MAPISTORE_SUCCESS);
    dav_backend_fill(&B);
    CHECK(dav_cred_set("u", "p") == MAPISTORE_SUCCESS);
    return 0;
}

static int backend_up(void)
{
    return backend_up_with(NULL, "/dav/u/Contacts/");
}

static void backend_down(void)
{
    dav_cred_forget("u");
    dav_backend_set_settings(NULL);
    fake_stop();
}

static int put(const char *name, const char *body)
{
    struct dav_http *h = client("p");
    char *href = talloc_asprintf(root, BOOK "%s", name);
    CHECK(dav_put(h, root, href, body, NULL, NULL, false, NULL) == MAPISTORE_SUCCESS);
    talloc_free(h);
    return 0;
}

static int put_fixture(const char *name, const char *fixture_name)
{
    size_t len;
    char *body = slurp(fixture_name, &len);
    CHECK(body);
    return put(name, body);
}

static struct dav_folder *book(const char *segment)
{
    void *folder = NULL;
    char *uri = talloc_asprintf(root, "dav://contacts/%s/", segment);
    return B.backend.create_context(root, &dav_conn, &ictx, uri, &folder) == MAPISTORE_SUCCESS ? folder : NULL;
}

/* MID and change number of the row named name (0 when absent); the row count in *count. */
static int row_of(struct dav_folder *f, const char *name, uint64_t *mid, uint64_t *cn, uint32_t *count)
{
    enum MAPITAGS cols[] = { dav_kind_ical(f->ctx->kind) ? PidTagSubject : PidTagDisplayName, PidTagMid, PidTagChangeNumber,
                             PidTagMessageClass };
    struct mapistore_property_data *d;
    void *t;
    uint32_t n, i;
    *mid = *cn = 0;
    CHECK(B.folder.open_table(f, root, MAPISTORE_MESSAGE_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS);
    CHECK(B.table.set_columns(t, 4, cols) == MAPISTORE_SUCCESS);
    for (i = 0; i < n; i++) {
        CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, i, &d) == MAPISTORE_SUCCESS);
        CHECK(d[1].error == MAPISTORE_SUCCESS && d[2].error == MAPISTORE_SUCCESS);
        if (d[0].error == MAPISTORE_SUCCESS && !strcmp(d[0].data, name)) {
            *mid = *(uint64_t *)d[1].data;
            *cn = *(uint64_t *)d[2].data;
        }
    }
    if (count) *count = n;
    return 0;
}

static bool has_id(const struct UI8Array_r *ids, uint64_t id)
{
    uint32_t i;
    for (i = 0; i < ids->cValues; i++) if (ids->lpui8[i] == id) return true;
    return false;
}

static int test_list_contexts_books(void)
{
    struct mapistore_contexts_list *l = NULL, *e;
    struct dav_http *h;
    int seen = 0;

    CHECK(!backend_up());
    CHECK(dav_backend_settings()->cal_template == NULL); /* dav_calendar_url unset: nothing of the calendar side */
    h = client("p");
    CHECK(dav_mkcol_book(h, DAV_KIND_CONTACTS, "/dav/u/Contacts/work/", "Trabalho") == MAPISTORE_SUCCESS);
    CHECK(dav_mkcol_book(h, DAV_KIND_CONTACTS, "/dav/u/Contacts/fam/", "Fam\xc3\xadlia") == MAPISTORE_SUCCESS);
    /* only personal: the other books are its subfolders (test_books_are_subfolders) */
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_SUCCESS);
    for (e = l; e; e = e->next) {
        CHECK(e->role == MAPISTORE_CONTACTS_ROLE && strncmp(e->url, DAV_CALENDAR_URI, strlen(DAV_CALENDAR_URI)) != 0);
        if (!strcmp(e->url, "dav://contacts/personal/")) { CHECK(e->main_folder && !strcmp(e->name, "Personal")); seen |= 1; }
    }
    CHECK(seen == 1 && !l->next);
    /* a user whose password the backend does not hold: an error, never an empty list */
    CHECK(B.backend.list_contexts("nobody", &ictx, root, &l) == MAPISTORE_ERR_CONN_REFUSED && l == NULL);
    talloc_free(h);
    backend_down();
    return 0;
}

/* Review Focus 2: SOGo down or refusing the password at logon keeps the contacts folders. */
static int test_list_contexts_sogo_down_keeps(void)
{
    struct mapistore_contexts_list *l = NULL;
    struct dav_folder *f;
    void *t;
    uint32_t n;

    CHECK(!backend_up());
    CHECK(!ctl("fail?code=503"));
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_ERR_CONN_REFUSED && l == NULL);
    CHECK(!ctl("fail?code=0"));
    dav_cred_forget("u");
    CHECK(dav_cred_set("u", "changed") == MAPISTORE_SUCCESS);
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_ERR_CONN_REFUSED && l == NULL);
    dav_cred_forget("u");
    CHECK(dav_cred_set("u", "p") == MAPISTORE_SUCCESS);
    CHECK((f = book("personal")) != NULL);
    fake_stop();
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_ERR_CONN_REFUSED && l == NULL);
    /* the folder answers with an error, not with an empty book */
    CHECK(B.folder.open_table(f, root, MAPISTORE_MESSAGE_TABLE, 1, &t, &n) == MAPISTORE_ERR_CONN_REFUSED);
    backend_down();
    return 0;
}

static int test_contents_table_contacts_and_lists(void)
{
    struct dav_folder *f;
    enum MAPITAGS ftags[] = { PidTagDisplayName, PidTagContainerClass, PidTagContentCount };
    struct mapistore_property_data fd[3];
    uint64_t mid_c, mid_l, cn;
    uint32_t n;

    CHECK(!backend_up());
    if (put_fixture(M5 ".vcf", "contact_full.vcf") || put_fixture("16F4F4-6AFC4800-3-3CFB6140.vcf", "list.vlf")) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "Dra. Concei\xc3\xa7\xc3\xa3o \xc3\x82ngela Exemplo", &mid_c, &cn, &n)) return 1;
    CHECK(n == 2 && mid_c && cn);
    if (row_of(f, "Lista Exemplo", &mid_l, &cn, NULL)) return 1;
    CHECK(mid_l && mid_l != mid_c);
    {
        enum MAPITAGS cols[] = { PidTagMessageClass, PidTagMid };
        struct mapistore_property_data *d;
        void *t;
        uint32_t i, contacts = 0, lists = 0;
        CHECK(B.folder.open_table(f, root, MAPISTORE_MESSAGE_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS);
        CHECK(B.table.set_columns(t, 2, cols) == MAPISTORE_SUCCESS);
        for (i = 0; i < n; i++) {
            CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, i, &d) == MAPISTORE_SUCCESS);
            contacts += !strcmp(d[0].data, "IPM.Contact") && *(uint64_t *)d[1].data == mid_c;
            lists += !strcmp(d[0].data, "IPM.DistList") && *(uint64_t *)d[1].data == mid_l;
        }
        CHECK(contacts == 1 && lists == 1);
    }
    CHECK(B.folder.get_child_count(f, MAPISTORE_MESSAGE_TABLE, &n) == MAPISTORE_SUCCESS && n == 2);
    CHECK(B.folder.get_child_count(f, MAPISTORE_FOLDER_TABLE, &n) == MAPISTORE_SUCCESS && n == 0);
    CHECK(B.properties.get_properties(f, root, 3, ftags, fd) == MAPISTORE_SUCCESS);
    CHECK(fd[0].error == 0 && !strcmp(fd[0].data, "Personal"));
    CHECK(fd[1].error == 0 && !strcmp(fd[1].data, "IPF.Contact"));
    CHECK(fd[2].error == 0 && *(uint32_t *)fd[2].data == 2);
    backend_down();
    return 0;
}

/* Online mode: the server filters and sorts the contents table (RopRestrict, RopSortTable). */
static int test_contents_table_sort_and_restrict(void)
{
    enum MAPITAGS cols[] = { PidTagDisplayName };
    struct SSortOrder by_name = { PidTagDisplayName, TABLE_SORT_DESCEND };
    struct SSortOrderSet sort = { 1, 0, 0, &by_name };
    struct mapi_SRestriction lists;
    struct mapistore_property_data *d;
    struct dav_folder *f;
    uint8_t status;
    void *t;
    uint32_t n;

    CHECK(!backend_up());
    if (put_fixture(M5 ".vcf", "contact_full.vcf") || put_fixture("16F4F4-6AFC4800-3-3CFB6140.vcf", "list.vlf")) return 1;
    CHECK((f = book("personal")) != NULL);
    CHECK(B.folder.open_table(f, root, MAPISTORE_MESSAGE_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS && n == 2);
    CHECK(B.table.set_columns(t, 1, cols) == MAPISTORE_SUCCESS);
    /* descending: "Lista Exemplo" before "Dra. ..." */
    CHECK(B.table.set_sort_order(t, &sort, &status) == MAPISTORE_SUCCESS && status == 0);
    CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, 0, &d) == MAPISTORE_SUCCESS && !strcmp(d[0].data, "Lista Exemplo"));
    by_name.ulOrder = TABLE_SORT_ASCEND;
    CHECK(B.table.set_sort_order(t, &sort, &status) == MAPISTORE_SUCCESS);
    CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, 1, &d) == MAPISTORE_SUCCESS && !strcmp(d[0].data, "Lista Exemplo"));
    /* only distribution lists */
    memset(&lists, 0, sizeof lists);
    lists.rt = RES_PROPERTY;
    lists.res.resProperty.relop = 4; /* RELOP_EQ */
    lists.res.resProperty.ulPropTag = PidTagMessageClass;
    lists.res.resProperty.lpProp.ulPropTag = PidTagMessageClass;
    lists.res.resProperty.lpProp.value.lpszW = "IPM.DistList";
    CHECK(B.table.set_restrictions(t, &lists, &status) == MAPISTORE_SUCCESS);
    CHECK(B.table.get_row_count(t, MAPISTORE_PREFILTERED_QUERY, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, 0, &d) == MAPISTORE_SUCCESS && !strcmp(d[0].data, "Lista Exemplo"));
    /* no restriction: every row again, still in the kept sort order */
    CHECK(B.table.set_restrictions(t, NULL, &status) == MAPISTORE_SUCCESS);
    CHECK(B.table.get_row_count(t, MAPISTORE_PREFILTERED_QUERY, &n) == MAPISTORE_SUCCESS && n == 2);
    CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, 1, &d) == MAPISTORE_SUCCESS && !strcmp(d[0].data, "Lista Exemplo"));
    backend_down();
    return 0;
}

static int test_open_contact_props_and_photo(void)
{
    enum MAPITAGS tags[] = { PidTagDisplayName, EMAIL1, HAS_PICTURE, PidTagHasAttachments, PidTagMessageFlags,
                             PidTagAttachDataBinary, PidTagMid };
    enum MAPITAGS atags[] = { PidTagAttachLongFilename, PidTagAttachmentContactPhoto, PidTagAttachDataBinary,
                              PidTagAttachMethod };
    struct mapistore_property_data d[7], ad[4];
    struct dav_folder *f;
    struct dav_card *c = load_card("contact_full.vcf");
    struct Binary_r *photo;
    void *msg, *list, *at, *att, *v;
    uint64_t mid_c, mid_l, cn;
    uint32_t n;

    CHECK(c && dav_card_get_prop(root, c, &fake_tags, NULL, PidTagAttachDataBinary, &v) == MAPISTORE_SUCCESS);
    photo = v;
    CHECK(!backend_up());
    if (put_fixture(M5 ".vcf", "contact_full.vcf") || put_fixture("16F4F4-6AFC4800-3-3CFB6140.vcf", "list.vlf")) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "Dra. Concei\xc3\xa7\xc3\xa3o \xc3\x82ngela Exemplo", &mid_c, &cn, NULL)) return 1;
    if (row_of(f, "Lista Exemplo", &mid_l, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid_c, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.get_properties(msg, root, 7, tags, d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == 0 && !strcmp(d[0].data, "Dra. Concei\xc3\xa7\xc3\xa3o \xc3\x82ngela Exemplo"));
    CHECK(d[1].error == 0 && !strcmp(d[1].data, "conceicao@exemplo.test"));
    CHECK(d[2].error == 0 && *(uint8_t *)d[2].data == 1);
    CHECK(d[3].error == 0 && *(uint8_t *)d[3].data == 1);
    CHECK(d[4].error == 0 && (*(uint32_t *)d[4].data & MSGFLAG_HASATTACH));
    CHECK(d[5].error == MAPISTORE_ERR_NOT_FOUND);	/* the picture is the attachment's, not the message's */
    CHECK(d[6].error == 0 && *(uint64_t *)d[6].data == mid_c);
    CHECK(B.message.get_attachment_table(msg, root, &at, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.message.open_attachment(msg, root, 1, &att) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(B.message.open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
    CHECK(B.properties.get_properties(att, root, 4, atags, ad) == MAPISTORE_SUCCESS);
    CHECK(ad[0].error == 0 && !strcmp(ad[0].data, "ContactPicture.jpg"));
    CHECK(ad[1].error == 0 && *(uint8_t *)ad[1].data == 1);
    CHECK(ad[2].error == 0 && ((struct Binary_r *)ad[2].data)->cb == photo->cb);
    CHECK(!memcmp(((struct Binary_r *)ad[2].data)->lpb, photo->lpb, photo->cb));
    CHECK(ad[3].error == 0 && *(uint32_t *)ad[3].data == 1);
    /* the list: its member card in this book is the wrapped EntryID of that contact's message */
    CHECK(B.folder.open_message(f, root, mid_l, false, &list) == MAPISTORE_SUCCESS);
    {
        enum MAPITAGS lt[] = { DL_MEMBERS, PidTagMessageClass };
        struct mapistore_property_data ld[2];
        struct BinaryArray_r *m;
        struct Binary_r inner;
        struct MessageEntryId *e;
        CHECK(B.properties.get_properties(list, root, 2, lt, ld) == MAPISTORE_SUCCESS);
        CHECK(ld[1].error == 0 && !strcmp(ld[1].data, "IPM.DistList"));
        CHECK(ld[0].error == 0 && (m = ld[0].data)->cValues == 3);
        CHECK(m->lpbin[0].cb > 21 && m->lpbin[0].lpb[20] == 0xC3);
        inner.cb = m->lpbin[0].cb - 21;
        inner.lpb = m->lpbin[0].lpb + 21;
        CHECK((e = get_MessageEntryId(root, &inner)) != NULL);
        CHECK(e->MessageType == eitLTPPrivateMessage && (uint64_t)e->MessageGlobalCounter.value == mid_c >> 16);
        CHECK((uint64_t)e->FolderGlobalCounter.value == f->fid >> 16);
        CHECK(m->lpbin[1].lpb[20] != 0xC3 && m->lpbin[2].lpb[20] != 0xC3);	/* not in the book: one-off */
        {
            /* and back: what Outlook sends names the same members */
            struct SPropValue p;
            struct SRow row = { .cValues = 1, .lpProps = &p };
            struct dav_member_resolver r;
            struct dav_member *mem;
            size_t k;
            dav_folder_resolver(f, &r);
            set_SPropValue_proptag(&p, DL_MEMBERS, m);
            CHECK(dav_props_members(root, &row, &f->ctx->tags, &r, &mem, &k) && k == 3);
            CHECK(!strcmp(mem[0].key, M5) && !strcmp(mem[1].key, "mailto:conceicao.casa@exemplo.test"));
            CHECK(!strcmp(mem[2].key, "mailto:livre@exemplo.test"));
            inner.lpb[4] ^= 1;	/* another store's entry is not resolved */
            CHECK(r.uid_for_entryid(r.ctx, root, &inner) == NULL);
        }
    }
    backend_down();
    return 0;
}

static int test_ics_incremental(void)
{
    struct dav_folder *f;
    struct UI8Array_r *ids;
    uint64_t mid_a, mid_b, cn_a, cn_b, mid, cn, dcn0, dcn1;
    uint32_t n;

    CHECK(!backend_up());
    if (put("a.vcf", VC("a")) || put("b.vcf", VC("b"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "a", &mid_a, &cn_a, NULL) || row_of(f, "b", &mid_b, &cn_b, NULL)) return 1;
    CHECK(mid_a && mid_b && cn_a && cn_b);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn0) == MAPISTORE_SUCCESS);
    CHECK(!has_id(ids, mid_a) && !has_id(ids, mid_b) && dcn0);
    /* edited by another client: a new change number for that card only */
    CHECK(!ctl("edit?path=" BOOK "a.vcf"));
    if (row_of(f, "a", &mid, &cn, NULL)) return 1;
    CHECK(mid == mid_a && cn != cn_a);
    if (row_of(f, "b", &mid, &cn, NULL)) return 1;
    CHECK(mid == mid_b && cn == cn_b);
    /* deleted by another client: in get_deleted_fmids, with a new change */
    CHECK(!ctl("delete?path=" BOOK "b.vcf"));
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn1) == MAPISTORE_SUCCESS);
    CHECK(has_id(ids, mid_b) && !has_id(ids, mid_a) && dcn1 != dcn0);
    if (row_of(f, "a", &mid, &cn, &n)) return 1;
    CHECK(n == 1);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_FOLDER_TABLE, 0, &ids, &dcn1) == MAPISTORE_SUCCESS && ids->cValues == 0);
    backend_down();
    return 0;
}

/* Review Focus 5: an unusable sync token never mints a second MID, and deletions are still seen. */
static int test_ics_token_invalid_no_dup_mids(void)
{
    struct dav_folder *f, *f2;
    struct UI8Array_r *ids;
    uint64_t mid_a, mid_b, mid, cn, dcn;
    uint32_t n;
    void *msg;

    CHECK(!backend_up());
    if (put("ta.vcf", VC("ta")) || put("tb.vcf", VC("tb"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "ta", &mid_a, &cn, NULL) || row_of(f, "tb", &mid_b, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid_a, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.folder.open_message(f, root, mid_b, false, &msg) == MAPISTORE_SUCCESS);
    /* RFC 6578 servers refuse the token: full listing */
    CHECK(!ctl("delete?path=" BOOK "tb.vcf") && !ctl("invalidate_token"));
    if (row_of(f, "ta", &mid, &cn, &n)) return 1;
    CHECK(n == 1 && mid == mid_a);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS);
    CHECK(has_id(ids, mid_b) && !has_id(ids, mid_a));
    /* SOGo answers an unknown token with every card plus tombstones */
    talloc_free(f->ctx->token);
    f->ctx->token = talloc_strdup(f->ctx, "1");
    CHECK(!ctl("edit?path=" BOOK "ta.vcf"));
    if (row_of(f, "ta", &mid, &cn, &n)) return 1;
    CHECK(n == 1 && mid == mid_a && f->ctx->nitems == 1);
    /* a new session lists everything: same MID, and a card it was given that went away is reported */
    CHECK(B.folder.open_message(f, root, mid_a, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(!ctl("delete?path=" BOOK "ta.vcf") && put("tc.vcf", VC("tc")) == 0);
    CHECK((f2 = book("personal")) != NULL);
    CHECK(B.folder.get_deleted_fmids(f2, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS);
    CHECK(has_id(ids, mid_a));
    if (row_of(f2, "tc", &mid, &cn, &n)) return 1;
    CHECK(n == 1 && mid && mid != mid_a && mid != mid_b);
    backend_down();
    return 0;
}

/* A MID the index still has for the book but no card has (Outlook deleted it, soft-deleted; an alias; or a
   deletion only another process saw): a later session reports it; not a live card's, a sibling book's or a
   record keyed by a suffix. */
static int test_deletion_from_index(void)
{
    struct dav_folder *f;
    struct UI8Array_r *ids;
    uint64_t mid_a, cn, dcn, fcn;
    enum MAPITAGS ft[] = { PidTagChangeNumber };
    struct mapistore_property_data fd[1];

    CHECK(!backend_up());
    if (put("ia.vcf", VC("ia"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "ia", &mid_a, &cn, NULL)) return 1;
    CHECK(B.properties.get_properties(f, root, 1, ft, fd) == MAPISTORE_SUCCESS && !fd[0].error);
    fcn = *(uint64_t *)fd[0].data;
    CHECK(fi_add_fmid(&ictx, "u", 0x7001, "dav://contacts/personal/gone.vcf") == MAPISTORE_SUCCESS);
    CHECK(fi_add_fmid(&ictx, "u", 0x7002, "dav://contacts/personal/ia.vcf#was") == MAPISTORE_SUCCESS);
    CHECK(fi_add_fmid(&ictx, "u", 0x7003, "dav://contacts/personalx/other.vcf") == MAPISTORE_SUCCESS);
    CHECK(fi_add_fmid(&ictx, "u", 0x7004, "dav://contacts/personal/#deleted") == MAPISTORE_SUCCESS);
    CHECK((f = book("personal")) != NULL);	/* a new session */
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS);
    CHECK(has_id(ids, 0x7001) && has_id(ids, 0x7002) && !has_id(ids, 0x7003) && !has_id(ids, 0x7004) && !has_id(ids, mid_a));
    /* a cached Outlook syncs only a folder whose hierarchy row changed: a deletion alone changes it */
    CHECK(B.properties.get_properties(f, root, 1, ft, fd) == MAPISTORE_SUCCESS && !fd[0].error && *(uint64_t *)fd[0].data != fcn);
    fi_del_fmid(&ictx, "u", 0x7001, 0);
    fi_del_fmid(&ictx, "u", 0x7002, 0);
    fi_del_fmid(&ictx, "u", 0x7003, 0);
    fi_del_fmid(&ictx, "u", 0x7004, 0);
    backend_down();
    return 0;
}

/* A card deleted while every client is away: each later session of the user reports it, until it is back. */
static int test_deletion_reaches_every_client(void)
{
    struct dav_folder *a, *b, *c;
    struct UI8Array_r *ids;
    uint64_t mid_x, cn, dcn;
    void *msg;

    CHECK(!backend_up());
    if (put("dx.vcf", VC("dx"))) return 1;
    CHECK((a = book("personal")) != NULL);
    if (row_of(a, "dx", &mid_x, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(a, root, mid_x, false, &msg) == MAPISTORE_SUCCESS);	/* PC1 and PC2 hold it */
    CHECK(!ctl("delete?path=" BOOK "dx.vcf"));
    CHECK((a = book("personal")) != NULL);	/* PC1 logs on */
    CHECK(B.folder.get_deleted_fmids(a, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && has_id(ids, mid_x));
    CHECK((b = book("personal")) != NULL);	/* PC2 logs on later */
    CHECK(B.folder.get_deleted_fmids(b, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && has_id(ids, mid_x));
    /* put back at the same href: no longer deleted, same MID */
    if (put("dx.vcf", VC("dx"))) return 1;
    CHECK((c = book("personal")) != NULL);
    CHECK(B.folder.get_deleted_fmids(c, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && !has_id(ids, mid_x));
    if (row_of(c, "dx", &cn, &dcn, NULL)) return 1;
    CHECK(cn == mid_x);
    CHECK((c = book("personal")) != NULL);
    CHECK(B.folder.get_deleted_fmids(c, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && !has_id(ids, mid_x));
    backend_down();
    return 0;
}

static int test_fp_written_on_read(void)
{
    struct dav_folder *f;
    uint64_t fp[DAV_F_COUNT], mid, cn;
    char *etag, *norm = "/dav/u/Contacts/personal/fp1.vcf";
    struct dav_item *it;
    void *msg;

    CHECK(!backend_up());
    if (put("fp1.vcf", VC("fp1"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "fp1", &mid, &cn, NULL)) return 1;
    CHECK(dav_fp_get(f->ctx->fp, root, "u", norm, fp, &etag) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK((it = dav_item_by_mid(f->ctx, mid)) != NULL);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", norm, fp, &etag) == MAPISTORE_SUCCESS && !strcmp(etag, it->etag));
    CHECK(fp[DAV_F_FN] == dav_fp(test_key, sizeof test_key, DAV_F_FN, "fp1"));
    CHECK(fp[DAV_F_NOTE] == dav_fp(test_key, sizeof test_key, DAV_F_NOTE, NULL));
    CHECK(fp[DAV_F_FN] != dav_fp((const uint8_t *)"another key, also 32 bytes long!", 32, DAV_F_FN, "fp1"));
    /* the next read after an edit elsewhere records the new version */
    CHECK(!ctl("edit?path=" BOOK "fp1.vcf"));
    if (row_of(f, "fp1", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", norm, fp, &etag) == MAPISTORE_SUCCESS && !strcmp(etag, dav_item_by_mid(f->ctx, mid)->etag));
    backend_down();
    return 0;
}

static int test_fpstore_memory(void)
{
    struct dav_fpstore *s = dav_fpstore_open(root, NULL);
    uint64_t fp[DAV_F_COUNT] = { 1, 2, 3 }, got[DAV_F_COUNT];
    char *etag, **gone, *live[] = { "/b/x" };
    size_t n;

    CHECK(s);
    CHECK(dav_fp_put(s, "u", "/b/x", fp, "\"1\"") == MAPISTORE_SUCCESS);
    CHECK(dav_fp_put(s, "u", "/b/y", fp, "\"2\"") == MAPISTORE_SUCCESS);
    CHECK(dav_fp_put(s, "u", "/c/z", fp, "\"3\"") == MAPISTORE_SUCCESS);
    CHECK(dav_fp_put(s, "v", "/b/y", fp, "\"4\"") == MAPISTORE_SUCCESS);
    fp[0] = 9;
    CHECK(dav_fp_put(s, "u", "/b/x", fp, "\"5\"") == MAPISTORE_SUCCESS);
    CHECK(dav_fp_get(s, root, "u", "/b/x", got, &etag) == MAPISTORE_SUCCESS && !strcmp(etag, "\"5\"") && got[0] == 9 && got[2] == 3);
    CHECK(dav_fp_get(s, root, "w", "/b/x", got, &etag) == MAPISTORE_ERR_NOT_FOUND);
    /* prune: only this user's rows of this book that are not live */
    CHECK(dav_fp_prune(s, "u", "/b", live, 1, root, &gone, &n) == MAPISTORE_SUCCESS && n == 1 && !strcmp(gone[0], "/b/y"));
    CHECK(dav_fp_get(s, root, "u", "/b/y", got, &etag) == MAPISTORE_ERR_NOT_FOUND);
    /* a tombstone: reported again on the next prune (another client of the user may not know yet) */
    CHECK(dav_fp_prune(s, "u", "/b", live, 1, root, &gone, &n) == MAPISTORE_SUCCESS && n == 1 && !strcmp(gone[0], "/b/y"));
    {
        char *both[] = { "/b/x", "/b/y" };
        /* listed again (put back): the tombstone goes */
        CHECK(dav_fp_prune(s, "u", "/b", both, 2, root, &gone, &n) == MAPISTORE_SUCCESS && n == 0);
        CHECK(dav_fp_prune(s, "u", "/b", live, 1, root, &gone, &n) == MAPISTORE_SUCCESS && n == 0);
    }
    CHECK(dav_fp_get(s, root, "v", "/b/y", got, &etag) == MAPISTORE_SUCCESS);
    CHECK(dav_fp_get(s, root, "u", "/c/z", got, &etag) == MAPISTORE_SUCCESS);
    CHECK(dav_fp_delete(s, "u", "/b/x") == MAPISTORE_SUCCESS);
    CHECK(dav_fp_get(s, root, "u", "/b/x", got, &etag) == MAPISTORE_ERR_NOT_FOUND);
    /* tombstone: no longer read, reported gone */
    CHECK(dav_fp_tombstone(s, "u", "/c/z") == MAPISTORE_SUCCESS);
    CHECK(dav_fp_get(s, root, "u", "/c/z", got, &etag) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(dav_fp_prune(s, "u", "/c", NULL, 0, root, &gone, &n) == MAPISTORE_SUCCESS && n == 1 && !strcmp(gone[0], "/c/z"));
    /* versions: the newest the PCL names; only the last DAV_FP_VERSIONS kept */
    {
        uint8_t x[11][22], pcl[2 * 23];
        struct Binary_r ck = { .cb = 22 }, p = { .cb = 46, .lpb = pcl };
        int i;
        for (i = 0; i < 11; i++) {
            memset(x[i], 0xEE, 22);
            x[i][21] = i;
            ck.lpb = x[i];
            fp[0] = 100 + i;
            CHECK(dav_fp_version_put(s, "u", "/b/v", &ck, fp, talloc_asprintf(root, "\"%d\"", i)) == MAPISTORE_SUCCESS);
        }
        ck.lpb = x[5];
        fp[0] = 105;
        CHECK(dav_fp_version_put(s, "u", "/b/v", &ck, fp, "\"5\"") == MAPISTORE_SUCCESS);	/* again: one row */
        pcl[0] = pcl[23] = 22;
        memcpy(pcl + 1, x[3], 22);
        memcpy(pcl + 24, x[5], 22);
        CHECK(dav_fp_version_get(s, root, "u", "/b/v", &p, got, &etag) == MAPISTORE_SUCCESS && got[0] == 105 && !strcmp(etag, "\"5\""));
        memcpy(pcl + 24, x[0], 22);	/* the oldest went: the next named one */
        CHECK(dav_fp_version_get(s, root, "u", "/b/v", &p, got, &etag) == MAPISTORE_SUCCESS && got[0] == 103);
        p.cb = 23;
        memcpy(pcl + 1, x[0], 22);
        CHECK(dav_fp_version_get(s, root, "u", "/b/v", &p, got, &etag) == MAPISTORE_ERR_NOT_FOUND);
        CHECK(dav_fp_version_get(s, root, "w", "/b/v", &p, got, &etag) == MAPISTORE_ERR_NOT_FOUND);
        CHECK(dav_fp_delete(s, "u", "/b/v") == MAPISTORE_SUCCESS);
        memcpy(pcl + 1, x[10], 22);
        CHECK(dav_fp_version_get(s, root, "u", "/b/v", &p, got, &etag) == MAPISTORE_ERR_NOT_FOUND);
    }
    talloc_free(s);
    return 0;
}


/* ---- field merge (no server) ---- */

static const char *TODAY = "2026-11-17";

static struct dav_card *card_of(const char *text)
{
    return dav_card_parse(root, text, strlen(text));
}

static void no_outlook(char *v[DAV_F_COUNT], bool p[DAV_F_COUNT])
{
    int f;
    for (f = 0; f < DAV_F_COUNT; f++) { v[f] = NULL; p[f] = false; }
}

#define MCARD(fn, cell) "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:m1\r\nFN:" fn "\r\nTEL;TYPE=CELL:" cell "\r\nEND:VCARD\r\n"

static int merge(struct dav_card *server, char *v[DAV_F_COUNT], bool p[DAV_F_COUNT], const uint64_t *base,
                 time_t ot, time_t st)
{
    return dav_merge(root, server, (const char **)v, p, base, ot, st, test_key, sizeof test_key, TODAY) != MAPISTORE_SUCCESS;
}

static int test_merge_only_outlook(void)
{
    struct dav_card *base = card_of(MCARD("Ana", "111")), *server = card_of(MCARD("Ana", "111"));
    uint64_t fp[DAV_F_COUNT];
    char *v[DAV_F_COUNT];
    bool p[DAV_F_COUNT];
    CHECK(base && server);
    dav_fp_card(test_key, sizeof test_key, base, fp);
    no_outlook(v, p);
    v[DAV_F_FN] = "Ana Maria"; p[DAV_F_FN] = true;
    v[DAV_F_TEL_CELL] = "111"; p[DAV_F_TEL_CELL] = true;
    CHECK(!merge(server, v, p, fp, 100, 200));	/* only Outlook changed it: Outlook's, whatever the times */
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_FN), "Ana Maria"));
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_TEL_CELL), "111"));
    CHECK(dav_field_get(root, server, DAV_F_NOTE) == NULL);
    return 0;
}

static int test_merge_only_server(void)
{
    struct dav_card *base = card_of(MCARD("Ana", "111")), *server = card_of(MCARD("Ana", "999"));
    uint64_t fp[DAV_F_COUNT];
    char *v[DAV_F_COUNT];
    bool p[DAV_F_COUNT];
    dav_fp_card(test_key, sizeof test_key, base, fp);
    no_outlook(v, p);
    v[DAV_F_FN] = "Ana"; p[DAV_F_FN] = true;
    v[DAV_F_TEL_CELL] = "111"; p[DAV_F_TEL_CELL] = true;	/* Outlook still has the old number */
    CHECK(!merge(server, v, p, fp, 300, 200));
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_TEL_CELL), "999"));
    CHECK(dav_field_get(root, server, DAV_F_NOTE) == NULL);
    /* neither side changed it, Outlook did not send it: kept */
    no_outlook(v, p);
    CHECK(!merge(server, v, p, fp, 300, 200) && !strcmp(dav_field_get(root, server, DAV_F_FN), "Ana"));
    return 0;
}

static int test_merge_both_outlook_newer_note(void)
{
    struct dav_card *base = card_of(MCARD("Ana", "111")), *server = card_of(MCARD("Ana", "222"));
    uint64_t fp[DAV_F_COUNT];
    char *v[DAV_F_COUNT], *note;
    bool p[DAV_F_COUNT];
    dav_fp_card(test_key, sizeof test_key, base, fp);
    no_outlook(v, p);
    v[DAV_F_TEL_CELL] = "333"; p[DAV_F_TEL_CELL] = true;
    CHECK(!merge(server, v, p, fp, 300, 200));
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_TEL_CELL), "333"));
    CHECK((note = dav_field_get(root, server, DAV_F_NOTE)) && !strcmp(note, "[2026-11-17 conflito] celular: 222"));
    return 0;
}

static int test_merge_both_server_newer_note(void)
{
    struct dav_card *base = card_of(MCARD("Ana", "111")), *server;
    uint64_t fp[DAV_F_COUNT];
    char *v[DAV_F_COUNT], *note;
    bool p[DAV_F_COUNT];
    server = card_of("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:m1\r\nFN:Ana\r\nTEL;TYPE=CELL:222\r\nNOTE:antes\r\n"
                     "PHOTO;ENCODING=b;TYPE=JPEG:QUJD\r\nEND:VCARD\r\n");
    dav_fp_card(test_key, sizeof test_key, base, fp);
    no_outlook(v, p);
    v[DAV_F_TEL_CELL] = "333"; p[DAV_F_TEL_CELL] = true;
    v[DAV_F_PHOTO] = "WFla"; p[DAV_F_PHOTO] = true;
    CHECK(!merge(server, v, p, fp, 200, 300));
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_TEL_CELL), "222"));
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_PHOTO), "QUJD"));
    note = dav_field_get(root, server, DAV_F_NOTE);
    CHECK(note && !strcmp(note, "antes\n[2026-11-17 conflito] celular: 333\n[2026-11-17 conflito] foto substitu\xc3\xad" "da"));
    /* a tie keeps the stored value */
    server = card_of(MCARD("Ana", "222"));
    CHECK(!merge(server, v, p, fp, 300, 300) && !strcmp(dav_field_get(root, server, DAV_F_TEL_CELL), "222"));
    return 0;
}

static int test_merge_no_base_note(void)
{
    struct dav_card *server = card_of("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:m1\r\nFN:Ana\r\nTEL;TYPE=CELL:111\r\n"
                                      "ADR;TYPE=WORK:;;Rua A\\, 1;Cidade;;;\r\nEND:VCARD\r\n");
    char *v[DAV_F_COUNT], *note;
    bool p[DAV_F_COUNT];
    no_outlook(v, p);
    v[DAV_F_FN] = "Ana"; p[DAV_F_FN] = true;	/* same value: nothing to say */
    v[DAV_F_TEL_CELL] = "222"; p[DAV_F_TEL_CELL] = true;
    v[DAV_F_ADR_WORK] = "\n\nRua B\nCidade\n\n\n"; p[DAV_F_ADR_WORK] = true;
    CHECK(!merge(server, v, p, NULL, 300, 200));
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_TEL_CELL), "222"));
    note = dav_field_get(root, server, DAV_F_NOTE);
    CHECK(note && !strcmp(note, "[2026-11-17 conflito] celular: 111\n"
                                "[2026-11-17 conflito] endere\xc3\xa7o comercial: Rua A, 1, Cidade"));
    return 0;
}

#define MLIST(lines) "BEGIN:VLIST\r\nUID:l1\r\nVERSION:1.0\r\nFN:L\r\n" lines "END:VLIST\r\n"
#define LA "CARD;EMAIL=a@x.test;FN=A:ua.vcf\r\n"
#define LB "CARD;EMAIL=b@x.test;FN=B:ub.vcf\r\n"
#define LC "CARD;EMAIL=c@x.test;FN=C:uc.vcf\r\n"
#define LD "CARD;EMAIL=d@x.test;FN=D:ud.vcf\r\n"

static int test_merge_members_sets(void)
{
    struct dav_card *base = card_of(MLIST(LA LB LC)), *server = card_of(MLIST(LA LB LC LD));
    uint64_t fp[DAV_F_COUNT];
    char *v[DAV_F_COUNT];
    bool p[DAV_F_COUNT];
    dav_fp_card(test_key, sizeof test_key, base, fp);
    /* SOGo added D, Outlook removed B (and knows C only as a free address): both apply */
    no_outlook(v, p);
    v[DAV_F_LIST_MEMBERS] = "mailto:c@x.test\nua"; p[DAV_F_LIST_MEMBERS] = true;
    CHECK(!merge(server, v, p, fp, 100, 200));
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_LIST_MEMBERS), "ua\nuc\nud"));
    CHECK(strstr(dav_card_render(root, server), LC) && dav_field_get(root, server, DAV_F_NOTE) == NULL);
    /* Outlook unchanged (mailto: of a member line is that line): nothing removed */
    server = card_of(MLIST(LA LB LC LD));
    v[DAV_F_LIST_MEMBERS] = "mailto:b@x.test\nua\nuc";
    CHECK(!merge(server, v, p, fp, 300, 200) && !strcmp(dav_field_get(root, server, DAV_F_LIST_MEMBERS), "ua\nub\nuc\nud"));
    /* only Outlook changed: its set, a new free address as a CARD line with its EMAIL */
    server = card_of(MLIST(LA LB LC));
    v[DAV_F_LIST_MEMBERS] = "mailto:new@x.test\nua";
    CHECK(!merge(server, v, p, fp, 100, 200));
    CHECK(!strcmp(dav_field_get(root, server, DAV_F_LIST_MEMBERS), "mailto:new@x.test\nua"));
    /* no fingerprint: the union, nothing removed */
    server = card_of(MLIST(LA LB));
    v[DAV_F_LIST_MEMBERS] = "uc";
    CHECK(!merge(server, v, p, NULL, 300, 200) && !strcmp(dav_field_get(root, server, DAV_F_LIST_MEMBERS), "ua\nub\nuc"));
    return 0;
}

static int test_merge_keeps_unknown_lines(void)
{
    const char *in = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:m1\r\nFN:Ana\r\nX-PHONE-CUSTOM;X-LABEL=obra:555\r\n"
                     "item1.TEL:777\r\nitem1.X-ABLabel:portaria\r\nTEL;TYPE=CELL:111\r\nEND:VCARD\r\n";
    struct dav_card *server = card_of(in);
    uint64_t fp[DAV_F_COUNT];
    char *v[DAV_F_COUNT], *out;
    bool p[DAV_F_COUNT];
    dav_fp_card(test_key, sizeof test_key, server, fp);
    no_outlook(v, p);
    v[DAV_F_TEL_CELL] = "222"; p[DAV_F_TEL_CELL] = true;
    v[DAV_F_FN] = "Ana"; p[DAV_F_FN] = true;
    CHECK(!merge(server, v, p, fp, 300, 200));
    out = dav_card_render(root, server);
    CHECK(strstr(out, "X-PHONE-CUSTOM;X-LABEL=obra:555\r\nitem1.TEL:777\r\nitem1.X-ABLabel:portaria\r\nTEL;TYPE=CELL:222\r\n"));
    return 0;
}

static int test_fp_keyed(void)
{
    const uint8_t other[32] = "another key, also 32 bytes long!";
    CHECK(dav_fp(test_key, sizeof test_key, DAV_F_TEL_CELL, "1234") != dav_fp(other, sizeof other, DAV_F_TEL_CELL, "1234"));
    CHECK(dav_fp(test_key, sizeof test_key, DAV_F_TEL_CELL, "1234") == dav_fp(test_key, sizeof test_key, DAV_F_TEL_CELL, "1234"));
    CHECK(dav_fp(test_key, sizeof test_key, DAV_F_TEL_CELL, "1234") != dav_fp(test_key, sizeof test_key, DAV_F_TEL_HOME, "1234"));
    CHECK(dav_fp(test_key, sizeof test_key, DAV_F_NOTE, "") != dav_fp(test_key, sizeof test_key, DAV_F_NOTE, NULL));
    return 0;
}

/* ---- write path against the fake ---- */

#define WBOOK "/dav/u/Contacts/personal/"

static struct SRow *props(int n, ...)
{
    struct SRow *row = talloc_zero(root, struct SRow);
    va_list ap;
    int i;
    row->lpProps = talloc_zero_array(row, struct SPropValue, n);
    va_start(ap, n);
    for (i = 0; i < n; i++) {
        uint32_t tag = va_arg(ap, uint32_t);
        const void *val = va_arg(ap, const void *);
        set_SPropValue_proptag(&row->lpProps[row->cValues++], tag, val);
    }
    va_end(ap);
    return row;
}

/* The stored card, unfolded. */
static char *stored(const char *name)
{
    struct dav_http *h = client("p");
    char *body = NULL, *etag, *o, *i;
    if (dav_get(h, root, talloc_asprintf(root, WBOOK "%s", name), &body, &etag) != MAPISTORE_SUCCESS) body = NULL;
    talloc_free(h);
    for (o = i = body; i && *i; ) {
        if (!strncmp(i, "\r\n ", 3)) i += 3;
        else *o++ = *i++;
    }
    if (o) *o = '\0';
    return body;
}

/* Name of the one card of the book whose body has needle (NULL if none). */
static char *stored_with(const char *needle)
{
    struct dav_http *h = client("p");
    struct dav_change *ch;
    char *tok, *body, *etag, *found = NULL;
    size_t n, i;
    bool full;
    if (dav_sync(h, root, WBOOK, NULL, &ch, &n, &tok, &full) != MAPISTORE_SUCCESS) n = 0;
    for (i = 0; i < n; i++) {
        if (ch[i].etag && dav_get(h, root, ch[i].href, &body, &etag) == MAPISTORE_SUCCESS && strstr(body, needle)) {
            found = talloc_strdup(root, strrchr(ch[i].href, '/') + 1);
        }
    }
    talloc_free(h);
    return found;
}

static int test_save_new_contact_put(void)
{
    struct dav_folder *f;
    void *msg, *att;
    uint32_t aid, n;
    uint64_t mid, cn, fp[DAV_F_COUNT];
    char *name, *body, *etag;
    uint8_t yes = 1;
    struct Binary_r pic = { .cb = 3, .lpb = (uint8_t *)"JPG" };
    struct dav_member_resolver r;

    CHECK(!backend_up());
    CHECK((f = book("personal")) != NULL);
    CHECK(B.folder.create_message(f, root, 0x77770001, 1, &msg) == MAPISTORE_ERR_DENIED);	/* FAI */
    CHECK(B.folder.create_message(f, root, 0x77770001, 0, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(4, PidTagMessageClass, "IPM.Contact", PidTagDisplayName, "Nova Pessoa",
                                                 PidTagSurname, "Pessoa", EMAIL1, "nova@exemplo.test")) == MAPISTORE_SUCCESS);
    CHECK(B.message.create_attachment(msg, root, &att, &aid) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(att, props(2, PidTagAttachDataBinary, &pic, PidTagAttachmentContactPhoto, &yes)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK((name = stored_with("FN:Nova Pessoa")) != NULL);
    body = stored(name);
    CHECK(strstr(body, "BEGIN:VCARD\r\nVERSION:3.0\r\n") && strstr(body, "N:Pessoa;;;;\r\n") && strstr(body, "nova@exemplo.test")
          && strstr(body, "PHOTO;ENCODING=b;TYPE=JPEG:SlBH\r\n"));
    /* <UID>.vcf */
    CHECK(strstr(body, talloc_asprintf(root, "UID:%.*s\r\n", (int)(strlen(name) - 4), name)));
    /* the row keeps Outlook's MID; fingerprints of the stored version */
    if (row_of(f, "Nova Pessoa", &mid, &cn, &n)) return 1;
    CHECK(mid == 0x77770001 && n == 1);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", talloc_asprintf(root, WBOOK "%s", name), fp, &etag) == MAPISTORE_SUCCESS);
    CHECK(fp[DAV_F_FN] == dav_fp(test_key, sizeof test_key, DAV_F_FN, "Nova Pessoa"));
    /* a new list with a free address: a stub card (FN + EMAIL) the CARD line names, as SOGo's web UI does */
    {
        const char *src = "BEGIN:VLIST\r\nFN:x\r\nCARD;EMAIL=Livre2@Exemplo.test;FN=Livre Dois:not-in-book.vcf\r\nEND:VLIST\r\n";
        struct dav_card *c = card_of(src);
        const struct dav_named_tags *t = &f->ctx->tags;
        void *mv, *oo;
        char *list, *stub;
        dav_folder_resolver(f, &r);
        CHECK(dav_card_get_prop(root, c, t, &r, t->dl_members, &mv) == MAPISTORE_SUCCESS);
        CHECK(dav_card_get_prop(root, c, t, &r, t->dl_one_off_members, &oo) == MAPISTORE_SUCCESS);
        CHECK(B.folder.create_message(f, root, 0x77780001, 0, &msg) == MAPISTORE_SUCCESS);
        CHECK(B.properties.set_properties(msg, props(4, PidTagMessageClass, "IPM.DistList", t->dl_name, "Nova Lista",
                                                     t->dl_members, mv, t->dl_one_off_members, oo)) == MAPISTORE_SUCCESS);
        CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
        CHECK((list = stored_with("BEGIN:VLIST")) && (body = stored(list)));
        CHECK(strstr(body, "FN:Nova Lista\r\n") && strstr(body, "VERSION:1.0\r\n"));
        CHECK((stub = stored_with("FN:Livre Dois")) && strcmp(stub, list) != 0);
        CHECK(strstr(stored(stub), "EMAIL;TYPE=work:livre2@exemplo.test\r\n"));
        CHECK(strstr(body, talloc_asprintf(root, "CARD;EMAIL=livre2@exemplo.test;FN=Livre Dois:%s\r\n", stub)));
    }
    backend_down();
    return 0;
}

/* Cached mode: Outlook uploads the whole contact (ICS: open to write, purge, every property, save). */
static int upload(struct dav_folder *f, uint64_t mid, struct SRow *row, enum mapistore_error expect)
{
    void *msg;
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.message.purge(msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, row) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == expect);
    return 0;
}

#define WCARD(n, email, cell) "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:" n "\r\nN:" n ";;;;\r\nFN:" n "\r\nEMAIL;TYPE=INTERNET:" email \
    "\r\nTEL;TYPE=CELL:" cell "\r\nX-PHONE-ONLY:keep\r\nEND:VCARD\r\n"

static int test_save_concurrent_edit_merged(void)
{
    struct dav_folder *f;
    uint64_t mid, cn, cn2;
    void *msg;
    char *body;
    /* Outlook's own replica (another GUID) */
    uint8_t ckb[22] = { 0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 0, 0, 0, 7 }, pclb[23];
    uint8_t pcl2b[46];
    struct Binary_r ck = { .cb = 22, .lpb = ckb }, pcl = { .cb = 23, .lpb = pclb }, pcl2 = { .cb = 46, .lpb = pcl2b }, *got;
    size_t at;
    enum MAPITAGS kt[] = { PidTagChangeKey, PidTagPredecessorChangeList };
    struct mapistore_property_data kd[2];
    pclb[0] = 22;
    memcpy(pclb + 1, ckb, 22);

    CHECK(!backend_up());
    if (put("ce.vcf", WCARD("ce", "old@x.test", "111"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "ce", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);	/* Outlook downloads it */
    CHECK(B.properties.get_properties(msg, root, 1, kt, kd) == MAPISTORE_SUCCESS && kd[0].error == 0);
    pcl2.lpb[0] = 22;
    memcpy(pcl2.lpb + 1, ((struct Binary_r *)kd[0].data)->lpb, 22);	/* the version Outlook was given */
    memcpy(pcl2.lpb + 23, pclb, 23);
    CHECK(!ctl("edit?path=" WBOOK "ce.vcf&set=TEL;TYPE=CELL:999"));	/* the phone, on webmail */
    /* Outlook offline changed the e-mail; its upload still carries the old phone */
    if (upload(f, mid, props(7, PidTagDisplayName, "ce", PidTagSurname, "ce", EMAIL1, "new@x.test",
                             PidTagMobileTelephoneNumber, "111", PidTagMessageClass, "IPM.Contact",
                             PidTagChangeKey, &ck, PidTagPredecessorChangeList, &pcl2), MAPISTORE_SUCCESS)) return 1;
    body = stored("ce.vcf");
    CHECK(strstr(body, "new@x.test") && strstr(body, "TEL;TYPE=CELL:999\r\n") && strstr(body, "X-PHONE-ONLY:keep\r\n")
          && !strstr(body, "conflito"));
    /* Outlook gets the merged version on its next sync: a new change, which follows Outlook's (no conflict) */
    if (row_of(f, "ce", &mid, &cn2, NULL)) return 1;
    CHECK(cn2 != cn);
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.get_properties(msg, root, 2, kt, kd) == MAPISTORE_SUCCESS && kd[0].error == 0 && kd[1].error == 0);
    got = kd[1].data;
    CHECK(((struct Binary_r *)kd[0].data)->cb == 22 && memcmp(((struct Binary_r *)kd[0].data)->lpb, ck.lpb, 16) != 0);
    /* Outlook's XID kept, the older server XID replaced by the new one */
    /* in GUID byte order: the server's first when Outlook's GUID is above it */
    at = memcmp(pcl.lpb + 1, ((struct Binary_r *)kd[0].data)->lpb, 16) > 0 ? 23 : 0;
    CHECK(got->cb == 23 + 23 && !memcmp(got->lpb + at, pcl.lpb, 23) && !memcmp(got->lpb + 23 - at + 1, ((struct Binary_r *)kd[0].data)->lpb, 22));
    /* an upload nothing else touched: Outlook's own keys stand for it, no change bounces back */
    ck.lpb[21] = 8;
    pcl.lpb = talloc_memdup(root, got->lpb, got->cb);	/* what Outlook now holds, plus its new change */
    pcl.cb = got->cb;
    pcl.lpb[at + 22] = 8;
    if (upload(f, mid, props(7, PidTagDisplayName, "ce", PidTagSurname, "ce", EMAIL1, "new@x.test",
                             PidTagMobileTelephoneNumber, "999", PidTagMessageClass, "IPM.Contact",
                             PidTagChangeKey, &ck, PidTagPredecessorChangeList, &pcl), MAPISTORE_SUCCESS)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.get_properties(msg, root, 2, kt, kd) == MAPISTORE_SUCCESS && kd[0].error == 0);
    CHECK(((struct Binary_r *)kd[0].data)->cb == 22 && !memcmp(((struct Binary_r *)kd[0].data)->lpb, ck.lpb, 22));
    backend_down();
    return 0;
}

static int test_save_412_three_times_conflict(void)
{
    struct dav_folder *f;
    uint64_t mid, cn;
    void *msg;

    CHECK(!backend_up());
    if (put("cf.vcf", WCARD("cf", "a@x.test", "111"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "cf", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);	/* online edit */
    CHECK(B.properties.set_properties(msg, props(1, PidTagMobileTelephoneNumber, "222")) == MAPISTORE_SUCCESS);
    CHECK(!ctl("conflict?n=4"));	/* one try and three redos, all refused */
    CHECK(B.message.save(msg, root) == MAPISTORE_ERR_CONFLICT);
    CHECK(mapistore_error_to_mapi(MAPISTORE_ERR_CONFLICT) == MAPI_E_OBJECT_CHANGED);
    /* SOGo down: a network error, so Outlook keeps the upload and retries instead of filing it under Local Failures */
    CHECK(mapistore_error_to_mapi(MAPISTORE_ERR_CONN_REFUSED) == ecRpcFailed);
    CHECK(strstr(stored("cf.vcf"), "TEL;TYPE=CELL:111\r\n"));
    /* changed three times meanwhile: merged again, saved */
    CHECK(!ctl("conflict?n=3"));
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(strstr(stored("cf.vcf"), "TEL;TYPE=CELL:222\r\n"));
    /* saved again on the same handle with nothing new: the server's later edit stays, no conflict line */
    CHECK(!ctl("edit?path=" WBOOK "cf.vcf&set=TEL;TYPE=CELL:555"));
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(strstr(stored("cf.vcf"), "TEL;TYPE=CELL:555\r\n") && !strstr(stored("cf.vcf"), "conflito"));
    backend_down();
    return 0;
}

static int test_save_after_remote_delete_recreates(void)
{
    struct dav_folder *f;
    struct UI8Array_r *ids;
    uint64_t mid, mid2, cn, dcn;
    uint32_t n;
    void *msg;
    char *name, *body;

    CHECK(!backend_up());
    if (put("rd.vcf", WCARD("rd", "a@x.test", "111"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "rd", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(!ctl("delete?path=" WBOOK "rd.vcf"));
    if (upload(f, mid, props(4, PidTagDisplayName, "rd", PidTagSurname, "rd", EMAIL1, "a@x.test",
                             PidTagMobileTelephoneNumber, "333"), MAPISTORE_SUCCESS)) return 1;
    CHECK(stored("rd.vcf") == NULL);
    CHECK((name = stored_with("UID:rd\r\n")) && strcmp(name, "rd.vcf") != 0);	/* a fresh href, the same UID */
    body = stored(name);
    CHECK(strstr(body, "TEL;TYPE=CELL:333\r\n") && strstr(body, "X-PHONE-ONLY:keep\r\n"));
    /* same MID, not reported deleted */
    if (row_of(f, "rd", &mid2, &cn, &n)) return 1;
    CHECK(mid2 == mid && n == 1);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && !has_id(ids, mid));
    backend_down();
    return 0;
}

static int test_delete_after_remote_edit_survives(void)
{
    struct dav_folder *f, *f2;
    struct UI8Array_r *ids;
    uint64_t mid, mid2, mid_g, cn, cn2, dcn, fp[DAV_F_COUNT];
    char *etag;
    void *msg;

    CHECK(!backend_up());
    if (put("ds.vcf", VC("ds")) || put("dg.vcf", VC("dg"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "ds", &mid, &cn, NULL) || row_of(f, "dg", &mid_g, &cn2, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.folder.open_message(f, root, mid_g, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(!ctl("edit?path=" WBOOK "ds.vcf&set=NOTE:editado%20no%20celular"));
    /* Outlook deletes the version it saw: dropped, the newer one comes back under a new ID (Outlook never
       shows again an ID it deleted, whatever its change number) */
    CHECK(B.folder.delete_message(f, mid, 0) == MAPISTORE_SUCCESS);
    CHECK(stored("ds.vcf") && strstr(stored("ds.vcf"), "NOTE:editado no celular"));
    if (row_of(f, "ds", &mid2, &cn2, NULL)) return 1;
    CHECK(mid2 && mid2 != mid && cn2 != cn);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", WBOOK "ds.vcf", fp, &etag) == MAPISTORE_SUCCESS);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && has_id(ids, mid));
    CHECK(!has_id(ids, mid2));
    /* unchanged elsewhere: deleted; its row a tombstone, so a later session of the user (another PC) learns it */
    CHECK(B.folder.delete_message(f, mid_g, 0) == MAPISTORE_SUCCESS);
    CHECK(stored("dg.vcf") == NULL);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", WBOOK "dg.vcf", fp, &etag) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(B.folder.delete_message(f, mid_g, 0) == MAPISTORE_SUCCESS);	/* already gone */
    CHECK((f2 = book("personal")) != NULL);
    CHECK(B.folder.get_deleted_fmids(f2, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && has_id(ids, mid_g));
    /* online: edited elsewhere before Outlook opened it to write, then deleted: the version it was shown goes */
    if (put("do.vcf", VC("do"))) return 1;
    if (row_of(f, "do", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(!ctl("edit?path=" WBOOK "do.vcf&set=NOTE:outro"));
    if (row_of(f, "do", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.folder.delete_message(f, mid, 0) == MAPISTORE_SUCCESS);
    CHECK(stored("do.vcf") == NULL);
    backend_down();
    return 0;
}

static int poll_has(struct mapistore_connection_info *s, size_t want, const char *uri, int kind);

/* The change key Outlook holds for an opened message, as the PCL it sends with a move. */
static struct Binary_r *pcl_of(void *msg)
{
    enum MAPITAGS kt[] = { PidTagChangeKey };
    struct mapistore_property_data d[1];
    struct Binary_r *ck, *pcl;
    if (B.properties.get_properties(msg, root, 1, kt, d) != MAPISTORE_SUCCESS || d[0].error) return NULL;
    ck = d[0].data;
    if (!(pcl = talloc_zero(root, struct Binary_r)) || !(pcl->lpb = talloc_array(pcl, uint8_t, ck->cb + 1))) return NULL;
    pcl->cb = ck->cb + 1;
    pcl->lpb[0] = ck->cb;
    memcpy(pcl->lpb + 1, ck->lpb, ck->cb);
    return pcl;
}

/* What Outlook deleted offline it moves, once back, to Deleted Items: another store, which refuses it, so emsmdb
   tells this one the messages left (no target). The move's PCL names the version Outlook deleted: unchanged since,
   the card goes; edited elsewhere since, it stays, under a new ID, since Outlook already took the edit and dropped
   it for its pending delete. */
static int test_move_out_after_offline_delete(void)
{
    struct dav_folder *f, *f2;
    struct UI8Array_r *ids;
    struct Binary_r *pl, *pk;
    uint64_t ml, mk, mk2, cn, cnk, dcn, dst = 0x9999;
    struct mapistore_connection_info *s = talloc_zero(root, struct mapistore_connection_info);
    void *msg;

    CHECK(!backend_up());
    if (put("ml.vcf", VC("ml")) || put("mk.vcf", VC("mk"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "ml", &ml, &cn, NULL) || row_of(f, "mk", &mk, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, ml, false, &msg) == MAPISTORE_SUCCESS && (pl = pcl_of(msg)));
    CHECK(B.folder.open_message(f, root, mk, false, &msg) == MAPISTORE_SUCCESS && (pk = pcl_of(msg)));
    CHECK(!ctl("edit?path=" WBOOK "mk.vcf&set=NOTE:editado%20no%20webmail"));	/* while Outlook is offline */
    /* back online, Outlook downloads first: it is given the edit */
    if (row_of(f, "mk", &mk2, &cnk, NULL)) return 1;
    CHECK(mk2 == mk && B.folder.open_message(f, root, mk, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.folder.move_copy_messages(NULL, f, root, 1, &ml, &dst, NULL, &pl, false) == MAPISTORE_SUCCESS);
    CHECK(stored("ml.vcf") == NULL);
    s->username = talloc_strdup(s, "u");
    if (poll_has(s, 0, NULL, 0)) return 1;
    CHECK(B.folder.move_copy_messages(NULL, f, root, 1, &mk, &dst, NULL, &pk, false) == MAPISTORE_SUCCESS);
    CHECK(stored("mk.vcf") && strstr(stored("mk.vcf"), "NOTE:editado no webmail"));
    if (row_of(f, "mk", &mk2, &cn, NULL)) return 1;
    CHECK(mk2 && mk2 != mk && cn != cnk);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS);
    CHECK(has_id(ids, mk) && has_id(ids, ml) && !has_id(ids, mk2));
    /* nothing changed on the server, yet the card is new to Outlook: the session is told to sync the book */
    if (poll_has(s, 1, "dav://contacts/personal/", MAPISTORE_CHANGE_CONTENTS) || poll_has(s, 0, NULL, 0)) return 1;
    /* the new ID holds in the next session; a message already gone is no error */
    CHECK((f2 = book("personal")) != NULL);
    if (row_of(f2, "mk", &mk, &cn, NULL)) return 1;
    CHECK(mk == mk2);
    CHECK(B.folder.move_copy_messages(NULL, f2, root, 1, &ml, &dst, NULL, &pl, false) == MAPISTORE_SUCCESS);
    /* moves within the store and copies are not handled here */
    CHECK(B.folder.move_copy_messages(f2, f, root, 1, &mk, &dst, NULL, NULL, false) == MAPISTORE_ERR_DENIED);
    CHECK(B.folder.move_copy_messages(NULL, f, root, 1, &mk, &dst, NULL, NULL, true) == MAPISTORE_ERR_DENIED);
    CHECK(stored("mk.vcf") != NULL);
    /* a move naming no version we gave Outlook keeps the card */
    if (row_of(f2, "mk", &mk, &cn, NULL)) return 1;
    CHECK(B.folder.move_copy_messages(NULL, f2, root, 1, &mk, &dst, NULL, NULL, false) == MAPISTORE_SUCCESS);
    CHECK(stored("mk.vcf") != NULL);
    if (row_of(f2, "mk", &mk2, &cn, NULL)) return 1;
    CHECK(mk2 && mk2 != mk);
    backend_down();
    return 0;
}

static bool book_named(const char *displayname)
{
    struct dav_http *h = client("p");
    struct dav_book *b;
    size_t n, i;
    bool found = false;
    if (dav_list_books(h, root, DAV_KIND_CONTACTS, &b, &n) == MAPISTORE_SUCCESS) {
        for (i = 0; i < n; i++) if (b[i].displayname && !strcmp(b[i].displayname, displayname)) found = true;
    }
    talloc_free(h);
    return found;
}

static int test_folder_create_rename_delete(void)
{
    struct dav_folder *f, *child, *again, *w;
    enum MAPITAGS tags[] = { PidTagDisplayName, PidTagContainerClass };
    struct mapistore_property_data d[2];
    void *c;

    CHECK(!backend_up());
    CHECK((f = book("personal")) != NULL);
    CHECK(B.folder.create_folder(f, root, 0x88880001, props(2, PidTagDisplayName, "Notas", PidTagContainerClass, "IPF.Note"), &c)
          == MAPISTORE_ERR_DENIED);
    CHECK(B.folder.create_folder(f, root, 0x88880001, props(2, PidTagDisplayName, "Clientes", PidTagContainerClass, "IPF.Contact"), &c)
          == MAPISTORE_SUCCESS);
    child = c;
    CHECK(child->fid == 0x88880001 && book_named("Clientes"));
    CHECK(B.properties.get_properties(child, root, 2, tags, d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == 0 && !strcmp(d[0].data, "Clientes") && d[1].error == 0 && !strcmp(d[1].data, "IPF.Contact"));
    /* opened again through Contacts; books are flat: nothing below another book */
    CHECK(B.folder.open_folder(f, root, 0x88880001, &c) == MAPISTORE_SUCCESS);
    again = c;
    CHECK(again->fid == 0x88880001 && !strcmp(again->ctx->book_href, child->ctx->book_href));
    CHECK(B.folder.create_folder(child, root, 0x88880002, props(1, PidTagDisplayName, "Sub"), &c) == MAPISTORE_ERR_DENIED);
    /* a contact in it */
    CHECK(B.folder.create_message(child, root, 0x88880003, 0, &c) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(c, props(1, PidTagDisplayName, "Cliente Um")) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(c, root) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(child, props(1, PidTagDisplayName, "Clientes VIP")) == MAPISTORE_SUCCESS);
    CHECK(book_named("Clientes VIP") && !book_named("Clientes"));
    w = book(strrchr(talloc_strndup(root, child->ctx->uri, strlen(child->ctx->uri) - 1), '/') + 1);
    CHECK(w && w->fid == 0x88880001);
    CHECK(B.folder.delete(child) == MAPISTORE_SUCCESS);
    CHECK(!book_named("Clientes VIP"));
    backend_down();
    return 0;
}

static int test_delete_personal_denied(void)
{
    struct dav_folder *f;

    CHECK(!backend_up());
    CHECK((f = book("personal")) != NULL);
    CHECK(B.folder.delete(f) == MAPISTORE_ERR_DENIED);
    CHECK(book_named("Personal"));
    backend_down();
    return 0;
}

/* R11: PC A and PC B both hold v1; A saves v2 (one field); B, offline, uploads an edit of another field
   naming only v1: both edits stay, B's stale copy of A's field reverts nothing, no NOTE. */
static int test_stale_client_never_reverts(void)
{
    struct dav_folder *f;
    enum MAPITAGS kt[] = { PidTagChangeKey };
    struct mapistore_property_data kd[1];
    uint8_t xa[22] = { 0xA1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 0, 0, 0, 1 }, xb[22];
    uint8_t pa[46], pb[46];
    struct Binary_r cka = { .cb = 22, .lpb = xa }, ckb = { .cb = 22, .lpb = xb };
    struct Binary_r pcla = { .cb = 46, .lpb = pa }, pclb = { .cb = 46, .lpb = pb };
    uint64_t mid, cn;
    void *msg;
    char *body;

    CHECK(!backend_up());
    if (put("st.vcf", WCARD("st", "v1@x.test", "111"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "st", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);	/* A and B download v1 */
    CHECK(B.properties.get_properties(msg, root, 1, kt, kd) == MAPISTORE_SUCCESS && kd[0].error == 0);
    memcpy(xb, xa, 22);
    xb[0] = 0xB1;
    pa[0] = pb[0] = 22;
    memcpy(pa + 1, ((struct Binary_r *)kd[0].data)->lpb, 22);
    memcpy(pb + 1, pa + 1, 22);
    pa[23] = pb[23] = 22;
    memcpy(pa + 24, xa, 22);
    memcpy(pb + 24, xb, 22);
    /* A: the e-mail */
    if (upload(f, mid, props(6, PidTagDisplayName, "st", PidTagSurname, "st", EMAIL1, "a@x.test",
                             PidTagMobileTelephoneNumber, "111", PidTagChangeKey, &cka, PidTagPredecessorChangeList, &pcla),
               MAPISTORE_SUCCESS)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);	/* the poll shows v2 to someone */
    /* B: the phone, its e-mail still v1's */
    if (upload(f, mid, props(6, PidTagDisplayName, "st", PidTagSurname, "st", EMAIL1, "v1@x.test",
                             PidTagMobileTelephoneNumber, "222", PidTagChangeKey, &ckb, PidTagPredecessorChangeList, &pclb),
               MAPISTORE_SUCCESS)) return 1;
    body = stored("st.vcf");
    CHECK(strstr(body, "a@x.test") && !strstr(body, "v1@x.test") && strstr(body, "TEL;TYPE=CELL:222\r\n")
          && !strstr(body, "conflito"));
    backend_down();
    return 0;
}

/* R9: the other books are subfolders of personal, with the same IDs in every session. */
static int test_books_are_subfolders(void)
{
    struct dav_folder *f, *g;
    struct dav_http *h;
    enum MAPITAGS cols[] = { PidTagFolderId, PidTagDisplayName, PidTagParentFolderId, PidTagContainerClass };
    enum MAPITAGS sub[] = { PidTagSubfolders };
    struct mapistore_property_data *d, sd[1], sd3[3];
    struct UI8Array_r *ids;
    uint64_t fid_work, dcn;
    uint32_t n;
    void *t, *c;

    CHECK(!backend_up());
    h = client("p");
    CHECK(dav_mkcol_book(h, DAV_KIND_CONTACTS, "/dav/u/Contacts/work/", "Trabalho") == MAPISTORE_SUCCESS);
    CHECK((f = book("personal")) != NULL);
    CHECK(B.folder.get_child_count(f, MAPISTORE_FOLDER_TABLE, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.properties.get_properties(f, root, 1, sub, sd) == MAPISTORE_SUCCESS && sd[0].error == 0 && *(uint8_t *)sd[0].data);
    CHECK(B.folder.open_table(f, root, MAPISTORE_FOLDER_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.table.set_columns(t, 4, cols) == MAPISTORE_SUCCESS);
    CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, 0, &d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == 0 && d[1].error == 0 && !strcmp(d[1].data, "Trabalho") && d[2].error == 0
          && *(uint64_t *)d[2].data == f->fid && d[3].error == 0 && !strcmp(d[3].data, "IPF.Contact"));
    fid_work = *(uint64_t *)d[0].data;
    /* a contact in it, through personal */
    CHECK(B.folder.open_folder(f, root, fid_work, &c) == MAPISTORE_SUCCESS);
    g = c;
    CHECK(g->fid == fid_work && g->parent_fid == f->fid);
    CHECK(dav_put(h, root, "/dav/u/Contacts/work/w1.vcf", VC("w1"), NULL, NULL, false, NULL) == MAPISTORE_SUCCESS);
    CHECK(B.folder.get_child_count(g, MAPISTORE_MESSAGE_TABLE, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.folder.get_child_count(g, MAPISTORE_FOLDER_TABLE, &n) == MAPISTORE_SUCCESS && n == 0);
    /* opened on its own (emsmdb opening it by ID from the store): personal is still its parent */
    CHECK((g = book("work")) != NULL && g->fid == fid_work);
    CHECK(B.properties.get_properties(g, root, 3, cols, sd3) == MAPISTORE_SUCCESS && sd3[2].error == 0
          && *(uint64_t *)sd3[2].data == f->fid);
    /* the columns of Outlook's deep hierarchy table: a row missing them is a change Outlook ignores */
    {
        enum MAPITAGS row[] = { PidTagFolderFlags, PidTagDeletedCountTotal, PidTagHierRev };
        struct mapistore_property_data r1[3], r2[3];
        CHECK(B.properties.get_properties(g, root, 3, row, r1) == MAPISTORE_SUCCESS && !r1[0].error && !r1[1].error && !r1[2].error);
        CHECK(*(uint32_t *)r1[0].data == (FolderFlags_IPM | FolderFlags_Normal) && *(uint32_t *)r1[1].data == 0);
        CHECK(dav_put(h, root, "/dav/u/Contacts/work/w0.vcf", VC("w0"), NULL, NULL, false, NULL) == MAPISTORE_SUCCESS);
        CHECK(B.properties.get_properties(g, root, 3, row, r2) == MAPISTORE_SUCCESS && !r2[2].error);
        CHECK(!memcmp(r1[2].data, r2[2].data, sizeof (struct FILETIME)));	/* no subfolders: it does not move */
        CHECK(dav_delete(h, "/dav/u/Contacts/work/w0.vcf", NULL) == MAPISTORE_SUCCESS);
    }
    /* a new session: the same ID */
    CHECK((f = book("personal")) != NULL);
    CHECK(B.folder.open_table(f, root, MAPISTORE_FOLDER_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.table.set_columns(t, 1, cols) == MAPISTORE_SUCCESS);
    CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, 0, &d) == MAPISTORE_SUCCESS && *(uint64_t *)d[0].data == fid_work);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_FOLDER_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && !has_id(ids, fid_work));
    /* deleted in webmail: reported as a deleted folder */
    CHECK(dav_delete_book(h, "/dav/u/Contacts/work/") == MAPISTORE_SUCCESS);
    CHECK(B.folder.get_child_count(f, MAPISTORE_FOLDER_TABLE, &n) == MAPISTORE_SUCCESS && n == 0);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_FOLDER_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && has_id(ids, fid_work) && dcn);
    talloc_free(h);
    backend_down();
    return 0;
}

/* Online, Outlook keeps the item open and saves again: nothing it did not set again is re-applied. */
static int test_second_save_same_handle(void)
{
    struct dav_folder *f;
    uint64_t mid, cn;
    void *msg;
    char *body;

    CHECK(!backend_up());
    if (put("ss.vcf", WCARD("ss", "a@x.test", "111"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "ss", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(!ctl("edit?path=" WBOOK "ss.vcf&set=TEL;TYPE=CELL:999"));
    CHECK(B.properties.set_properties(msg, props(1, PidTagMobileTelephoneNumber, "222")) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);	/* both changed, the server's is not older: kept */
    body = stored("ss.vcf");
    CHECK(strstr(body, "TEL;TYPE=CELL:999\r\n") && strstr(body, "conflito] celular: 222"));
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    body = stored("ss.vcf");
    CHECK(strstr(body, "TEL;TYPE=CELL:999\r\n") && strstr(body, "conflito] celular: 222"));
    backend_down();
    return 0;
}

/* Lab 18/11: Outlook uploads an offline edit by opening the contact again (OpenMessage, no PCL) after
   webmail changed the same field: the base is what Outlook was given before, so neither value is lost. */
static int test_offline_save_reopened_without_pcl(void)
{
    struct dav_folder *f;
    uint64_t mid, cn;
    void *msg;
    char *body;

    CHECK(!backend_up());
    if (put("op.vcf", WCARD("op", "a@x.test", "111"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (row_of(f, "op", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);	/* Outlook syncs it */
    CHECK(!ctl("edit?path=" WBOOK "op.vcf&set=TEL;TYPE=CELL:999"));	/* webmail, while Outlook is offline */
    if (row_of(f, "op", &mid, &cn, NULL)) return 1;
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);	/* Outlook back online */
    CHECK(B.properties.set_properties(msg, props(1, PidTagMobileTelephoneNumber, "222")) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    body = stored("op.vcf");
    CHECK(strstr(body, "conflito] celular:") && strstr(body, "999") && strstr(body, "222"));
    {
        /* the merge added what Outlook does not hold: what Outlook reads back after the save is its own
           change, and the stored version a later one, so its next sync brings the merged card */
        enum MAPITAGS kt[] = { PidTagChangeNumber, PidTagChangeKey };
        struct mapistore_property_data held[2], now[2];
        void *fresh;
        CHECK(B.properties.get_properties(msg, root, 2, kt, held) == MAPISTORE_SUCCESS && !held[0].error && !held[1].error);
        CHECK(B.folder.open_message(f, root, mid, false, &fresh) == MAPISTORE_SUCCESS);
        CHECK(B.properties.get_properties(fresh, root, 2, kt, now) == MAPISTORE_SUCCESS && !now[0].error && !now[1].error);
        CHECK(*(uint64_t *) now[0].data > *(uint64_t *) held[0].data);
        CHECK(memcmp(((struct Binary_r *) now[1].data)->lpb, ((struct Binary_r *) held[1].data)->lpb, 22) != 0);
    }
    backend_down();
    return 0;
}

/* Task 8: a session's poll reports what changed since that session's last poll (its first only learns the
   state), so every session of the user hears of a change. */
static int poll_has(struct mapistore_connection_info *s, size_t want, const char *uri, int kind)
{
    struct mapistore_change *ch;
    size_t n, i;
    bool found = !uri;
    CHECK(B.backend.poll_changes(s, root, &ch, &n) == MAPISTORE_SUCCESS);
    for (i = 0; i < n; i++) if (uri && !strcmp(ch[i].uri, uri) && (int)ch[i].kind == kind) found = true;
    if (n != want || !found) { fprintf(stderr, "poll: %zu changes, want %zu with %s/%d\n", n, want, uri ? uri : "-", kind); return 1; }
    return 0;
}

/* Name and change number of personal's only subfolder, as its folder table shows them. */
static int child_row(struct dav_folder *f, char **name, uint64_t *cn)
{
    enum MAPITAGS cols[] = { PidTagDisplayName, PidTagChangeNumber };
    struct mapistore_property_data *d;
    void *t;
    uint32_t n;
    CHECK(B.folder.open_table(f, root, MAPISTORE_FOLDER_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.table.set_columns(t, 2, cols) == MAPISTORE_SUCCESS);
    CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, 0, &d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == 0 && d[1].error == 0);
    *name = talloc_strdup(root, d[0].data);
    *cn = *(uint64_t *)d[1].data;
    return 0;
}

static int test_poll_reports_contents_and_books(void)
{
    struct mapistore_connection_info *s1 = talloc_zero(root, struct mapistore_connection_info);
    struct mapistore_connection_info *s2 = talloc_zero(root, struct mapistore_connection_info);
    struct dav_http *h;
    struct dav_folder *f;
    char *name;
    uint64_t cn0, cn;

    CHECK(!backend_up());
    s1->username = talloc_strdup(s1, "u");
    s2->username = talloc_strdup(s2, "u");
    if (put("pa.vcf", VC("pa"))) return 1;
    if (poll_has(s1, 0, NULL, 0) || poll_has(s2, 0, NULL, 0) || poll_has(s1, 0, NULL, 0)) return 1;
    /* webmail edits a card and creates a book */
    CHECK(!ctl("edit?path=" BOOK "pa.vcf"));
    h = client("p");
    CHECK(dav_mkcol_book(h, DAV_KIND_CONTACTS, "/dav/u/Contacts/work/", "Trabalho") == MAPISTORE_SUCCESS);
    if (poll_has(s1, 2, "dav://contacts/personal/", MAPISTORE_CHANGE_CONTENTS) ||
        poll_has(s2, 2, "dav://contacts/personal/", MAPISTORE_CHANGE_FOLDER_ADDED) || poll_has(s1, 0, NULL, 0)) return 1;
    /* a card in the new book, a rename, then the book goes */
    CHECK(dav_put(h, root, "/dav/u/Contacts/work/w.vcf", VC("w"), NULL, NULL, false, NULL) == MAPISTORE_SUCCESS);
    if (poll_has(s1, 1, "dav://contacts/work/", MAPISTORE_CHANGE_CONTENTS)) return 1;
    /* renamed in webmail: reported on personal (Outlook resyncs the hierarchy on its newer PidTagHierRev), and
       the book's row then shows the new name with a new change number, even within the read window */
    CHECK((f = book("personal")) != NULL);
    dav_backend_set_sync_window(10);
    if (child_row(f, &name, &cn0)) return 1;
    CHECK(!strcmp(name, "Trabalho"));
    CHECK(dav_rename_book(h, "/dav/u/Contacts/work/", "Trabalho 2") == MAPISTORE_SUCCESS);
    if (poll_has(s1, 1, "dav://contacts/personal/", MAPISTORE_CHANGE_FOLDER_RENAMED)) return 1;
    if (child_row(f, &name, &cn)) return 1;
    CHECK(!strcmp(name, "Trabalho 2") && cn != cn0);
    dav_backend_set_sync_window(0);
    CHECK(dav_delete_book(h, "/dav/u/Contacts/work/") == MAPISTORE_SUCCESS);
    if (poll_has(s1, 1, "dav://contacts/personal/", MAPISTORE_CHANGE_FOLDER_DELETED)) return 1;
    /* s2 missed nothing: the card, the rename and the deletion fold into the book's deletion */
    if (poll_has(s2, 1, "dav://contacts/personal/", MAPISTORE_CHANGE_FOLDER_DELETED)) return 1;
    talloc_free(h);
    /* a session's poll state goes with it */
    talloc_free(s1);
    talloc_free(s2);
    backend_down();
    return 0;
}

/* SOGo back after being down: its books are reported, so Outlook syncs them and uploads what it kept meanwhile. */
static int test_poll_reports_server_back(void)
{
    struct mapistore_connection_info *s = talloc_zero(root, struct mapistore_connection_info);
    struct mapistore_change *ch;
    size_t n;

    CHECK(!backend_up());
    s->username = talloc_strdup(s, "u");
    if (put("sb.vcf", VC("sb")) || poll_has(s, 0, NULL, 0)) return 1;
    CHECK(!ctl("fail?code=503"));
    CHECK(B.backend.poll_changes(s, root, &ch, &n) != MAPISTORE_SUCCESS);
    CHECK(B.backend.poll_changes(s, root, &ch, &n) != MAPISTORE_SUCCESS);
    CHECK(!ctl("fail?code=0"));
    if (poll_has(s, 1, "dav://contacts/personal/", MAPISTORE_CHANGE_CONTENTS) || poll_has(s, 0, NULL, 0)) return 1;
    talloc_free(s);
    backend_down();
    return 0;
}

/* R14: reads reuse a context's last sync for a while; a poll that saw a change ends that at once. */
static int test_sync_throttled_until_poll(void)
{
    struct mapistore_connection_info *s = talloc_zero(root, struct mapistore_connection_info);
    struct dav_folder *f;
    uint64_t mid, cn0, cn;
    uint32_t n;

    CHECK(!backend_up());
    s->username = talloc_strdup(s, "u");
    dav_backend_set_sync_window(10);
    if (put("th.vcf", VC("th"))) return 1;
    CHECK((f = book("personal")) != NULL);
    if (poll_has(s, 0, NULL, 0) || row_of(f, "th", &mid, &cn0, NULL)) return 1;
    CHECK(!ctl("edit?path=" BOOK "th.vcf") && put("th2.vcf", VC("th2")) == 0);
    if (row_of(f, "th", &mid, &cn, &n)) return 1;
    CHECK(cn == cn0 && n == 1);	/* within the window: the last listing */
    if (poll_has(s, 1, "dav://contacts/personal/", MAPISTORE_CHANGE_CONTENTS)) return 1;
    if (row_of(f, "th", &mid, &cn, &n)) return 1;
    CHECK(cn != cn0 && n == 2);
    dav_backend_set_sync_window(0);
    talloc_free(s);
    backend_down();
    return 0;
}

static int test_ical_roundtrip_identical(void)
{
    const char *f[] = { "cal/sogo_event.ics", "cal/phone_event.ics", "cal/invite_12_attendees.ics", "cal/long_description.ics", "cal/overrides.ics" };
    size_t i, len;
    for (i = 0; i < sizeof f / sizeof *f; i++) {
        char *in = slurp(f[i], &len), *out;
        struct dav_ical *c;
        CHECK(in);
        c = dav_ical_parse(root, in, len);
        CHECK(c && (out = dav_ical_render(root, c)) && strcmp(out, in) == 0);
        talloc_free(c);
    }
    return 0;
}

static int test_ical_set_only_touched(void)
{
    size_t len;
    char *in = slurp("cal/sogo_event.ics", &len), *out, *want, *at;
    struct dav_ical *c = dav_ical_parse(root, in, len);
    struct dav_icomp *ev;
    CHECK(c && (ev = dav_ical_child(c->root, "VEVENT", 0)));
    CHECK(dav_icomp_find(ev, "SUMMARY", 0) && !dav_icomp_find(ev, "SUMMARY", 1));
    dav_icomp_set(ev, "SUMMARY", 0, "Novo t\xc3\xadtulo", NULL);
    out = dav_ical_render(root, c);
    at = strstr(in, "SUMMARY:Reuniao de planejamento\r\n");
    CHECK(out && at);
    want = talloc_asprintf(root, "%.*sSUMMARY:Novo t\xc3\xadtulo\r\n%s", (int)(at - in), in, at + strlen("SUMMARY:Reuniao de planejamento\r\n"));
    CHECK(strcmp(out, want) == 0);
    /* absent line is appended after the last line of the component, params kept/replaced */
    dav_icomp_set(ev, "X-NEW", 0, "v", NULL);
    dav_icomp_set(ev, "LOCATION", 0, "Sala 3", (const char *const[]){ "X-A=b", NULL });
    out = dav_ical_render(root, c);
    CHECK(strstr(out, "LOCATION;X-A=b:Sala 3\r\n") && strstr(out, "X-NEW:v\r\n"));
    CHECK(strstr(out, "SEQUENCE:0\r\nX-NEW:v\r\nBEGIN:VALARM") && !strstr(out, "END:VALARM\r\nX-NEW"));
    dav_icomp_remove(ev, "X-NEW", 0);
    CHECK(!dav_icomp_find(ev, "X-NEW", 0));
    CHECK(dav_icomp_remove_child(ev, dav_ical_child(ev, "VALARM", 0)) && !strstr(out = dav_ical_render(root, c), "VALARM"));
    CHECK(strstr(out, "SEQUENCE:0\r\nEND:VEVENT"));
    return 0;
}

static int test_ical_long_value_folded_utf8(void)
{
    size_t len, i;
    char *in = slurp("cal/sogo_event.ics", &len), *out, v[301] = "";
    struct dav_ical *c = dav_ical_parse(root, in, len);
    for (i = 0; i < 100; i++) strcat(v, "\xc3\xa7");
    dav_icomp_set(dav_ical_child(c->root, "VEVENT", 0), "SUMMARY", 0, v, NULL);
    out = dav_ical_render(root, c);
    CHECK(out && strstr(out, "SUMMARY:"));
    for (i = 0; out[i]; i++) if (out[i] == '\n' && out[i + 1] == ' ') CHECK(((unsigned char)out[i + 2] & 0xC0) != 0x80);
    return 0;
}

static int test_ical_master_and_overrides(void)
{
    size_t len, n = 0;
    char *in = slurp("cal/overrides.ics", &len);
    struct dav_ical *c = dav_ical_parse(root, in, len);
    struct dav_icomp **ov;
    CHECK(c && dav_ical_master(c) && dav_icomp_find(dav_ical_master(c), "RRULE", 0));
    ov = dav_ical_overrides(root, c, &n);
    CHECK(n == 2 && ov && dav_icomp_find(ov[0], "RECURRENCE-ID", 0) && dav_icomp_find(ov[1], "RECURRENCE-ID", 0));
    CHECK(ov[0] != ov[1] && ov[0] != dav_ical_master(c));
    return 0;
}

static int test_ical_malformed(void)
{
    const char *bad[] = {
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:x\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:x\r\nEND:VEVENT\r\n",
        "BEGIN:VCALENDAR\r\nEND:VEVENT\r\n",
        "hello",
        "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
    };
    size_t i;
    for (i = 0; i < sizeof bad / sizeof *bad; i++) CHECK(dav_ical_parse(root, bad[i], strlen(bad[i])) == NULL);
    return 0;
}

/* Time zones: the instants below are the ones real zone data gives (checked against tzdata). */
static int64_t ft_utc(int y, int mo, int d, int h, int mi)
{
    struct tm tm = { .tm_year = y - 1900, .tm_mon = mo - 1, .tm_mday = d, .tm_hour = h, .tm_min = mi };
    return ((int64_t)timegm(&tm) + 11644473600LL) * 10000000LL;
}

static struct dav_ical *ical_file(const char *name)
{
    size_t len;
    char *in = slurp(name, &len);
    return in ? dav_ical_parse(root, in, len) : NULL;
}

/* FILETIME of a one-line DTSTART text read against ic */
static int64_t utc_of(const struct dav_ical *ic, const char *text)
{
    struct dav_line l;
    dav_line_parse(root, &l, text, strlen(text), text, strlen(text));
    return dav_tz_utc(ic, &l);
}

static void set_tz(const char *tz)
{
    if (tz) setenv("TZ", tz, 1); else unsetenv("TZ");
    tzset();
}

static int test_tz_sao_paulo_now(void)
{
    struct dav_ical *ic = ical_file("cal/tz_sao_paulo.ics");
    char *old = getenv("TZ") ? talloc_strdup(root, getenv("TZ")) : NULL, *v;
    struct dav_ical *sogo = ical_file("cal/sogo_event.ics");
    struct TimeZoneDefinition *def;
    struct TimeZoneStruct *ts;
    CHECK(ic && sogo);
    /* SOGo 5.12's own VTIMEZONE (one STANDARD, no DST) */
    CHECK(dav_tz_utc(sogo, dav_icomp_find(dav_ical_master(sogo), "DTSTART", 0)) == ft_utc(2026, 11, 25, 12, 0));
    CHECK(dav_tz_from_vtimezone(root, dav_ical_child(sogo->root, "VTIMEZONE", 0), &def, &ts) == MAPISTORE_SUCCESS);
    CHECK(def->cRules == 1 && def->TZRules[0].flags == TZRULE_FLAG_EFFECTIVE_TZREG && ts->lBias == 180
          && ts->lDaylightBias == 0 && ts->stDaylightDate.wMonth == 0 && ts->stStandardDate.wMonth == 0);
    /* tz_sao_paulo.ics: an older client's VTIMEZONE carrying the DST history */
    CHECK(utc_of(ic, "DTSTART;TZID=America/Sao_Paulo:20261123T090000") == ft_utc(2026, 11, 23, 12, 0));
    CHECK(utc_of(ic, "DTSTART;TZID=\"America/Sao_Paulo\":20261123T090000") == ft_utc(2026, 11, 23, 12, 0));
    CHECK(utc_of(ic, "DTSTART:20261123T090000Z") == ft_utc(2026, 11, 23, 9, 0));
    CHECK(utc_of(ic, "DTSTART;TZID=America/Sao_Paulo:20261123T090000Z") == ft_utc(2026, 11, 23, 9, 0));
    set_tz("<-04>4");	/* floating: the server's zone */
    CHECK(utc_of(ic, "DTSTART:20261123T090000") == ft_utc(2026, 11, 23, 13, 0));
    set_tz(old);
    CHECK(utc_of(ic, "DTSTART:garbage") == 0);
    CHECK((v = dav_tz_local(root, ic, "America/Sao_Paulo", ft_utc(2026, 11, 23, 12, 0), false)) && strcmp(v, "20261123T090000") == 0);
    CHECK((v = dav_tz_local(root, ic, NULL, ft_utc(2026, 11, 23, 12, 0), false)) && strcmp(v, "20261123T120000Z") == 0);
    return 0;
}

static int test_tz_sao_paulo_2018_dst(void)
{
    struct dav_ical *ic = ical_file("cal/tz_sao_paulo.ics");
    char *v;
    CHECK(ic);
    CHECK(utc_of(ic, "DTSTART;TZID=America/Sao_Paulo:20181201T090000") == ft_utc(2018, 12, 1, 11, 0));
    /* the 2018-19 summer ended 2019-02-17; carnival moved the 2012 end a week */
    CHECK(utc_of(ic, "DTSTART;TZID=America/Sao_Paulo:20190110T090000") == ft_utc(2019, 1, 10, 11, 0));
    CHECK(utc_of(ic, "DTSTART;TZID=America/Sao_Paulo:20190220T090000") == ft_utc(2019, 2, 20, 12, 0));
    CHECK(utc_of(ic, "DTSTART;TZID=America/Sao_Paulo:20120225T120000") == ft_utc(2012, 2, 25, 14, 0));
    CHECK((v = dav_tz_local(root, ic, "America/Sao_Paulo", ft_utc(2018, 12, 1, 11, 0), false)) && strcmp(v, "20181201T090000") == 0);
    return 0;
}

static int test_tz_lisbon_both_sides(void)
{
    struct dav_ical *ic = ical_file("cal/tz_lisbon.ics");
    char *v;
    CHECK(ic);
    CHECK(utc_of(ic, "DTSTART;TZID=Europe/Lisbon:20260327T090000") == ft_utc(2026, 3, 27, 9, 0));
    CHECK(utc_of(ic, "DTSTART;TZID=Europe/Lisbon:20260330T090000") == ft_utc(2026, 3, 30, 8, 0));
    CHECK((v = dav_tz_local(root, ic, "Europe/Lisbon", ft_utc(2026, 3, 30, 8, 0), false)) && strcmp(v, "20260330T090000") == 0);
    CHECK((v = dav_tz_local(root, ic, "Europe/Lisbon", ft_utc(2026, 3, 27, 9, 0), false)) && strcmp(v, "20260327T090000") == 0);
    return 0;
}

static int test_tz_windows_map(void)
{
    CHECK(strcmp(dav_tz_iana("E. South America Standard Time"), "America/Sao_Paulo") == 0);
    CHECK(strcmp(dav_tz_windows("America/Sao_Paulo"), "E. South America Standard Time") == 0);
    CHECK(strcmp(dav_tz_iana("GMT Standard Time"), "Europe/London") == 0);
    CHECK(strcmp(dav_tz_windows("Europe/London"), "GMT Standard Time") == 0);
    CHECK(strcmp(dav_tz_windows("Europe/Lisbon"), "GMT Standard Time") == 0);	/* non-001 territory */
    CHECK(dav_tz_iana("Nowhere Standard Time") == NULL && dav_tz_windows("Mars/Base") == NULL);
    return 0;
}

/* def through its NDR blob, as Outlook would see it */
static struct TimeZoneDefinition *def_via_blob(const struct TimeZoneDefinition *def)
{
    struct Binary_r *b = set_TimeZoneDefinition(root, def);
    struct TimeZoneDefinition *out = talloc_zero(root, struct TimeZoneDefinition);
    DATA_BLOB blob;
    struct ndr_pull *ndr;
    if (!b) return NULL;
    blob.data = b->lpb;
    blob.length = b->cb;
    ndr = ndr_pull_init_blob(&blob, root);
    if (ndr_pull_TimeZoneDefinition(ndr, NDR_SCALARS, out) != NDR_ERR_SUCCESS || ndr->offset != b->cb) return NULL;
    /* cbHeader covers reserved + cchKeyName + KeyName + cRules ([MS-OXOCAL] 2.2.1.41) */
    if (out->cbHeader != 6 + 2 * strlen(out->keyName)) return NULL;
    return out;
}

static int roundtrip_zone(const char *file, const char *tzid, const char *key, uint32_t bias, uint16_t nrules)
{
    struct dav_ical *ic = ical_file(file), *back;
    struct TimeZoneDefinition *def;
    struct TimeZoneStruct *ts;
    const char *tzid2;
    char *vtz, *cal;
    int i, eff = 0;
    CHECK(ic);
    CHECK(dav_tz_from_vtimezone(root, dav_ical_child(ic->root, "VTIMEZONE", 0), &def, &ts) == MAPISTORE_SUCCESS);
    CHECK((def = def_via_blob(def)) != NULL);
    CHECK(strcmp(def->keyName, key) == 0 && def->major == 2 && def->minor == 1 && def->reserved == 2 && def->cRules == nrules);
    for (i = 0; i < def->cRules; i++) {
        CHECK(def->TZRules[i].major == 2 && def->TZRules[i].minor == 1 && def->TZRules[i].reserved == 0x3E);
        if (def->TZRules[i].flags & TZRULE_FLAG_EFFECTIVE_TZREG) { eff++; CHECK(def->TZRules[i].lBias == ts->lBias); }
    }
    CHECK(eff == 1 && ts->lBias == bias && ts->lStandardBias == 0);
    CHECK((vtz = dav_tz_to_vtimezone(root, def, &tzid2)) != NULL && strcmp(tzid2, dav_tz_iana(key)) == 0);
    cal = talloc_asprintf(root, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n%sEND:VCALENDAR\r\n", vtz);
    CHECK((back = dav_ical_parse(root, cal, strlen(cal))) != NULL);
    for (i = 0; i < 30; i++) {
        /* every month of 2015..2030 at 09:00, plus the Brazilian 2019 tail */
        int y = 2015 + i / 2, mo = (i * 5) % 12 + 1, d = (i * 7) % 28 + 1;
        char *a, *b;
        if (i == 29) { y = 2019; mo = 1; d = 10; }
        a = talloc_asprintf(root, "DTSTART;TZID=%s:%04d%02d%02dT090000", tzid, y, mo, d);
        b = talloc_asprintf(root, "DTSTART;TZID=%s:%04d%02d%02dT090000", tzid2, y, mo, d);
        if (utc_of(ic, a) != utc_of(back, b) || utc_of(ic, a) == 0) {
            fprintf(stderr, "tz roundtrip %s %s\n%s", a, b, vtz);
            return 1;
        }
    }
    return 0;
}

static int test_tz_definition_roundtrip(void)
{
    struct dav_ical *ic = ical_file("cal/tz_lisbon.ics");
    struct TimeZoneDefinition *def;
    struct TimeZoneStruct *ts;
    if (roundtrip_zone("cal/tz_sao_paulo.ics", "America/Sao_Paulo", "E. South America Standard Time", 180, 9)
        || roundtrip_zone("cal/tz_lisbon.ics", "Europe/Lisbon", "GMT Standard Time", 0, 1)
        /* RRULE ending by COUNT (2008..2017/2018): no DST rule may outlive it */
        || roundtrip_zone("cal/tz_count.ics", "America/Sao_Paulo", "E. South America Standard Time", 180, 4)) return 1;
    {
        /* every counted transition holds: Dec 1 is daylight 2008..2017, Feb 1 is daylight 2009..2018 */
        struct dav_ical *cnt = ical_file("cal/tz_count.ics"), *back;
        const char *tzid2;
        char *cal;
        int y;
        CHECK(cnt && dav_tz_from_vtimezone(root, dav_ical_child(cnt->root, "VTIMEZONE", 0), &def, &ts) == MAPISTORE_SUCCESS);
        CHECK((def = def_via_blob(def)) != NULL);
        CHECK((cal = dav_tz_to_vtimezone(root, def, &tzid2)) != NULL);
        cal = talloc_asprintf(root, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n%sEND:VCALENDAR\r\n", cal);
        CHECK((back = dav_ical_parse(root, cal, strlen(cal))) != NULL);
        for (y = 2008; y <= 2020; y++) {	/* from the first DTSTART: earlier instants are undefined by the zone */
            char *dec = talloc_asprintf(root, "DTSTART;TZID=America/Sao_Paulo:%04d1201T090000", y);
            char *feb = talloc_asprintf(root, "DTSTART;TZID=America/Sao_Paulo:%04d0201T090000", y);
            int64_t want_dec = ft_utc(y, 12, 1, y >= 2008 && y <= 2017 ? 11 : 12, 0);
            int64_t want_feb = ft_utc(y, 2, 1, y >= 2009 && y <= 2018 ? 11 : 12, 0);
            if (utc_of(cnt, dec) != want_dec || utc_of(back, dec) != want_dec
                || utc_of(cnt, feb) != want_feb || utc_of(back, feb) != want_feb) {
                fprintf(stderr, "tz COUNT year %d\n%s", y, cal);
                return 1;
            }
        }
    }
    CHECK(dav_tz_from_vtimezone(root, dav_ical_child(ic->root, "VTIMEZONE", 0), &def, &ts) == MAPISTORE_SUCCESS);
    CHECK(ts->lDaylightBias == (uint32_t)-60 && def->TZRules[0].wYear == 1970);
    CHECK(ts->stDaylightDate.wMonth == 3 && ts->stDaylightDate.wDay == 5 && ts->stDaylightDate.wDayOfWeek == 0 && ts->stDaylightDate.wHour == 1);
    CHECK(ts->stStandardDate.wMonth == 10 && ts->stStandardDate.wDay == 5 && ts->stStandardDate.wHour == 2);
    /* Sao Paulo today: no DST, all-zero transitions */
    ic = ical_file("cal/tz_sao_paulo.ics");
    CHECK(dav_tz_from_vtimezone(root, dav_ical_child(ic->root, "VTIMEZONE", 0), &def, &ts) == MAPISTORE_SUCCESS);
    CHECK(ts->stDaylightDate.wMonth == 0 && ts->stStandardDate.wMonth == 0 && ts->lDaylightBias == 0);
    CHECK(def->TZRules[def->cRules - 1].flags == TZRULE_FLAG_EFFECTIVE_TZREG && def->TZRules[def->cRules - 1].wYear == 2020);
    CHECK(def->TZRules[def->cRules - 2].wYear == 2019 && def->TZRules[def->cRules - 2].stStandardDate.wMonth == 2);
    CHECK(def->TZRules[def->cRules - 3].wYear == 2018 && def->TZRules[def->cRules - 3].stDaylightDate.wMonth == 11
          && def->TZRules[def->cRules - 3].stDaylightDate.wDay == 1 && def->TZRules[def->cRules - 3].lDaylightBias == (uint32_t)-60);
    return 0;
}

/* I5: DAYLIGHT ends by UNTIL, STANDARD's RRULE stays open (TZOFFSETFROM still -0200): no phantom DST for ever */
static int test_tz_daylight_until_no_phantom(void)
{
    struct dav_ical *ic = ical_file("cal/tz_daylight_until.ics"), *back;
    struct TimeZoneDefinition *def;
    struct TimeZoneStruct *ts;
    const struct TZRule *last;
    const char *tzid2;
    char *cal;
    int d;
    CHECK(ic && dav_tz_from_vtimezone(root, dav_ical_child(ic->root, "VTIMEZONE", 0), &def, &ts) == MAPISTORE_SUCCESS);
    last = &def->TZRules[def->cRules - 1];
    CHECK(last->wYear >= 2018 && last->stDaylightDate.wMonth == 0 && last->stStandardDate.wMonth == 0 && last->lDaylightBias == 0 && last->lBias == 180);
    CHECK(ts->stDaylightDate.wMonth == 0 && ts->lDaylightBias == 0 && ts->lBias == 180);
    CHECK((cal = dav_tz_to_vtimezone(root, def, &tzid2)) != NULL);
    cal = talloc_asprintf(root, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n%sEND:VCALENDAR\r\n", cal);
    CHECK((back = dav_ical_parse(root, cal, strlen(cal))) != NULL);
    for (d = 1; d <= 50; d += 7) {	/* Jan 1 .. Feb 19 2026 at 09:00 is -03 */
        char *a = talloc_asprintf(root, "DTSTART;TZID=%s:2026%02d%02dT090000", tzid2, d <= 31 ? 1 : 2, d <= 31 ? d : d - 31);
        if (utc_of(back, a) != ft_utc(2026, d <= 31 ? 1 : 2, d <= 31 ? d : d - 31, 12, 0)) {
            fprintf(stderr, "tz phantom DST %s\n%s", a, cal);
            return 1;
        }
    }
    return 0;
}

static int test_tz_all_day_no_shift(void)
{
    struct dav_ical *ic = ical_file("cal/allday.ics"), *sp = ical_file("cal/tz_sao_paulo.ics");
    char *old = getenv("TZ") ? talloc_strdup(root, getenv("TZ")) : NULL, *v;
    int64_t ft;
    CHECK(ic && sp);
    set_tz("<-03>3");	/* no VTIMEZONE: the server's zone */
    ft = dav_tz_utc(ic, dav_icomp_find(dav_ical_master(ic), "DTSTART", 0));
    CHECK(ft == ft_utc(2026, 12, 25, 3, 0));
    CHECK((v = dav_tz_local(root, ic, NULL, ft, true)) && strcmp(v, "20261225") == 0);
    set_tz("<+05>-5");	/* the object's VTIMEZONE wins over the server's zone */
    CHECK((ft = utc_of(sp, "DTSTART;VALUE=DATE:20261225")) == ft_utc(2026, 12, 25, 3, 0));
    CHECK((v = dav_tz_local(root, sp, NULL, ft, true)) && strcmp(v, "20261225") == 0);
    set_tz(old);
    return 0;
}

/* Recurrence: series in Sao Paulo (no DST today) unless a fixture says otherwise */
#define SP "America/Sao_Paulo"
#define SPT ";TZID=America/Sao_Paulo:"

static uint32_t mins(int y, int mo, int d, int h, int mi)
{
    return (uint32_t)(ft_utc(y, mo, d, h, mi) / 600000000LL);
}

static char *series_text(const char *master, const char *more)
{
    return talloc_asprintf(root, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:" SP "\r\n"
                           "BEGIN:STANDARD\r\nTZOFFSETFROM:-0300\r\nTZOFFSETTO:-0300\r\nDTSTART:19700101T000000\r\n"
                           "END:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:r1\r\nSUMMARY:Serie\r\n%s"
                           "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT\r\n%sEND:VCALENDAR\r\n",
                           master, more ? more : "");
}

static struct AppointmentRecurrencePattern *arp_of(const struct dav_ical *ic, struct Binary_r **blob)
{
    struct AppointmentRecurrencePattern *arp;
    if (dav_recur_to_mapi(root, ic, &arp) != MAPISTORE_SUCCESS) return NULL;
    if (!(*blob = set_AppointmentRecurrencePattern(root, arp))) return NULL;
    return get_AppointmentRecurrencePattern(root, *blob);
}

/* every RRULE and EXDATE value of the master, in order, ";"-joined */
static char *rule_text(const struct dav_ical *ic)
{
    struct dav_icomp *m = dav_ical_master(ic);
    char *out = talloc_strdup(root, "");
    struct dav_line *l;
    unsigned i;
    if ((l = dav_icomp_find(m, "RRULE", 0))) out = talloc_asprintf_append(out, "%s|", l->value);
    for (i = 0; (l = dav_icomp_find(m, "EXDATE", i)); i++) {
        size_t k;
        for (k = 0; k < l->nparams; k++) out = talloc_asprintf_append(out, "%s:", l->params[k]);
        out = talloc_asprintf_append(out, "%s|", l->value);
    }
    return out;
}

/* ics → blob → ics (RRULE/EXDATE text equal) and blob → ics → blob (bytes equal) */
static struct AppointmentRecurrencePattern *recur_roundtrip(const char *text, const char *tzid)
{
    struct dav_ical *ic = dav_ical_parse(root, text, strlen(text)), *copy = dav_ical_parse(root, text, strlen(text));
    struct AppointmentRecurrencePattern *arp, *arp2;
    struct Binary_r *b1, *b2;
    int64_t *starts;
    size_t n;
    char *out;

    if (!ic || !copy || !dav_recur_supported(dav_ical_master(ic)) || !(arp = arp_of(ic, &b1))) {
        fprintf(stderr, "recur: no blob for\n%s", text);
        return NULL;
    }
    /* the object's own blob back onto it: not one byte changes */
    if (dav_recur_from_mapi(root, ic, arp, tzid, &starts, &n) != MAPISTORE_SUCCESS
        || strcmp((out = dav_ical_render(root, ic)), text) != 0) {
        fprintf(stderr, "recur: own blob changed the object\n");
        return NULL;
    }
    while (dav_icomp_find(dav_ical_master(copy), "EXDATE", 0)) dav_icomp_remove(dav_ical_master(copy), "EXDATE", 0);
    dav_icomp_remove(dav_ical_master(copy), "RRULE", 0);
    if (dav_recur_from_mapi(root, copy, arp, tzid, &starts, &n) != MAPISTORE_SUCCESS
        || strcmp(rule_text(copy), rule_text(ic)) != 0) {
        fprintf(stderr, "recur: rule text\n want %s\n got  %s\n", rule_text(ic), rule_text(copy));
        return NULL;
    }
    if (!(arp2 = arp_of(copy, &b2)) || b1->cb != b2->cb || memcmp(b1->lpb, b2->lpb, b1->cb) != 0) {
        fprintf(stderr, "recur: blob bytes differ after blob → ics → blob\n");
        return NULL;
    }
    return arp;
}

static struct AppointmentRecurrencePattern *recur_of(const char *master, const char *more)
{
    return recur_roundtrip(series_text(master, more), SP);
}

static int test_recur_daily_count(void)
{
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\n"
                                                      "RRULE:FREQ=DAILY;COUNT=5\r\n", NULL);
    struct RecurrencePattern *p;
    CHECK(a);
    p = &a->RecurrencePattern;
    CHECK(p->RecurFrequency == RecurFrequency_Daily && p->PatternType == PatternType_Day && p->Period == 1440);
    CHECK(p->EndType == END_AFTER_N_OCCURRENCES && p->OccurrenceCount == 5);
    CHECK(p->StartDate == mins(2026, 11, 2, 0, 0) && p->EndDate == mins(2026, 11, 6, 0, 0));
    CHECK(p->FirstDateTime == p->StartDate % 1440 && p->DeletedInstanceCount == 0 && p->ModifiedInstanceCount == 0);
    CHECK(a->StartTimeOffset == 540 && a->EndTimeOffset == 600 && a->ExceptionCount == 0);
    return 0;
}

static int test_recur_weekly_mo_we_fr_until(void)
{
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\n"
                                                      "RRULE:FREQ=WEEKLY;BYDAY=MO,WE,FR;UNTIL=20261113T120000Z\r\n", NULL);
    struct RecurrencePattern *p;
    CHECK(a);
    p = &a->RecurrencePattern;
    CHECK(p->RecurFrequency == RecurFrequency_Weekly && p->PatternType == PatternType_Week && p->Period == 1);
    CHECK(p->PatternTypeSpecific.WeekRecurrencePattern == (M | W | F));
    CHECK(p->EndType == END_AFTER_DATE && p->OccurrenceCount == 6 && p->EndDate == mins(2026, 11, 13, 0, 0));
    CHECK(p->FirstDOW == FirstDOW_Monday);
    /* "every weekday" as SOGo writes it: Outlook's daily frequency with a week pattern */
    CHECK((a = recur_of("DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\n"
                        "RRULE:FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR;COUNT=10\r\n", NULL)));
    p = &a->RecurrencePattern;
    CHECK(p->RecurFrequency == RecurFrequency_Daily && p->PatternType == PatternType_Week && p->Period == 1
          && p->PatternTypeSpecific.WeekRecurrencePattern == (M | Tu | W | Th | F) && p->EndDate == mins(2026, 11, 13, 0, 0));
    return 0;
}

static int test_recur_monthly_day_15(void)
{
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261115T090000\r\nDTEND" SPT "20261115T100000\r\n"
                                                      "RRULE:FREQ=MONTHLY;BYMONTHDAY=15;COUNT=3\r\n", NULL);
    struct RecurrencePattern *p;
    CHECK(a);
    p = &a->RecurrencePattern;
    CHECK(p->RecurFrequency == RecurFrequency_Monthly && p->PatternType == PatternType_Month && p->Period == 1);
    CHECK(p->PatternTypeSpecific.Day == 15 && p->EndDate == mins(2027, 1, 15, 0, 0));
    return 0;
}

static int test_recur_monthly_second_tuesday(void)
{
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261110T090000\r\nDTEND" SPT "20261110T100000\r\n"
                                                      "RRULE:FREQ=MONTHLY;BYDAY=2TU;COUNT=3\r\n", NULL);
    struct RecurrencePattern *p;
    CHECK(a);
    p = &a->RecurrencePattern;
    CHECK(p->PatternType == PatternType_MonthNth && p->PatternTypeSpecific.MonthRecurrencePattern.WeekRecurrencePattern == Tu);
    CHECK(p->PatternTypeSpecific.MonthRecurrencePattern.N == RecurrenceN_Second && p->EndDate == mins(2027, 1, 12, 0, 0));
    /* the "every weekday" form with BYSETPOS */
    CHECK((a = recur_of("DTSTART" SPT "20261130T090000\r\nDTEND" SPT "20261130T100000\r\n"
                        "RRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=2\r\n", NULL)));
    p = &a->RecurrencePattern;
    CHECK(p->PatternTypeSpecific.MonthRecurrencePattern.WeekRecurrencePattern == (M | Tu | W | Th | F));
    CHECK(p->PatternTypeSpecific.MonthRecurrencePattern.N == RecurrenceN_Last && p->EndDate == mins(2026, 12, 31, 0, 0));
    return 0;
}

static int test_recur_monthly_last_friday(void)
{
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261127T090000\r\nDTEND" SPT "20261127T100000\r\n"
                                                      "RRULE:FREQ=MONTHLY;INTERVAL=2;BYDAY=-1FR;COUNT=3\r\n", NULL);
    struct RecurrencePattern *p;
    CHECK(a);
    p = &a->RecurrencePattern;
    CHECK(p->PatternType == PatternType_MonthNth && p->Period == 2);
    CHECK(p->PatternTypeSpecific.MonthRecurrencePattern.WeekRecurrencePattern == F);
    CHECK(p->PatternTypeSpecific.MonthRecurrencePattern.N == RecurrenceN_Last && p->EndDate == mins(2027, 3, 26, 0, 0));
    return 0;
}

static int test_recur_yearly(void)
{
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261125T090000\r\nDTEND" SPT "20261125T100000\r\n"
                                                      "RRULE:FREQ=YEARLY;BYMONTH=11;BYMONTHDAY=25;COUNT=3\r\n", NULL);
    struct RecurrencePattern *p;
    CHECK(a);
    p = &a->RecurrencePattern;
    CHECK(p->RecurFrequency == RecurFrequency_Yearly && p->PatternType == PatternType_Month && p->Period == 12);
    CHECK(p->PatternTypeSpecific.Day == 25 && p->EndDate == mins(2028, 11, 25, 0, 0));
    /* n-th weekday of a month, all day */
    CHECK((a = recur_of("DTSTART;VALUE=DATE:20261126\r\nDTEND;VALUE=DATE:20261127\r\n"
                        "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;UNTIL=20281123\r\n", NULL)));
    p = &a->RecurrencePattern;
    CHECK(p->PatternType == PatternType_MonthNth && p->PatternTypeSpecific.MonthRecurrencePattern.N == RecurrenceN_Fourth);
    CHECK(p->EndType == END_AFTER_DATE && p->OccurrenceCount == 3 && a->StartTimeOffset == 0 && a->EndTimeOffset == 1440);
    return 0;
}

static int test_recur_no_end(void)
{
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261103T090000\r\nDTEND" SPT "20261103T093000\r\n"
                                                      "RRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;WKST=SU\r\n", NULL);
    struct RecurrencePattern *p;
    CHECK(a);
    p = &a->RecurrencePattern;
    CHECK(p->EndType == END_NEVER_END && p->OccurrenceCount == 10 && p->EndDate == 0x5AE980DF);
    CHECK(p->Period == 2 && p->FirstDOW == FirstDOW_Sunday && a->EndTimeOffset == 570);
    return 0;
}

static int test_recur_exdate_and_override(void)
{
    const char *ovr = "BEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID" SPT "20261104T090000\r\nSUMMARY:Movida\r\n"
                      "DTSTART" SPT "20261105T140000\r\nDTEND" SPT "20261105T150000\r\nEND:VEVENT\r\n";
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\n"
                                                      "RRULE:FREQ=DAILY;COUNT=5\r\nEXDATE" SPT "20261103T090000\r\n", ovr);
    char *t = series_text("DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\nRRULE:FREQ=DAILY;COUNT=5\r\n"
                          "EXDATE" SPT "20261103T090000\r\n", ovr);
    struct dav_ical *ic = dav_ical_parse(root, t, strlen(t));
    struct RecurrencePattern *p;
    struct ExceptionInfo *e;
    int64_t *starts;
    size_t n;
    CHECK(a);
    p = &a->RecurrencePattern;
    CHECK(p->DeletedInstanceCount == 2 && p->DeletedInstanceDates[0] == mins(2026, 11, 3, 0, 0)
          && p->DeletedInstanceDates[1] == mins(2026, 11, 4, 0, 0));
    CHECK(p->ModifiedInstanceCount == 1 && p->ModifiedInstanceDates[0] == mins(2026, 11, 5, 0, 0));
    CHECK(a->ExceptionCount == 1);
    e = &a->ExceptionInfo[0];
    CHECK(e->StartDateTime == mins(2026, 11, 5, 14, 0) && e->EndDateTime == mins(2026, 11, 5, 15, 0)
          && e->OriginalStartDate == mins(2026, 11, 4, 9, 0));
    /* retitled; it has no VALARM where the master has one */
    CHECK(e->OverrideFlags == (ARO_SUBJECT | ARO_REMINDER) && e->Subject.subjectMsg.msgLength2 == 6
          && e->Subject.subjectMsg.msgLength == 7 && memcmp(e->Subject.subjectMsg.msg, "Movida", 6) == 0);
    CHECK(strcmp(a->ExtendedException[0].Subject, "Movida") == 0 && a->ExtendedException[0].StartDateTime == e->StartDateTime);
    /* the exception Task 8 must keep: its original start, UTC */
    CHECK(ic && dav_recur_from_mapi(root, ic, a, SP, &starts, &n) == MAPISTORE_SUCCESS);
    CHECK(n == 1 && starts[0] == ft_utc(2026, 11, 4, 12, 0));
    CHECK(strcmp(rule_text(ic), "FREQ=DAILY;COUNT=5|TZID=" SP ":20261103T090000|") == 0);
    return 0;
}

static int test_recur_override_fields(void)
{
    const char *ovr = "BEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID" SPT "20261103T090000\r\nSUMMARY:Serie\r\nLOCATION:Sala 9\r\n"
                      "TRANSP:TRANSPARENT\r\nDESCRIPTION:outra\r\nDTSTART" SPT "20261103T090000\r\nDTEND" SPT "20261103T100000\r\n"
                      "BEGIN:VALARM\r\nTRIGGER:-PT30M\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT\r\n"
                      "BEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID" SPT "20261104T090000\r\nSUMMARY:Serie\r\n"
                      "DTSTART" SPT "20261104T090000\r\nDTEND" SPT "20261104T100000\r\nEND:VEVENT\r\n";
    struct AppointmentRecurrencePattern *a = recur_of("DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\n"
                                                      "RRULE:FREQ=DAILY;COUNT=5\r\n", ovr);
    struct ExceptionInfo *e;
    CHECK(a && a->ExceptionCount == 2);
    e = &a->ExceptionInfo[0];
    CHECK(e->OverrideFlags == (ARO_LOCATION | ARO_BUSYSTATUS | ARO_REMINDERDELTA | ARO_EXCEPTIONAL_BODY));
    CHECK(e->Location.locationMsg.msgLength2 == 6 && e->BusyStatus.bStatus == olFree && e->ReminderDelta.rDelta == 30);
    CHECK(strcmp(a->ExtendedException[0].Location, "Sala 9") == 0);
    CHECK(a->ExceptionInfo[1].OverrideFlags == ARO_REMINDER && a->ExceptionInfo[1].ReminderSet.rSet == 0);
    return 0;
}

static int test_recur_lisbon_dst_series(void)
{
    size_t len;
    char *text = slurp("cal/tz_lisbon.ics", &len), *ovr;
    struct AppointmentRecurrencePattern *a;
    struct dav_ical *ic;
    int k;
    CHECK(text && (a = recur_roundtrip(text, "Europe/Lisbon")));
    CHECK(a->StartTimeOffset == 540 && a->RecurrencePattern.StartDate == mins(2026, 3, 23, 0, 0)
          && a->RecurrencePattern.EndDate == mins(2026, 4, 13, 0, 0));
    /* each occurrence the blob describes is 09:00 Lisbon: 09:00Z before 2026-03-29, 08:00Z after */
    for (k = 0; k < 4; k++) {
        uint32_t m = a->RecurrencePattern.StartDate + k * 7 * 1440 + a->StartTimeOffset;
        int64_t local_ft = (int64_t)m * 600000000LL;
        time_t t = (time_t)(local_ft / 10000000LL - 11644473600LL);
        struct tm tm;
        char *v;
        CHECK(gmtime_r(&t, &tm));
        v = talloc_asprintf(root, "DTSTART;TZID=Europe/Lisbon:%04d%02d%02dT%02d%02d00", tm.tm_year + 1900, tm.tm_mon + 1,
                            tm.tm_mday, tm.tm_hour, tm.tm_min);
        CHECK(tm.tm_hour == 9 && utc_of(ical_file("cal/tz_lisbon.ics"), v) == ft_utc(2026, 3, 23 + 7 * k, k ? 8 : 9, 0));
    }
    /* all day from the day Lisbon loses an hour: still a whole day each time */
    {
        const char *timed = "DTSTART;TZID=Europe/Lisbon:20260323T090000\r\nDTEND;TZID=Europe/Lisbon:20260323T100000\r\n";
        char *at = strstr(text, timed), *allday;
        CHECK(at);
        allday = talloc_asprintf(root, "%.*sDTSTART;VALUE=DATE:20260329\r\nDTEND;VALUE=DATE:20260330\r\n%s",
                                 (int)(at - text), text, at + strlen(timed));
        CHECK((a = recur_roundtrip(allday, "Europe/Lisbon")));
        CHECK(a->StartTimeOffset == 0 && a->EndTimeOffset - a->StartTimeOffset == 1440);
    }
    /* an override after the change, its RECURRENCE-ID written in UTC by another client */
    ovr = talloc_asprintf(root, "%.*sBEGIN:VEVENT\r\nUID:x\r\nRECURRENCE-ID:20260406T080000Z\r\nSUMMARY:Weekly Lisboa\r\n"
                          "DTSTART;TZID=Europe/Lisbon:20260406T100000\r\nDTEND;TZID=Europe/Lisbon:20260406T110000\r\n"
                          "END:VEVENT\r\nEND:VCALENDAR\r\n", (int)(len - strlen("END:VCALENDAR\r\n")), text);
    CHECK((ic = dav_ical_parse(root, ovr, strlen(ovr))) && dav_recur_to_mapi(root, ic, &a) == MAPISTORE_SUCCESS);
    CHECK(a->ExceptionCount == 1 && a->ExceptionInfo[0].OriginalStartDate == mins(2026, 4, 6, 9, 0)
          && a->ExceptionInfo[0].StartDateTime == mins(2026, 4, 6, 10, 0) && a->ExceptionInfo[0].OverrideFlags == 0);
    return 0;
}

static int test_recur_unsupported(void)
{
    static const char *const bad[] = {
        "RRULE:FREQ=DAILY;COUNT=2\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\n",
        "RRULE:FREQ=DAILY;COUNT=2\r\nRDATE" SPT "20261120T090000\r\n",
        "RRULE:FREQ=DAILY;BYHOUR=9,15\r\n", "RRULE:FREQ=DAILY;BYMINUTE=0,30\r\n", "RRULE:FREQ=DAILY;BYSECOND=1\r\n",
        "RRULE:FREQ=HOURLY\r\n", "RRULE:FREQ=MINUTELY\r\n", "RRULE:FREQ=SECONDLY\r\n",
        "RRULE:FREQ=MONTHLY;BYDAY=TU;BYSETPOS=5\r\n", "RRULE:FREQ=MONTHLY;BYDAY=TU;BYSETPOS=1,3\r\n",
        "RRULE:FREQ=MONTHLY;BYDAY=TU;BYSETPOS=-2\r\n", "RRULE:FREQ=MONTHLY;BYMONTHDAY=1;BYSETPOS=1\r\n",
        "RRULE:FREQ=MONTHLY;BYMONTHDAY=1,15\r\n", "RRULE:FREQ=MONTHLY;BYDAY=1MO,3MO\r\n", "RRULE:FREQ=YEARLY;BYWEEKNO=20\r\n",
        "RRULE:FREQ=YEARLY;BYMONTH=1,7\r\n", "RRULE:FREQ=MONTHLY;BYDAY=5FR\r\n", "RRULE:garbage\r\n",
        /* BY-parts Outlook's daily/weekly patterns cannot hold */
        "RRULE:FREQ=DAILY;BYMONTHDAY=15\r\n", "RRULE:FREQ=WEEKLY;BYDAY=MO,TU;BYSETPOS=1\r\n",
        /* Outlook's yearly month is DTSTART's (November here) */
        "RRULE:FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=5\r\n", "",
    };
    struct AppointmentRecurrencePattern *good = recur_of("DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\n"
                                                         "RRULE:FREQ=DAILY;COUNT=5\r\nEXDATE" SPT "20261103T090000\r\n", NULL);
    struct dav_ical *ic;
    size_t i, n;
    CHECK(good);
    for (i = 0; i < sizeof bad / sizeof *bad; i++) {
        char *t = series_text(talloc_asprintf(root, "DTSTART" SPT "20261102T090000\r\n%s", bad[i]), NULL);
        struct AppointmentRecurrencePattern *a;
        int64_t *starts;
        CHECK((ic = dav_ical_parse(root, t, strlen(t))));
        if (dav_recur_supported(dav_ical_master(ic)) || dav_recur_to_mapi(root, ic, &a) == MAPISTORE_SUCCESS) {
            fprintf(stderr, "recur: accepted %s", bad[i]);
            return 1;
        }
        /* an Outlook blob never overwrites a rule Outlook could not read */
        if (*bad[i] && (dav_recur_from_mapi(root, ic, good, SP, &starts, &n) == MAPISTORE_SUCCESS
                        || strcmp(dav_ical_render(root, ic), t) != 0)) {
            fprintf(stderr, "recur: blob written over %s", bad[i]);
            return 1;
        }
    }
    return 0;
}

static int test_recur_orphan_override(void)
{
    const char *ovr = "BEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID" SPT "20261103T100000\r\nSUMMARY:Velha\r\n"
                      "DTSTART" SPT "20261103T100000\r\nDTEND" SPT "20261103T110000\r\nEND:VEVENT\r\n"
                      "BEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID" SPT "20261201T090000\r\nSUMMARY:Depois\r\n"
                      "DTSTART" SPT "20261201T090000\r\nDTEND" SPT "20261201T100000\r\nEND:VEVENT\r\n";
    char *t = series_text("DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\nRRULE:FREQ=DAILY;COUNT=5\r\n", ovr);
    struct dav_ical *ic = dav_ical_parse(root, t, strlen(t));
    struct AppointmentRecurrencePattern *a;
    CHECK(ic && dav_recur_to_mapi(root, ic, &a) == MAPISTORE_SUCCESS);
    CHECK(a->ExceptionCount == 0 && a->RecurrencePattern.DeletedInstanceCount == 0
          && a->RecurrencePattern.ModifiedInstanceCount == 0);
    CHECK(strcmp(dav_ical_render(root, ic), t) == 0);
    return 0;
}

static int test_recur_daily_since_2010_fast(void)
{
    const char *ovr = "BEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID" SPT "20261104T090000\r\nSUMMARY:Hoje nao\r\n"
                      "DTSTART" SPT "20261104T110000\r\nDTEND" SPT "20261104T120000\r\nEND:VEVENT\r\n";
    char *t = series_text("DTSTART" SPT "20100104T090000\r\nDTEND" SPT "20100104T100000\r\nRRULE:FREQ=DAILY\r\n", ovr);
    struct dav_ical *ic = dav_ical_parse(root, t, strlen(t));
    struct AppointmentRecurrencePattern *a;
    struct timespec t0, t1;
    long ms;
    CHECK(ic);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(dav_recur_to_mapi(root, ic, &a) == MAPISTORE_SUCCESS);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    CHECK(ms < 50);
    CHECK(a->RecurrencePattern.EndType == END_NEVER_END && a->ExceptionCount == 1
          && a->ExceptionInfo[0].OriginalStartDate == mins(2026, 11, 4, 9, 0));
    return 0;
}

/* a RECURRENCE-ID/EXDATE past the matching bound (2400) is stale: skipped, never a failed read */
static int test_recur_far_orphan_override(void)
{
    const char *ovr = "BEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID" SPT "24000103T090000\r\nSUMMARY:Longe\r\n"
                      "DTSTART" SPT "24000103T090000\r\nDTEND" SPT "24000103T100000\r\nEND:VEVENT\r\n"
                      "BEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID" SPT "20261104T090000\r\nSUMMARY:Perto\r\n"
                      "DTSTART" SPT "20261104T110000\r\nDTEND" SPT "20261104T120000\r\nEND:VEVENT\r\n";
    char *t = series_text("DTSTART" SPT "20100104T090000\r\nDTEND" SPT "20100104T100000\r\nRRULE:FREQ=DAILY\r\n"
                          "EXDATE" SPT "24000104T090000\r\n", ovr);
    struct dav_ical *ic = dav_ical_parse(root, t, strlen(t));
    struct AppointmentRecurrencePattern *a;
    struct timespec t0, t1;
    long ms;
    CHECK(ic);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(dav_recur_to_mapi(root, ic, &a) == MAPISTORE_SUCCESS);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    CHECK(ms < 100);
    CHECK(a->ExceptionCount == 1 && a->ExceptionInfo[0].OriginalStartDate == mins(2026, 11, 4, 9, 0)
          && a->RecurrencePattern.DeletedInstanceCount == 1 && a->RecurrencePattern.DeletedInstanceDates[0] == mins(2026, 11, 4, 0, 0));
    return 0;
}

/* Outlook removes the EXDATE it sees; a stale one it never saw stays as written */
static int test_recur_stale_exdate_kept(void)
{
    const char *rule = "DTSTART" SPT "20261102T090000\r\nDTEND" SPT "20261102T100000\r\nRRULE:FREQ=DAILY;COUNT=5\r\n";
    char *outlook = series_text(rule, NULL);
    char *both = series_text(talloc_asprintf(root, "%sEXDATE" SPT "20261103T090000\r\nEXDATE" SPT "20261210T090000\r\n", rule), NULL);
    char *stale = series_text(talloc_asprintf(root, "%sEXDATE" SPT "20261210T090000\r\n", rule), NULL);
    char *list = series_text(talloc_asprintf(root, "%sEXDATE" SPT "20261103T090000,20261210T090000\r\n", rule), NULL);
    char *list_after = series_text(talloc_asprintf(root, "%sEXDATE;TZID=" SP ":20261210T090000\r\n", rule), NULL);
    struct dav_ical *o = dav_ical_parse(root, outlook, strlen(outlook)), *ic;
    struct AppointmentRecurrencePattern *a, *b;
    int64_t *starts;
    size_t n;
    CHECK(o && dav_recur_to_mapi(root, o, &a) == MAPISTORE_SUCCESS && a->RecurrencePattern.DeletedInstanceCount == 0);
    CHECK((ic = dav_ical_parse(root, both, strlen(both))) && dav_recur_from_mapi(root, ic, a, SP, &starts, &n) == MAPISTORE_SUCCESS);
    CHECK(strcmp(dav_ical_render(root, ic), stale) == 0);
    CHECK((ic = dav_ical_parse(root, list, strlen(list))) && dav_recur_from_mapi(root, ic, a, SP, &starts, &n) == MAPISTORE_SUCCESS);
    CHECK(strcmp(dav_ical_render(root, ic), list_after) == 0);
    /* and Outlook adding one keeps the stale line too */
    CHECK((ic = dav_ical_parse(root, both, strlen(both))) && dav_recur_to_mapi(root, ic, &b) == MAPISTORE_SUCCESS);
    CHECK((ic = dav_ical_parse(root, stale, strlen(stale))) && dav_recur_from_mapi(root, ic, b, SP, &starts, &n) == MAPISTORE_SUCCESS);
    CHECK(strcmp(dav_ical_render(root, ic), series_text(talloc_asprintf(root, "%sEXDATE" SPT "20261210T090000\r\n"
                                                                          "EXDATE;TZID=" SP ":20261103T090000\r\n", rule), NULL)) == 0);
    return 0;
}

/* ---- appointments: dav_cal ---- */

static const struct dav_cal_tags cal_tags = {
    .start_whole = 0x82000000 | PT_SYSTIME, .end_whole = 0x82010000 | PT_SYSTIME, .duration = 0x82020000 | PT_LONG,
    .sub_type = 0x82030000 | PT_BOOLEAN, .recur = 0x82040000 | PT_BINARY, .state_flags = 0x82050000 | PT_LONG,
    .recurring = 0x82060000 | PT_BOOLEAN, .recurrence_type = 0x82070000 | PT_LONG,
    .recurrence_pattern = 0x82080000 | PT_UNICODE, .clip_start = 0x82090000 | PT_SYSTIME,
    .clip_end = 0x820A0000 | PT_SYSTIME, .tz_struct = 0x820B0000 | PT_BINARY, .tz_description = 0x820C0000 | PT_UNICODE,
    .tz_start_display = 0x820D0000 | PT_BINARY, .tz_end_display = 0x820E0000 | PT_BINARY,
    .tz_recur = 0x820F0000 | PT_BINARY, .busy_status = 0x82100000 | PT_LONG, .location = 0x82110000 | PT_UNICODE,
    .reminder_set = 0x82120000 | PT_BOOLEAN, .reminder_delta = 0x82130000 | PT_LONG,
    .reminder_time = 0x82140000 | PT_SYSTIME, .reminder_signal_time = 0x82150000 | PT_SYSTIME,
    .keywords = 0x82160000 | PT_MV_UNICODE, .global_object_id = 0x82170000 | PT_BINARY,
    .clean_global_object_id = 0x82180000 | PT_BINARY, .sequence = 0x82190000 | PT_LONG,
    .exception_replace_time = 0x821A0000 | PT_SYSTIME, .common_start = 0x821B0000 | PT_SYSTIME,
    .common_end = 0x821C0000 | PT_SYSTIME, .response_status = 0x821D0000 | PT_LONG,
    .f_invited = 0x821E0000 | PT_BOOLEAN, .appointment_color = 0x821F0000 | PT_LONG,
    .auxiliary_flags = 0x82200000 | PT_LONG, .not_allow_propose = 0x82210000 | PT_BOOLEAN,
};

static const char *const me[] = { "renan@example.test", "renan.alias@example.test", NULL };

static struct dav_ical *cal_ical(const char *vevents)
{
    char *t = talloc_asprintf(root, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:" SP "\r\n"
                              "BEGIN:STANDARD\r\nTZOFFSETFROM:-0300\r\nTZOFFSETTO:-0300\r\nDTSTART:19700101T000000\r\n"
                              "END:STANDARD\r\nEND:VTIMEZONE\r\n%sEND:VCALENDAR\r\n", vevents);
    return dav_ical_parse(root, t, strlen(t));
}

static void *cprop(const struct dav_ical *ic, uint32_t tag)
{
    void *v = NULL;
    return dav_cal_get_prop(root, ic, &cal_tags, me, tag, &v) == MAPISTORE_SUCCESS ? v : NULL;
}

static int64_t ftv(void *v)
{
    struct FILETIME *f = v;
    return f ? ((int64_t)f->dwHighDateTime << 32) | f->dwLowDateTime : -1;
}

static struct FILETIME *ft_new_for_test(int64_t v)
{
    struct FILETIME *f = talloc(root, struct FILETIME);
    f->dwLowDateTime = (uint32_t)v;
    f->dwHighDateTime = (uint32_t)(v >> 32);
    return f;
}

static long lv(void *v) { return v ? (long)*(uint32_t *)v : -1; }
static long bv(void *v) { return v ? (long)*(uint8_t *)v : -1; }

static const char *const single_event =
    "BEGIN:VEVENT\r\nUID:aaaa-1\r\nSUMMARY:Reuni\xc3\xa3o\r\nLOCATION:Sala 2\r\nDESCRIPTION:linha1\\nlinha2\r\n"
    "DTSTART;TZID=" SP ":20261125T090000\r\nDTEND;TZID=" SP ":20261125T100000\r\nCLASS:PRIVATE\r\n"
    "CATEGORIES:Azul,Verde\r\nX-MICROSOFT-CDO-BUSYSTATUS:TENTATIVE\r\nX-KEEP:yes\r\nSEQUENCE:3\r\n"
    "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nDESCRIPTION:Lembrete\r\nEND:VALARM\r\nEND:VEVENT\r\n";

static int test_cal_props_single(void)
{
    struct dav_ical *ic = cal_ical(single_event);
    struct dav_ical *tzic = ical_file("cal/tz_sao_paulo.ics");
    struct TimeZoneDefinition *def;
    struct TimeZoneStruct *ts;
    struct Binary_r *b, *bs;
    struct StringArrayW_r *kw;
    int64_t st = ft_utc(2026, 11, 25, 12, 0);
    CHECK(ic && tzic);
    CHECK(!strcmp(cprop(ic, PidTagMessageClass), "IPM.Appointment"));
    CHECK(!strcmp(cprop(ic, PidTagSubject), "Reuni\xc3\xa3o") && !strcmp(cprop(ic, PidTagNormalizedSubject), "Reuni\xc3\xa3o"));
    CHECK(!strcmp(cprop(ic, cal_tags.location), "Sala 2") && !strcmp(cprop(ic, PidTagBody), "linha1\nlinha2"));
    CHECK(ftv(cprop(ic, cal_tags.start_whole)) == st && ftv(cprop(ic, PidTagStartDate)) == st);
    CHECK(ftv(cprop(ic, cal_tags.end_whole)) == st + 3600 * 10000000LL && ftv(cprop(ic, PidTagEndDate)) == st + 3600 * 10000000LL);
    CHECK(lv(cprop(ic, cal_tags.duration)) == 60 && bv(cprop(ic, cal_tags.sub_type)) == 0);
    CHECK(lv(cprop(ic, PidTagSensitivity)) == 2 && lv(cprop(ic, cal_tags.busy_status)) == 1 && lv(cprop(ic, cal_tags.sequence)) == 3);
    CHECK((kw = cprop(ic, cal_tags.keywords)) && kw->cValues == 2 && !strcmp(kw->lppszW[0], "Azul") && !strcmp(kw->lppszW[1], "Verde"));
    CHECK(bv(cprop(ic, cal_tags.reminder_set)) == 1 && lv(cprop(ic, cal_tags.reminder_delta)) == 15);
    CHECK(ftv(cprop(ic, cal_tags.reminder_time)) == st && ftv(cprop(ic, cal_tags.reminder_signal_time)) == st - 15 * 60 * 10000000LL);
    CHECK(lv(cprop(ic, cal_tags.state_flags)) == 0 && bv(cprop(ic, cal_tags.recurring)) == 0);
    CHECK(cprop(ic, cal_tags.recur) == NULL && cprop(ic, PidTagSentRepresentingName) == NULL);
    /* zone blobs: the object's own rules, in Outlook's windows name; the series variant flags the current rule */
    CHECK(dav_tz_from_vtimezone(root, dav_ical_child(ic->root, "VTIMEZONE", 0), &def, &ts) == MAPISTORE_SUCCESS);
    CHECK((b = cprop(ic, cal_tags.tz_start_display)) && (bs = set_TimeZoneDefinition(root, def)) && b->cb == bs->cb
          && !memcmp(b->lpb, bs->lpb, b->cb));
    CHECK((b = cprop(ic, cal_tags.tz_end_display)) && b->cb == bs->cb && !memcmp(b->lpb, bs->lpb, b->cb));
    CHECK((b = cprop(ic, cal_tags.tz_recur)) && b->cb == bs->cb && memcmp(b->lpb, bs->lpb, b->cb) != 0);
    CHECK((b = cprop(ic, cal_tags.tz_struct)) && (ts = get_TimeZoneStruct(root, b)) && ts->lBias == 180 && ts->lDaylightBias == 0);
    CHECK(!strcmp(cprop(ic, cal_tags.tz_description), "E. South America Standard Time"));
    /* identity: the UID, stable; the clean one has no date/creation parts */
    CHECK((b = cprop(ic, cal_tags.global_object_id)) && !strcmp(dav_cal_uid(root, b), "aaaa-1"));
    CHECK((b = cprop(ic, cal_tags.clean_global_object_id)) && !strcmp(dav_cal_uid(root, b), "aaaa-1"));
    return 0;
}

static int fields_equal(struct dav_ical *ic);

static int test_cal_props_all_day_three_days(void)
{
    const char *ev = "BEGIN:VEVENT\r\nUID:d3\r\nSUMMARY:Feriado\r\nDTSTART;VALUE=DATE:20261225\r\nDTEND;VALUE=DATE:20261228\r\n"
                     "TRANSP:TRANSPARENT\r\nEND:VEVENT\r\n";
    struct dav_ical *ic = cal_ical(ev), *noz;
    char *t = talloc_asprintf(root, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n%sEND:VCALENDAR\r\n", ev);
    int64_t day = 86400 * 10000000LL;
    CHECK(ic && (noz = dav_ical_parse(root, t, strlen(t))));
    /* with the object's zone: local midnights (-03:00) */
    CHECK(bv(cprop(ic, cal_tags.sub_type)) == 1 && lv(cprop(ic, cal_tags.busy_status)) == 0);
    CHECK(ftv(cprop(ic, cal_tags.start_whole)) == ft_utc(2026, 12, 25, 3, 0));
    CHECK(ftv(cprop(ic, cal_tags.end_whole)) == ftv(cprop(ic, cal_tags.start_whole)) + 3 * day);
    CHECK(lv(cprop(ic, cal_tags.duration)) == 3 * 1440);
    /* SOGo sends all-day events without a VTIMEZONE: the server's local midnights (Task 2), and the zone blob is
       the server's zone, so Outlook in the same zone shows the same days */
    set_tz("<-03>3");
    CHECK(bv(cprop(noz, cal_tags.sub_type)) == 1 && ftv(cprop(noz, cal_tags.start_whole)) == ft_utc(2026, 12, 25, 3, 0));
    CHECK(ftv(cprop(noz, cal_tags.end_whole)) == ft_utc(2026, 12, 28, 3, 0));
    {
        struct TimeZoneStruct *z = get_TimeZoneStruct(root, cprop(noz, cal_tags.tz_struct));
        CHECK(z && z->lBias == 180 && bv(cprop(noz, cal_tags.reminder_set)) == 0);
    }
    CHECK(fields_equal(noz));
    set_tz(NULL);
    /* a day-long event with no DTEND ends the next midnight */
    ic = cal_ical("BEGIN:VEVENT\r\nUID:d1\r\nDTSTART;VALUE=DATE:20261225\r\nEND:VEVENT\r\n");
    CHECK(ic && ftv(cprop(ic, cal_tags.end_whole)) - ftv(cprop(ic, cal_tags.start_whole)) == day);
    return 0;
}

static int test_cal_props_series(void)
{
    struct dav_ical *ic = cal_ical("BEGIN:VEVENT\r\nUID:s1\r\nSUMMARY:Semanal\r\nDTSTART;TZID=" SP ":20261123T090000\r\n"
                                   "DTEND;TZID=" SP ":20261123T100000\r\nRRULE:FREQ=WEEKLY;COUNT=4;BYDAY=MO\r\nEND:VEVENT\r\n");
    struct AppointmentRecurrencePattern *arp;
    struct Binary_r *b;
    CHECK(ic && bv(cprop(ic, cal_tags.recurring)) == 1 && lv(cprop(ic, cal_tags.recurrence_type)) == 2);
    CHECK(lv(cprop(ic, PidTagIconIndex)) == 0x401 && bv(cprop(ic, cal_tags.f_invited)) == 0);	/* recurring, no attendees */
    CHECK((b = cprop(ic, cal_tags.recur)) && (arp = get_AppointmentRecurrencePattern(root, b)));
    CHECK(arp->RecurrencePattern.RecurFrequency == RecurFrequency_Weekly && arp->RecurrencePattern.OccurrenceCount == 4);
    /* local midnights in UTC, as Outlook writes them (lab capture 2026-11-30: 00:00 -03 = 03:00Z) */
    CHECK(ftv(cprop(ic, cal_tags.clip_start)) == ft_utc(2026, 11, 23, 3, 0));
    CHECK(ftv(cprop(ic, cal_tags.clip_end)) == ft_utc(2026, 12, 14, 3, 0));
    CHECK(cprop(ic, cal_tags.recurrence_pattern) != NULL && ftv(cprop(ic, cal_tags.start_whole)) == ft_utc(2026, 11, 23, 12, 0));
    /* no end: Outlook's "never" date */
    ic = cal_ical("BEGIN:VEVENT\r\nUID:s2\r\nDTSTART;TZID=" SP ":20100104T090000\r\nDTEND;TZID=" SP ":20100104T100000\r\n"
                  "RRULE:FREQ=DAILY\r\nEND:VEVENT\r\n");
    CHECK(ic && (b = cprop(ic, cal_tags.recur)) && ftv(cprop(ic, cal_tags.clip_end)) == 0x5AE980DFLL * 600000000LL);
    /* each clip date in the offset it has on that day: summer start (+01), winter end (+00) */
    ic = cal_ical("BEGIN:VEVENT\r\nUID:s3\r\nDTSTART;TZID=Europe/Lisbon:20261019T090000\r\n"
                  "DTEND;TZID=Europe/Lisbon:20261019T100000\r\nRRULE:FREQ=WEEKLY;COUNT=3;BYDAY=MO\r\nEND:VEVENT\r\n");
    CHECK(ic && ftv(cprop(ic, cal_tags.clip_start)) == ft_utc(2026, 10, 18, 23, 0));
    CHECK(ftv(cprop(ic, cal_tags.clip_end)) == ft_utc(2026, 11, 2, 0, 0));
    return 0;
}

/* A new item from Outlook carries no PidTagSubject: its title is PidTagSubjectPrefix + PidTagNormalizedSubject
   (lab capture 2026-11-30; the event reached SOGo untitled) */
static int test_cal_subject_from_normalized(void)
{
    char *values[DAV_C_COUNT];
    bool present[DAV_C_COUNT];

    dav_cal_props_to_fields(root, props(2, PidTagSubjectPrefix, "", PidTagNormalizedSubject, "M7Ref2"), &cal_tags, NULL, values, present);
    CHECK(present[DAV_C_SUMMARY] && values[DAV_C_SUMMARY] && !strcmp(values[DAV_C_SUMMARY], "M7Ref2"));
    dav_cal_props_to_fields(root, props(2, PidTagSubjectPrefix, "RE: ", PidTagNormalizedSubject, "Pauta"), &cal_tags, NULL, values, present);
    CHECK(present[DAV_C_SUMMARY] && !strcmp(values[DAV_C_SUMMARY], "RE: Pauta"));
    /* PidTagSubject wins when both come */
    dav_cal_props_to_fields(root, props(2, PidTagNormalizedSubject, "x", PidTagSubject, "Titulo"), &cal_tags, NULL, values, present);
    CHECK(!strcmp(values[DAV_C_SUMMARY], "Titulo"));
    return 0;
}

static int test_cal_props_unsupported_series(void)
{
    struct dav_ical *ic = cal_ical("BEGIN:VEVENT\r\nUID:u1\r\nSUMMARY:Estranha\r\nDESCRIPTION:texto\r\nDTSTART;TZID=" SP ":20261123T090000\r\n"
                                   "DTEND;TZID=" SP ":20261123T100000\r\nRRULE:FREQ=DAILY;BYHOUR=9,10\r\nEND:VEVENT\r\n");
    CHECK(ic && bv(cprop(ic, cal_tags.recurring)) == 0 && cprop(ic, cal_tags.recur) == NULL);
    /* shown as a single event: its own span ([MS-OXOCAL] 2.2.1.14) */
    CHECK(ftv(cprop(ic, cal_tags.clip_start)) == ft_utc(2026, 11, 23, 12, 0) && ftv(cprop(ic, cal_tags.common_end)) == ft_utc(2026, 11, 23, 13, 0));
    CHECK(!strcmp(cprop(ic, PidTagBody), "[s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook: FREQ=DAILY;BYHOUR=9,10]\r\ntexto"));
    CHECK(ftv(cprop(ic, cal_tags.start_whole)) == ft_utc(2026, 11, 23, 12, 0) && !strcmp(cprop(ic, PidTagSubject), "Estranha"));
    /* the line is alone when there is no description */
    ic = cal_ical("BEGIN:VEVENT\r\nUID:u2\r\nDTSTART;TZID=" SP ":20261123T090000\r\nRRULE:FREQ=DAILY;BYHOUR=9\r\nEND:VEVENT\r\n");
    CHECK(ic && !strcmp(cprop(ic, PidTagBody), "[s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook: FREQ=DAILY;BYHOUR=9]\r\n"));
    return 0;
}

/* M1: a rule dav_recur_supported accepts but cannot expand (COUNT over the walk cap) is an unsupported series */
static int test_cal_props_unexpandable_series(void)
{
    struct dav_ical *ic = cal_ical("BEGIN:VEVENT\r\nUID:u3\r\nSUMMARY:Enorme\r\nDTSTART;TZID=" SP ":20261123T090000\r\n"
                                   "DTEND;TZID=" SP ":20261123T100000\r\nRRULE:FREQ=DAILY;COUNT=200000\r\nEND:VEVENT\r\n");
    char *v[DAV_C_COUNT];
    bool p[DAV_C_COUNT];
    uint8_t no = 0;
    CHECK(ic && dav_recur_supported(dav_ical_master(ic)));
    CHECK(bv(cprop(ic, cal_tags.recurring)) == 0 && cprop(ic, cal_tags.recur) == NULL && cprop(ic, cal_tags.recurrence_type) == NULL);
    CHECK(!strcmp(cprop(ic, PidTagBody), "[s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook: FREQ=DAILY;COUNT=200000]\r\n"));
    CHECK(dav_cal_unsupported(ic));
    /* Outlook sends it back as a plain appointment: the rule is not removed */
    dav_cal_props_to_fields(root, props(1, cal_tags.recurring, &no), &cal_tags, ic, v, p);
    CHECK(!p[DAV_C_RULE]);
    return 0;
}

static int test_cal_props_invite(void)
{
    struct dav_ical *ic = ical_file("cal/invite_12_attendees.ics");
    const char *const other[] = { "ana@example.invalid", NULL };
    struct dav_cal_attendee *a;
    void *v = NULL;
    size_t n;
    CHECK(ic && lv(cprop(ic, cal_tags.state_flags)) == 3);	/* asfMeeting | asfReceived */
    /* what Exchange gives every appointment; online Outlook's calendar view did not open without (lab) */
    CHECK(lv(cprop(ic, PidTagIconIndex)) == 0x402 && lv(cprop(ic, PidTagImportance)) == 1 && lv(cprop(ic, PidTagMessageStatus)) == 0);
    CHECK(bv(cprop(ic, cal_tags.f_invited)) == 1 && bv(cprop(ic, cal_tags.not_allow_propose)) == 0);
    CHECK(lv(cprop(ic, cal_tags.appointment_color)) == 0 && lv(cprop(ic, cal_tags.auxiliary_flags)) == 0);
    CHECK(!strcmp(cprop(ic, PidTagSentRepresentingName), "Ana Exemplo") && !strcmp(cprop(ic, PidTagSentRepresentingEmailAddress), "ana@example.invalid"));
    CHECK(!strcmp(cprop(ic, PidTagSentRepresentingAddressType), "SMTP") && !strcmp(cprop(ic, PidTagSenderEmailAddress), "ana@example.invalid"));
    {   /* Outlook addresses a meeting response to the entry id: without it the answer went to the user (lab) */
        struct Binary_r *e1 = cprop(ic, PidTagSentRepresentingEntryId), *e2 = cprop(ic, PidTagSenderEntryId);
        struct OneOffEntryId *o = e1 ? get_OneOffEntryId(root, e1) : NULL;
        CHECK(e2 && o && !strcmp(o->EmailAddress.lpszW, "ana@example.invalid") && !strcmp(o->DisplayName.lpszW, "Ana Exemplo"));
    }
    CHECK((a = dav_cal_attendees(root, ic, &n)) && n == 12 && !strcmp(a[0].email, "pessoa00@example.invalid"));
    CHECK(!strcmp(a[11].name, "Pessoa Numero 11") && a[0].type == MAPI_TO);
    /* the organizer is the user: a meeting, not a received one, nothing "from" anybody else */
    CHECK(dav_cal_get_prop(root, ic, &cal_tags, other, cal_tags.state_flags, &v) == MAPISTORE_SUCCESS && *(uint32_t *)v == 1);
    CHECK(dav_cal_get_prop(root, ic, &cal_tags, other, PidTagSentRepresentingName, &v) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(dav_cal_get_prop(root, ic, &cal_tags, other, PidTagSentRepresentingEntryId, &v) == MAPISTORE_ERR_NOT_FOUND);
    return 0;
}

static int test_cal_response(void)
{
    struct dav_ical *ic = cal_ical("BEGIN:VEVENT\r\nUID:r1\r\nSUMMARY:Reuniao\r\nORGANIZER;CN=Bruno:mailto:bruno@example.test\r\n"
                                   "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=Renan:mailto:renan.alias@example.test\r\n"
                                   "ATTENDEE;PARTSTAT=ACCEPTED:mailto:ana@example.invalid\r\nDTSTART:20261204T170000Z\r\nEND:VEVENT\r\n");
    struct dav_ical *own = cal_ical("BEGIN:VEVENT\r\nUID:r2\r\nORGANIZER:mailto:renan@example.test\r\nATTENDEE:mailto:ana@example.invalid\r\nEND:VEVENT\r\n");
    char *body;
    CHECK(ic && lv(cprop(ic, cal_tags.response_status)) == 5);	/* not responded: Outlook offers Accept */
    CHECK(own && lv(cprop(own, cal_tags.response_status)) == 1);	/* organized */
    CHECK(!dav_cal_set_response(root, own, me, 3) && !dav_cal_set_response(root, ic, me, 5));
    CHECK(dav_cal_set_response(root, ic, me, 3) && lv(cprop(ic, cal_tags.response_status)) == 3);
    body = dav_ical_render(root, ic);
    CHECK(strstr(body, "ATTENDEE;CN=Renan;PARTSTAT=ACCEPTED:mailto:renan.alias@example.test\r\n") && !strstr(body, "RSVP"));
    CHECK(strstr(body, "ATTENDEE;PARTSTAT=ACCEPTED:mailto:ana@example.invalid\r\n") && strstr(body, "ORGANIZER;CN=Bruno:mailto:bruno@example.test\r\n"));
    CHECK(!dav_cal_set_response(root, ic, me, 3));	/* already the answer: nothing to write */
    CHECK(dav_cal_set_response(root, ic, me, 4) && lv(cprop(ic, cal_tags.response_status)) == 4);
    return 0;
}

static int test_cal_goid_roundtrip(void)
{
    const char *outlook = "040000008200E00074C5B7101A82E0080000000010AB4C1F0E55D701000000000000000005000000" "12345678AB";
    struct Binary_r *g = dav_cal_goid(root, outlook), *s;
    const char *sogo = "11111111-aaaa-bbbb-cccc-000000000001";
    CHECK(g && g->cb == 45 && g->lpb[0] == 0x04 && g->lpb[16] == 0x00 && g->lpb[40] == 0x12 && g->lpb[44] == 0xAB);
    CHECK(!strcmp(dav_cal_uid(root, g), outlook));
    CHECK((s = dav_cal_goid(root, sogo)) && !memcmp(s->lpb, g->lpb, 16));
    CHECK(!memcmp(s->lpb + 40, "vCal-Uid\x01\x00\x00\x00", 12) && !strcmp((char *)s->lpb + 52, sogo));
    CHECK(!strcmp(dav_cal_uid(root, s), sogo));
    CHECK(dav_cal_goid(root, "") != NULL && dav_cal_uid(root, NULL) == NULL);
    return 0;
}

static int test_cal_is_user(void)
{
    CHECK(dav_cal_is_user("mailto:Renan@example.test", "renan@example.test", NULL) && dav_cal_is_user("renan@example.test", "renan@example.test", NULL));
    CHECK(dav_cal_is_user("MAILTO:renan.alias@example.test", "renan@example.test", me));
    CHECK(dav_cal_is_user("mailto:alias2@example.test", "renan@example.test", (const char *const[]){ "mailto:ALIAS2@example.test", NULL }));
    CHECK(!dav_cal_is_user("mailto:ana@example.invalid", "renan@example.test", me));
    CHECK(!dav_cal_is_user("mailto:renan@example.test.evil", "renan@example.test", NULL));
    CHECK(dav_cal_is_user(NULL, "renan@example.test", NULL) && dav_cal_is_user("", NULL, NULL));	/* no ORGANIZER: the user's own */
    return 0;
}

static char *busy_of(struct dav_ical *ic) { return dav_cfield_get(root, ic, dav_ical_master(ic), DAV_C_BUSY); }

static int test_cal_busy_table(void)
{
    static const char *const xs[] = { "FREE", "TENTATIVE", "BUSY", "OOF", "WORKINGELSEWHERE" };
    struct dav_ical *ic;
    struct dav_line *l;
    char *out;
    int i;
    for (i = 0; i < 5; i++) {	/* read */
        char *t = talloc_asprintf(root, "BEGIN:VEVENT\r\nUID:b\r\nDTSTART:20261125T120000Z\r\nTRANSP:OPAQUE\r\n"
                                  "X-MICROSOFT-CDO-BUSYSTATUS:%s\r\nEND:VEVENT\r\n", xs[i]);
        CHECK((ic = cal_ical(t)));
        CHECK(!strcmp(busy_of(ic), talloc_asprintf(root, "%d", i)));
    }
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:b\r\nDTSTART:20261125T120000Z\r\nTRANSP:TRANSPARENT\r\nX-MICROSOFT-CDO-BUSYSTATUS:OOF\r\nEND:VEVENT\r\n")));
    CHECK(!strcmp(busy_of(ic), "0"));	/* TRANSPARENT wins */
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:b\r\nDTSTART:20261125T120000Z\r\nEND:VEVENT\r\n")) && !strcmp(busy_of(ic), "2"));
    for (i = 0; i < 5; i++) {	/* write, from every state */
        char *t = talloc_asprintf(root, "BEGIN:VEVENT\r\nUID:b\r\nDTSTART:20261125T120000Z\r\nTRANSP:OPAQUE\r\n"
                                  "X-MICROSOFT-CDO-BUSYSTATUS:%s\r\nX-KEEP:1\r\nEND:VEVENT\r\n", xs[(i + 2) % 5]);
        CHECK((ic = cal_ical(t)));
        dav_cfield_set(ic, dav_ical_master(ic), DAV_C_BUSY, talloc_asprintf(root, "%d", i));
        CHECK(!strcmp(busy_of(ic), talloc_asprintf(root, "%d", i)));
        l = dav_icomp_find(dav_ical_master(ic), "X-KEEP", 0);
        CHECK(l && !l->touched);
        l = dav_icomp_find(dav_ical_master(ic), "X-MICROSOFT-CDO-BUSYSTATUS", 0);
        if (i == 1 || i == 3 || i == 4) CHECK(l && !strcasecmp(l->value, xs[i]));
        if (i == 2) CHECK(!l || !strcasecmp(l->value, "BUSY"));
        CHECK(!strcasecmp(dav_icomp_find(dav_ical_master(ic), "TRANSP", 0)->value, i == 0 ? "TRANSPARENT" : "OPAQUE"));
    }
    /* busy over an event that says BUSY already, and a no-op set: not one byte changes */
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:b\r\nDTSTART:20261125T120000Z\r\nTRANSP:OPAQUE\r\nX-MICROSOFT-CDO-BUSYSTATUS:BUSY\r\nEND:VEVENT\r\n")));
    out = dav_ical_render(root, ic);
    dav_cfield_set(ic, dav_ical_master(ic), DAV_C_BUSY, "2");
    CHECK(!strcmp(out, dav_ical_render(root, ic)));
    return 0;
}

static int test_cal_alarm_only_display_mapped(void)
{
    const char *email = "BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT5M\r\nSUMMARY:x\r\nEND:VALARM\r\n";
    char *t = talloc_asprintf(root, "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261125T120000Z\r\n%sBEGIN:VALARM\r\nTRIGGER:-PT30M\r\n"
                              "ACTION:DISPLAY\r\nDESCRIPTION:Lembrete\r\nEND:VALARM\r\nEND:VEVENT\r\n", email);
    struct dav_ical *ic = cal_ical(t);
    struct dav_icomp *m;
    char *out;
    CHECK(ic && (m = dav_ical_master(ic)) && !strcmp(dav_cfield_get(root, ic, m, DAV_C_ALARM), "30"));
    CHECK(bv(cprop(ic, cal_tags.reminder_set)) == 1 && lv(cprop(ic, cal_tags.reminder_delta)) == 30);
    dav_cfield_set(ic, m, DAV_C_ALARM, "10");
    out = dav_ical_render(root, ic);
    CHECK(strstr(out, email) != NULL && strstr(out, "TRIGGER:-PT10M\r\n") && !strstr(out, "-PT30M"));
    CHECK(strstr(out, "DESCRIPTION:Lembrete\r\n") != NULL);
    dav_cfield_set(ic, m, DAV_C_ALARM, NULL);	/* off: the display one goes, the e-mail one stays */
    out = dav_ical_render(root, ic);
    CHECK(strstr(out, email) && !strstr(out, "DISPLAY") && dav_cfield_get(root, ic, m, DAV_C_ALARM) == NULL);
    dav_cfield_set(ic, m, DAV_C_ALARM, "15");	/* on again: a new display alarm, the e-mail one untouched */
    out = dav_ical_render(root, ic);
    CHECK(strstr(out, email) && strstr(out, "TRIGGER:-PT15M\r\n") && strstr(out, "ACTION:DISPLAY\r\n"));
    /* only an e-mail alarm: no reminder in Outlook */
    ic = cal_ical(talloc_asprintf(root, "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261125T120000Z\r\n%sEND:VEVENT\r\n", email));
    CHECK(ic && dav_cfield_get(root, ic, dav_ical_master(ic), DAV_C_ALARM) == NULL && bv(cprop(ic, cal_tags.reminder_set)) == 0);
    /* an alarm after the start or at an absolute time is not Outlook's reminder */
    ic = cal_ical("BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261125T120000Z\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=END:-PT5M\r\n"
                  "END:VALARM\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;VALUE=DATE-TIME:20261125T110000Z\r\nEND:VALARM\r\nEND:VEVENT\r\n");
    CHECK(ic && dav_cfield_get(root, ic, dav_ical_master(ic), DAV_C_ALARM) == NULL);
    return 0;
}

static struct SRow *cal_row_of(const uint32_t *tags, size_t n, const struct dav_ical *ic)
{
    struct SRow *r = talloc_zero(root, struct SRow);
    size_t i;
    r->lpProps = talloc_zero_array(r, struct SPropValue, n);
    for (i = 0; i < n; i++) {
        void *v = cprop(ic, tags[i]);
        if (!v) continue;
        r->lpProps[r->cValues].ulPropTag = tags[i];
        switch (tags[i] & 0xFFFF) {
        case PT_UNICODE: r->lpProps[r->cValues].value.lpszW = v; break;
        case PT_LONG: r->lpProps[r->cValues].value.l = *(uint32_t *)v; break;
        case PT_BOOLEAN: r->lpProps[r->cValues].value.b = *(uint8_t *)v; break;
        case PT_SYSTIME: r->lpProps[r->cValues].value.ft = *(struct FILETIME *)v; break;
        case PT_BINARY: r->lpProps[r->cValues].value.bin = *(struct Binary_r *)v; break;
        case PT_MV_UNICODE: r->lpProps[r->cValues].value.MVszW = *(struct StringArrayW_r *)v; break;
        }
        r->cValues++;
    }
    return r;
}

static const uint32_t outlook_tags[] = {
    PidTagSubject, PidTagBody, PidTagSensitivity, 0x82110000 | PT_UNICODE /* location */, 0x82000000 | PT_SYSTIME,
    0x82010000 | PT_SYSTIME, 0x82030000 | PT_BOOLEAN, 0x82040000 | PT_BINARY, 0x82060000 | PT_BOOLEAN,
    0x820D0000 | PT_BINARY, 0x820E0000 | PT_BINARY, 0x820F0000 | PT_BINARY, 0x82100000 | PT_LONG,
    0x82120000 | PT_BOOLEAN, 0x82130000 | PT_LONG, 0x82160000 | PT_MV_UNICODE,
};

/* what get_prop gives Outlook, Outlook sends back: every field of the object comes out as it is stored */
static int fields_equal(struct dav_ical *ic)
{
    char *v[DAV_C_COUNT];
    bool p[DAV_C_COUNT];
    struct SRow *r = cal_row_of(outlook_tags, sizeof outlook_tags / sizeof *outlook_tags, ic);
    int f;
    dav_cal_props_to_fields(root, r, &cal_tags, ic, v, p);
    for (f = 0; f < DAV_C_COUNT; f++) {
        char *want = dav_cfield_get(root, ic, dav_ical_master(ic), f);
        if (!p[f] && !want) continue;	/* nothing stored, nothing sent */
        if (f == DAV_C_RULE && !p[f] && (dav_icomp_find(dav_ical_master(ic), "RDATE", 0) || (dav_icomp_find(dav_ical_master(ic), "RRULE", 0) && !dav_recur_supported(dav_ical_master(ic))))) continue;
        if (!p[f] || (want ? !v[f] || strcmp(want, v[f]) : v[f] != NULL)) {
            fprintf(stderr, "cal field %d: present %d want [%s] got [%s]\n", f, p[f], want ? want : "(null)", v[f] ? v[f] : "(null)");
            return 0;
        }
    }
    return 1;
}

static int test_cal_fields_roundtrip(void)
{
    struct dav_ical *ic;
    CHECK((ic = cal_ical(single_event)) && fields_equal(ic));
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:d3\r\nSUMMARY:Feriado\r\nDTSTART;VALUE=DATE:20261225\r\nDTEND;VALUE=DATE:20261228\r\n"
                         "TRANSP:TRANSPARENT\r\nEND:VEVENT\r\n")) && fields_equal(ic));
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:s1\r\nSUMMARY:Semanal\r\nDTSTART;TZID=" SP ":20261123T090000\r\n"
                         "DTEND;TZID=" SP ":20261123T100000\r\nRRULE:FREQ=WEEKLY;COUNT=4;BYDAY=MO\r\nEXDATE;TZID=" SP ":20261130T090000\r\n"
                         "END:VEVENT\r\n")) && fields_equal(ic));
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:u1\r\nDESCRIPTION:texto\r\nDTSTART:20261123T090000Z\r\nDTEND:20261123T100000Z\r\n"
                         "RRULE:FREQ=DAILY;BYHOUR=9,10\r\nEND:VEVENT\r\n")) && fields_equal(ic));
    return 0;
}

static int test_cal_fields_strip_body_line(void)
{
    struct dav_ical *ic = cal_ical("BEGIN:VEVENT\r\nUID:u1\r\nDESCRIPTION:texto\r\nDTSTART:20261123T090000Z\r\n"
                                   "RRULE:FREQ=DAILY;BYHOUR=9,10\r\nEND:VEVENT\r\n");
    struct SPropValue p[3] = { { .ulPropTag = PidTagBody }, { .ulPropTag = PidTagSubject }, { .ulPropTag = PidTagSensitivity } };
    struct SRow r = { .cValues = 1, .lpProps = p };
    char *v[DAV_C_COUNT];
    bool pr[DAV_C_COUNT];
    CHECK(ic);
    p[0].value.lpszW = "[s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook: FREQ=DAILY;BYHOUR=9,10]\r\ntexto";
    dav_cal_props_to_fields(root, &r, &cal_tags, ic, v, pr);
    CHECK(pr[DAV_C_DESCRIPTION] && !strcmp(v[DAV_C_DESCRIPTION], "texto") && !pr[DAV_C_SUMMARY] && !pr[DAV_C_WHEN] && !pr[DAV_C_RULE]);
    p[0].value.lpszW = "[s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook: FREQ=DAILY;BYHOUR=9,10]\r\n";	/* only the line: no description */
    dav_cal_props_to_fields(root, &r, &cal_tags, ic, v, pr);
    CHECK(pr[DAV_C_DESCRIPTION] && v[DAV_C_DESCRIPTION] == NULL);
    p[0].value.lpszW = "primeira\r\nsegunda [s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook: x]";	/* only a first line is ours */
    dav_cal_props_to_fields(root, &r, &cal_tags, ic, v, pr);
    CHECK(!strcmp(v[DAV_C_DESCRIPTION], "primeira\nsegunda [s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook: x]"));
    /* the unsupported series' rule is never rewritten from Outlook, whatever Recurring says */
    p[0].ulPropTag = cal_tags.recurring | 0;
    p[0].value.b = 0;
    dav_cal_props_to_fields(root, &r, &cal_tags, ic, v, pr);
    CHECK(!pr[DAV_C_RULE]);
    /* private flag, subject */
    p[1].value.lpszW = "Novo t\xc3\xadtulo";
    p[2].value.l = 3;
    r.cValues = 3;
    dav_cal_props_to_fields(root, &r, &cal_tags, ic, v, pr);
    CHECK(!strcmp(v[DAV_C_SUMMARY], "Novo t\xc3\xadtulo") && !strcmp(v[DAV_C_CLASS], "CONFIDENTIAL") && pr[DAV_C_CLASS]);
    return 0;
}

static int test_cal_fields_set_when_and_rule(void)
{
    struct dav_ical *ic = cal_ical(single_event);
    struct dav_icomp *m = dav_ical_master(ic);
    char *w, *out;
    CHECK(!strcmp(w = dav_cfield_get(root, ic, m, DAV_C_WHEN), "20261125T120000Z/20261125T130000Z/" SP "/time"));
    out = dav_ical_render(root, ic);
    dav_cfield_set(ic, m, DAV_C_WHEN, w);
    CHECK(!strcmp(out, dav_ical_render(root, ic)));	/* the same value: untouched */
    dav_cfield_set(ic, m, DAV_C_WHEN, "20261125T130000Z/20261125T150000Z/" SP "/time");
    out = dav_ical_render(root, ic);
    CHECK(strstr(out, "DTSTART;TZID=" SP ":20261125T100000\r\n") && strstr(out, "DTEND;TZID=" SP ":20261125T120000\r\n"));
    dav_cfield_set(ic, m, DAV_C_WHEN, "20261225/20261227//date");
    out = dav_ical_render(root, ic);
    CHECK(strstr(out, "DTSTART;VALUE=DATE:20261225\r\n") && strstr(out, "DTEND;VALUE=DATE:20261227\r\n") && strstr(out, "X-KEEP:yes\r\n"));
    CHECK(!strcmp(dav_cfield_get(root, ic, m, DAV_C_WHEN), "20261225/20261227//date"));
    ic = cal_ical("BEGIN:VEVENT\r\nUID:r\r\nDTSTART:20261125T120000Z\r\nDURATION:PT1H\r\nEND:VEVENT\r\n");
    m = dav_ical_master(ic);
    CHECK(!strcmp(dav_cfield_get(root, ic, m, DAV_C_WHEN), "20261125T120000Z/20261125T130000Z//time"));
    dav_cfield_set(ic, m, DAV_C_WHEN, "20261125T120000Z/20261125T140000Z//time");
    out = dav_ical_render(root, ic);
    CHECK(strstr(out, "DTEND:20261125T140000Z\r\n") && !strstr(out, "DURATION"));
    /* rule lines */
    dav_cfield_set(ic, m, DAV_C_RULE, "RRULE:FREQ=DAILY;COUNT=3\nEXDATE:20261126T120000Z");
    CHECK(!strcmp(dav_cfield_get(root, ic, m, DAV_C_RULE), "RRULE:FREQ=DAILY;COUNT=3\nEXDATE:20261126T120000Z"));
    dav_cfield_set(ic, m, DAV_C_RULE, NULL);
    CHECK(dav_cfield_get(root, ic, m, DAV_C_RULE) == NULL && !strstr(dav_ical_render(root, ic), "RRULE"));
    /* text, categories, class */
    dav_cfield_set(ic, m, DAV_C_SUMMARY, "a, b; c\nd");
    CHECK(strstr(dav_ical_render(root, ic), "SUMMARY:a\\, b\\; c\\nd\r\n") && !strcmp(dav_cfield_get(root, ic, m, DAV_C_SUMMARY), "a, b; c\nd"));
    dav_cfield_set(ic, m, DAV_C_CATEGORIES, "Azul,Verde");
    dav_cfield_set(ic, m, DAV_C_CLASS, "PRIVATE");
    CHECK(strstr(dav_ical_render(root, ic), "CATEGORIES:Azul,Verde\r\n") && !strcmp(dav_cfield_get(root, ic, m, DAV_C_CLASS), "PRIVATE"));
    dav_cfield_set(ic, m, DAV_C_CLASS, NULL);
    CHECK(dav_cfield_get(root, ic, m, DAV_C_CLASS) == NULL);
    /* calendar fingerprints: their own ids, contacts ones unchanged */
    CHECK(dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_SUMMARY), "x") != dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_LOCATION), "x"));
    CHECK(dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_SUMMARY), "x") != dav_fp(test_key, sizeof test_key, DAV_F_FN, "x"));
    CHECK(dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_SUMMARY), "x") != dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_SUMMARY), NULL));
    return 0;
}


/* Fix round 1 */
static int test_cal_fix_round1(void)
{
    const char *allday = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:d\r\nSUMMARY:Natal\r\nDTSTART;VALUE=DATE:20261225\r\n"
                         "DTEND;VALUE=DATE:20261226\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    struct dav_ical *ic, *lis;
    struct dav_icomp *m;
    char *v[DAV_C_COUNT], *before, *out;
    bool pr[DAV_C_COUNT];
    struct SRow *r;
    struct StringArrayW_r *kw;
    int f;

    /* C1: an all-day event, server and Outlook both in -03:00: the same DATE comes back, and Outlook moving it
       one day writes the next DATE */
    set_tz("<-03>3");
    CHECK((ic = dav_ical_parse(root, allday, strlen(allday))) && fields_equal(ic));
    CHECK(ftv(cprop(ic, cal_tags.start_whole)) == ft_utc(2026, 12, 25, 3, 0));
    r = cal_row_of(outlook_tags, sizeof outlook_tags / sizeof *outlook_tags, ic);
    dav_cal_props_to_fields(root, r, &cal_tags, ic, v, pr);
    CHECK(pr[DAV_C_WHEN] && !strcmp(v[DAV_C_WHEN], "20261225/20261226//date"));
    before = dav_ical_render(root, ic);
    m = dav_ical_master(ic);
    dav_cfield_set(ic, m, DAV_C_WHEN, v[DAV_C_WHEN]);
    CHECK(!strcmp(before, dav_ical_render(root, ic)));
    for (f = 0; f < r->cValues; f++)
        if (r->lpProps[f].ulPropTag == cal_tags.start_whole) r->lpProps[f].value.ft = *ft_new_for_test(ft_utc(2026, 12, 26, 3, 0));
        else if (r->lpProps[f].ulPropTag == cal_tags.end_whole) r->lpProps[f].value.ft = *ft_new_for_test(ft_utc(2026, 12, 27, 3, 0));
    dav_cal_props_to_fields(root, r, &cal_tags, ic, v, pr);
    CHECK(!strcmp(v[DAV_C_WHEN], "20261226/20261227//date"));
    dav_cfield_set(ic, m, DAV_C_WHEN, v[DAV_C_WHEN]);
    out = dav_ical_render(root, ic);
    CHECK(strstr(out, "DTSTART;VALUE=DATE:20261226\r\n") && strstr(out, "DTEND;VALUE=DATE:20261227\r\n"));
    set_tz(NULL);

    /* P1: a day on a DST change is 1440 minutes */
    CHECK((lis = ical_file("cal/tz_lisbon.ics")) && (m = dav_ical_master(lis)));
    dav_icomp_set(m, "DTSTART", 0, "20260329", (const char *const[]){ "VALUE=DATE", NULL });
    dav_icomp_remove(m, "DTEND", 0);
    dav_icomp_remove(m, "RRULE", 0);
    CHECK(bv(cprop(lis, cal_tags.sub_type)) == 1 && lv(cprop(lis, cal_tags.duration)) == 1440);
    CHECK(!strcmp(dav_cfield_get(root, lis, m, DAV_C_WHEN), "20260329/20260330//date"));

    /* I1: an RDATE-only object is an unsupported series, shown plain with the line, and never rewritten */
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:rd\r\nSUMMARY:Datas\r\nDTSTART;TZID=" SP ":20261123T090000\r\n"
                         "DTEND;TZID=" SP ":20261123T100000\r\nRDATE;TZID=" SP ":20261201T090000,20261208T090000\r\nEND:VEVENT\r\n")));
    CHECK(bv(cprop(ic, cal_tags.recurring)) == 0 && cprop(ic, cal_tags.recur) == NULL);
    CHECK(!strncmp(cprop(ic, PidTagBody), "[s\xc3\xa9rie n\xc3\xa3o suportada pelo Outlook: RDATE:20261201T090000", 50));
    CHECK(fields_equal(ic));
    r = cal_row_of(outlook_tags, sizeof outlook_tags / sizeof *outlook_tags, ic);
    dav_cal_props_to_fields(root, r, &cal_tags, ic, v, pr);
    CHECK(!pr[DAV_C_RULE]);
    before = dav_ical_render(root, ic);
    for (f = 0; f < DAV_C_COUNT; f++) if (pr[f]) dav_cfield_set(ic, dav_ical_master(ic), f, v[f]);
    CHECK(!strcmp(before, dav_ical_render(root, ic)));
    /* the same with a plain Outlook "not recurring" */
    r->cValues = 1;
    r->lpProps[0].ulPropTag = cal_tags.recurring;
    r->lpProps[0].value.b = 0;
    dav_cal_props_to_fields(root, r, &cal_tags, ic, v, pr);
    CHECK(!pr[DAV_C_RULE]);

    /* P2: a changed rule patches; the EXDATE line that stays keeps its folding */
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:p2\r\nDTSTART;TZID=" SP ":20261123T090000\r\nRRULE:FREQ=DAILY\r\n"
                         "EXDATE;TZID=" SP ":20261124T090000\r\n"
                         "EXDATE;TZID=" SP ":20261125T0\r\n 90000\r\nEND:VEVENT\r\n")));
    m = dav_ical_master(ic);
    dav_cfield_set(ic, m, DAV_C_RULE, "RRULE:FREQ=DAILY;COUNT=9\nEXDATE;TZID=" SP ":20261124T090000\nEXDATE;TZID=" SP ":20261126T090000");
    out = dav_ical_render(root, ic);
    CHECK(strstr(out, "RRULE:FREQ=DAILY;COUNT=9\r\nEXDATE;TZID=" SP ":20261124T090000\r\nEXDATE;TZID=" SP ":20261126T090000\r\n"));
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:p2\r\nDTSTART;TZID=" SP ":20261123T090000\r\nRRULE:FREQ=DAILY\r\n"
                         "EXDATE;TZID=" SP ":20261124T0\r\n 90000\r\nEXDATE;TZID=" SP ":20261125T090000\r\nEND:VEVENT\r\n")));
    m = dav_ical_master(ic);
    dav_cfield_set(ic, m, DAV_C_RULE, "RRULE:FREQ=DAILY;COUNT=9\nEXDATE;TZID=" SP ":20261124T090000\nEXDATE;TZID=" SP ":20261126T090000");
    CHECK(strstr(dav_ical_render(root, ic), "EXDATE;TZID=" SP ":20261124T0\r\n 90000\r\n"));	/* untouched, still folded */

    /* P3 */
    CHECK(dav_cal_goid(root, NULL) == NULL);

    /* P4: an escaped comma is one category */
    CHECK((ic = cal_ical("BEGIN:VEVENT\r\nUID:c\r\nDTSTART:20261125T120000Z\r\nCATEGORIES:A\\,B,C\r\nEND:VEVENT\r\n")));
    CHECK((kw = cprop(ic, cal_tags.keywords)) && kw->cValues == 2 && !strcmp(kw->lppszW[0], "A,B") && !strcmp(kw->lppszW[1], "C"));
    CHECK(fields_equal(ic));
    return 0;
}

static int test_cal_fix_round2(void)
{
    char *text = talloc_strdup(root, "BEGIN:VEVENT\r\nUID:ex\r\nDTSTART;TZID=" SP ":20261101T090000\r\nRRULE:FREQ=DAILY\r\n"), *out, *rule, *v[DAV_C_COUNT];
    struct dav_ical *ic;
    struct SPropValue p[3] = { { .ulPropTag = cal_tags.start_whole }, { .ulPropTag = cal_tags.end_whole }, { .ulPropTag = cal_tags.sub_type } };
    struct SRow r = { .cValues = 3, .lpProps = p };
    bool pr[DAV_C_COUNT];
    int i;
    /* 40 EXDATE lines, one each as SOGo writes them; a write that changes only the RRULE keeps every one */
    for (i = 0; i < 40; i++) text = talloc_asprintf_append(text, "EXDATE;TZID=" SP ":202611%02dT0\r\n 90000\r\n", i % 28 + 1);
    text = talloc_asprintf_append(text, "END:VEVENT\r\n");
    CHECK((ic = cal_ical(text)));
    rule = dav_cfield_get(root, ic, dav_ical_master(ic), DAV_C_RULE);
    CHECK(rule && !strncmp(rule, "RRULE:FREQ=DAILY\n", 17));
    CHECK((rule = talloc_asprintf(root, "RRULE:FREQ=DAILY;COUNT=99%s", rule + 16)));
    dav_cfield_set(ic, dav_ical_master(ic), DAV_C_RULE, rule);
    out = talloc_asprintf(root, "%s", dav_ical_render(root, ic));
    {
        char *a;
        CHECK(strstr(out, "COUNT=99") != NULL);
        for (i = 0; i < 40; i++) {
            char *l = talloc_asprintf(root, "EXDATE;TZID=" SP ":202611%02dT0\r\n 90000\r\n", i % 28 + 1);
            CHECK(strstr(out, l));
        }
        i = 0;
        for (a = out; (a = strstr(a, "EXDATE;")); a++) i++;
        CHECK(i == 40);
    }
    /* a new all-day item (no base, no zone from Outlook): the server's day, also east of UTC */
    set_tz("<+05>-5");
    p[0].value.ft = *ft_new_for_test(ft_utc(2026, 12, 24, 19, 0));	/* 2026-12-25 00:00 at +05 */
    p[1].value.ft = *ft_new_for_test(ft_utc(2026, 12, 25, 19, 0));
    p[2].value.b = 1;
    dav_cal_props_to_fields(root, &r, &cal_tags, NULL, v, pr);
    CHECK(pr[DAV_C_WHEN] && !strcmp(v[DAV_C_WHEN], "20261225/20261226//date"));
    set_tz(NULL);
    return 0;
}

/* ---- calendars through the mapistore API, against the fake in --caldav mode ---- */

#define CALS "/dav/u/Calendar/"
#define CE(n) "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:" n "\r\nSUMMARY:" n "\r\n" \
              "DTSTART:20261125T120000Z\r\nDTEND:20261125T130000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

static int cal_up(void)
{
    return backend_up_with("--caldav", CALS);
}

static int cal_put(const char *href, const char *body)
{
    struct dav_http *h = client("p");
    CHECK(dav_put(h, root, href, body, "text/calendar; charset=utf-8", NULL, false, NULL) == MAPISTORE_SUCCESS);
    talloc_free(h);
    return 0;
}

static struct dav_folder *calendar(const char *segment)
{
    void *folder = NULL;
    char *uri = talloc_asprintf(root, "dav://calendar/%s/", segment);
    return B.backend.create_context(root, &dav_conn, &ictx, uri, &folder) == MAPISTORE_SUCCESS ? folder : NULL;
}

static int test_cal_list_contexts(void)
{
    struct mapistore_contexts_list *l = NULL;
    struct dav_folder *f, *g;
    struct dav_http *h;
    enum MAPITAGS cols[] = { PidTagFolderId, PidTagDisplayName, PidTagParentFolderId, PidTagContainerClass,
                             PidTagFolderFlags, PidTagDeletedCountTotal, PidTagHierRev };
    struct mapistore_property_data *d, gd[7];
    uint64_t fid_work;
    uint32_t n;
    void *t, *c;

    CHECK(!cal_up());
    h = client("p");
    CHECK(dav_mkcol_book(h, DAV_KIND_CALENDAR, CALS "work/", "Trabalho") == MAPISTORE_SUCCESS);
    /* personal is Outlook's Calendar and, for its VTODOs, its Tasks; the other calendars are not entries */
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_SUCCESS);
    CHECK(l && !strcmp(l->url, "dav://calendar/personal/") && l->role == MAPISTORE_CALENDAR_ROLE
          && l->main_folder && !strcmp(l->name, "Personal"));
    CHECK(l->next && !l->next->next && !strcmp(l->next->url, "dav://tasks/personal/") && l->next->role == MAPISTORE_TASKS_ROLE
          && l->next->main_folder && !strcmp(l->next->name, "Personal"));
    /* the other calendar: a subfolder of personal */
    CHECK((f = calendar("personal")) != NULL);
    CHECK(B.folder.open_table(f, root, MAPISTORE_FOLDER_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.table.set_columns(t, 7, cols) == MAPISTORE_SUCCESS);
    CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, 0, &d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == 0 && d[1].error == 0 && !strcmp(d[1].data, "Trabalho") && d[2].error == 0
          && *(uint64_t *)d[2].data == f->fid && d[3].error == 0 && !strcmp(d[3].data, "IPF.Appointment"));
    CHECK(!d[4].error && !d[5].error && !d[6].error);
    fid_work = *(uint64_t *)d[0].data;
    CHECK(B.folder.open_folder(f, root, fid_work, &c) == MAPISTORE_SUCCESS && ((struct dav_folder *)c)->parent_fid == f->fid);
    /* opened by ID on its own: personal calendar is still its parent */
    CHECK((g = calendar("work")) != NULL && g->fid == fid_work);
    CHECK(B.properties.get_properties(g, root, 7, cols, gd) == MAPISTORE_SUCCESS && gd[2].error == 0
          && *(uint64_t *)gd[2].data == f->fid && !strcmp(gd[3].data, "IPF.Appointment"));
    CHECK(!gd[4].error && *(uint32_t *)gd[4].data == (FolderFlags_IPM | FolderFlags_Normal) && !gd[5].error && !gd[6].error);
    /* dav_calendar_url unset: nothing of the calendar side */
    test_settings.cal_template = NULL;
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_SUCCESS && l == NULL);
    CHECK(calendar("personal") == NULL);
    talloc_free(h);
    backend_down();
    return 0;
}

static int test_cal_contents_rows(void)
{
    struct dav_folder *f;
    struct SPropTagArray *avail;
    struct mapistore_property_data *d;
    enum MAPITAGS cols[5];
    uint64_t mid_e, mid_s, cn;
    uint32_t n, i, seen = 0;
    void *t;
    size_t len;
    char *ev = slurp("cal/sogo_event.ics", &len), *se = slurp("cal/overrides.ics", &len);

    CHECK(!cal_up() && ev && se);
    if (cal_put(CALS "personal/cr-event.ics", ev) || cal_put(CALS "personal/cr-series.ics", se)) return 1;
    CHECK((f = calendar("personal")) != NULL);
    if (row_of(f, "Reuniao de planejamento", &mid_e, &cn, &n) || row_of(f, "Serie semanal", &mid_s, &cn, NULL)) return 1;
    CHECK(n == 2 && mid_e && mid_s && mid_e != mid_s);
    cols[0] = PidTagMessageClass; cols[1] = PidTagMid; cols[2] = f->ctx->cal_tags.start_whole;
    cols[3] = f->ctx->cal_tags.end_whole; cols[4] = f->ctx->cal_tags.recurring;
    CHECK(B.folder.open_table(f, root, MAPISTORE_MESSAGE_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS && n == 2);
    CHECK(B.table.set_columns(t, 5, cols) == MAPISTORE_SUCCESS);
    for (i = 0; i < n; i++) {
        CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, i, &d) == MAPISTORE_SUCCESS);
        CHECK(!d[0].error && !strcmp(d[0].data, "IPM.Appointment") && !d[2].error && !d[3].error && !d[4].error);
        if (*(uint64_t *)d[1].data == mid_e) {
            /* 09:00-10:00 America/Sao_Paulo */
            CHECK(ftv(d[2].data) == ft_utc(2026, 11, 25, 12, 0) && ftv(d[3].data) == ft_utc(2026, 11, 25, 13, 0));
            CHECK(!*(uint8_t *)d[4].data);
            seen |= 1;
        } else {
            CHECK(*(uint8_t *)d[4].data && ftv(d[2].data) == ft_utc(2026, 11, 26, 12, 0));
            seen |= 2;
        }
    }
    CHECK(seen == 3);
    /* what ICS sends of an appointment */
    {
        void *msg;
        bool start = false, recur = false;
        CHECK(B.folder.open_message(f, root, mid_s, false, &msg) == MAPISTORE_SUCCESS);
        CHECK(B.properties.get_available_properties(msg, root, &avail) == MAPISTORE_SUCCESS);
        for (i = 0; i < avail->cValues; i++) {
            start |= avail->aulPropTag[i] == f->ctx->cal_tags.start_whole;
            recur |= avail->aulPropTag[i] == f->ctx->cal_tags.recur;
        }
        CHECK(start && recur);
    }
    backend_down();
    return 0;
}

static int test_cal_ics_incremental(void)
{
    struct dav_folder *f;
    struct UI8Array_r *ids;
    uint64_t mid_a, mid_b, cn_a, cn_b, mid, cn, dcn0, dcn1;
    uint32_t n;

    CHECK(!cal_up());
    if (cal_put(CALS "personal/ia.ics", CE("ia")) || cal_put(CALS "personal/ib.ics", CE("ib"))) return 1;
    CHECK((f = calendar("personal")) != NULL);
    if (row_of(f, "ia", &mid_a, &cn_a, NULL) || row_of(f, "ib", &mid_b, &cn_b, NULL)) return 1;
    CHECK(mid_a && mid_b && cn_a && cn_b);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn0) == MAPISTORE_SUCCESS);
    CHECK(!has_id(ids, mid_a) && !has_id(ids, mid_b));
    /* webmail edits one: a new change number for that MID only */
    CHECK(!ctl("edit?path=" CALS "personal/ia.ics"));
    if (row_of(f, "ia", &mid, &cn, NULL)) return 1;
    CHECK(mid == mid_a && cn != cn_a);
    if (row_of(f, "ib", &mid, &cn, NULL)) return 1;
    CHECK(mid == mid_b && cn == cn_b);
    /* and deletes the other */
    CHECK(!ctl("delete?path=" CALS "personal/ib.ics"));
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn1) == MAPISTORE_SUCCESS);
    CHECK(has_id(ids, mid_b) && !has_id(ids, mid_a) && dcn1 != dcn0);
    if (row_of(f, "ia", &mid, &cn, &n)) return 1;
    CHECK(n == 1);
    backend_down();
    return 0;
}

static int test_cal_poll_reports(void)
{
    struct mapistore_connection_info *s1 = talloc_zero(root, struct mapistore_connection_info);
    struct mapistore_connection_info *s2 = talloc_zero(root, struct mapistore_connection_info);
    struct dav_http *h;

    CHECK(!cal_up());
    s1->username = talloc_strdup(s1, "u");
    s2->username = talloc_strdup(s2, "u");
    if (cal_put(CALS "personal/pa.ics", CE("pa"))) return 1;
    if (poll_has(s1, 0, NULL, 0) || poll_has(s2, 0, NULL, 0)) return 1;
    /* webmail edits an event and creates a calendar */
    CHECK(!ctl("edit?path=" CALS "personal/pa.ics"));
    h = client("p");
    CHECK(dav_mkcol_book(h, DAV_KIND_CALENDAR, CALS "work/", "Trabalho") == MAPISTORE_SUCCESS);
    /* calendar and tasks read the same collections (SOGo keeps both in a calendar): each change is the two kinds' */
    if (poll_has(s1, 4, "dav://calendar/personal/", MAPISTORE_CHANGE_CONTENTS) ||
        poll_has(s2, 4, "dav://tasks/personal/", MAPISTORE_CHANGE_FOLDER_ADDED) || poll_has(s1, 0, NULL, 0)) return 1;
    CHECK(dav_put(h, root, CALS "work/w.ics", CE("w"), "text/calendar", NULL, false, NULL) == MAPISTORE_SUCCESS);
    if (poll_has(s1, 2, "dav://calendar/work/", MAPISTORE_CHANGE_CONTENTS)) return 1;
    CHECK(dav_delete_book(h, CALS "work/") == MAPISTORE_SUCCESS);
    if (poll_has(s1, 2, "dav://calendar/personal/", MAPISTORE_CHANGE_FOLDER_DELETED)) return 1;
    /* the address books cannot be listed (dav_url names no home): the calendars are still polled */
    test_settings.url_template = talloc_asprintf(root, "%.*s/dav/%%u/Nothing/", (int)(strstr(fake_base, "/dav/") - fake_base), fake_base);
    CHECK(!ctl("edit?path=" CALS "personal/pa.ics"));
    if (poll_has(s1, 2, "dav://calendar/personal/", MAPISTORE_CHANGE_CONTENTS)) return 1;
    talloc_free(h);
    talloc_free(s1);
    talloc_free(s2);
    backend_down();
    return 0;
}

#define FP_SERIES "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:fps\r\nSUMMARY:Serie fp\r\n" \
    "DTSTART:20261126T120000Z\r\nRRULE:FREQ=WEEKLY;COUNT=5\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:fps\r\n" \
    "RECURRENCE-ID:20261203T120000Z\r\nSUMMARY:Ocorrencia fp\r\nDTSTART:20261203T130000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

static int test_cal_fp_rows_written(void)
{
    struct dav_folder *f;
    struct UI8Array_r *ids;
    uint64_t fp[DAV_F_COUNT], mid, cn, dcn;
    char *etag, *norm = CALS "personal/fps.ics", *ovr = CALS "personal/fps.ics#20261203T120000Z";
    void *msg;

    CHECK(!cal_up());
    if (cal_put(norm, FP_SERIES)) return 1;
    CHECK((f = calendar("personal")) != NULL);
    if (row_of(f, "Serie fp", &mid, &cn, NULL)) return 1;
    CHECK(mid && B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", norm, fp, &etag) == MAPISTORE_SUCCESS && !strcmp(etag, dav_item_by_mid(f->ctx, mid)->etag));
    CHECK(fp[DAV_C_SUMMARY] == dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_SUMMARY), "Serie fp"));
    CHECK(fp[DAV_C_LOCATION] == dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_LOCATION), NULL));
    CHECK(fp[DAV_C_RULE] == dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_RULE), "RRULE:FREQ=WEEKLY;COUNT=5"));
    /* one row per override, by its RECURRENCE-ID in UTC */
    CHECK(dav_fp_get(f->ctx->fp, root, "u", ovr, fp, &etag) == MAPISTORE_SUCCESS && fp[0]
          && fp[0] != dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_COUNT), NULL));
    /* while the event lives, its override row is neither gone nor dropped */
    {
        char **gone;
        size_t ngone, i;
        CHECK(dav_fp_prune(f->ctx->fp, "u", CALS "personal", &norm, 1, root, &gone, &ngone) == MAPISTORE_SUCCESS);
        for (i = 0; i < ngone; i++) CHECK(!strchr(gone[i], '#'));
        CHECK(dav_fp_get(f->ctx->fp, root, "u", ovr, fp, &etag) == MAPISTORE_SUCCESS);
    }
    /* the event goes: the override's row with it, and the event is reported deleted */
    CHECK(!ctl("delete?path=" CALS "personal/fps.ics"));
    CHECK((f = calendar("personal")) != NULL);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && has_id(ids, mid));
    CHECK(dav_fp_get(f->ctx->fp, root, "u", ovr, fp, &etag) == MAPISTORE_ERR_NOT_FOUND);
    backend_down();
    return 0;
}

/* SOGo down: no calendar entry and no empty calendar, an error. */
static int test_cal_sogo_down_keeps(void)
{
    struct mapistore_contexts_list *l = NULL;
    struct dav_folder *f;
    void *t;
    uint32_t n;

    CHECK(!cal_up());
    CHECK(!ctl("fail?code=503"));
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_ERR_CONN_REFUSED && l == NULL);
    CHECK(!ctl("fail?code=0"));
    dav_cred_forget("u");
    CHECK(dav_cred_set("u", "changed") == MAPISTORE_SUCCESS);
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_ERR_CONN_REFUSED && l == NULL);
    dav_cred_forget("u");
    CHECK(dav_cred_set("u", "p") == MAPISTORE_SUCCESS);
    CHECK((f = calendar("personal")) != NULL);
    fake_stop();
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_ERR_CONN_REFUSED && l == NULL);
    CHECK(B.folder.open_table(f, root, MAPISTORE_MESSAGE_TABLE, 1, &t, &n) == MAPISTORE_ERR_CONN_REFUSED);
    backend_down();
    return 0;
}

/* A bad dav_calendar_url leaves the contacts listed; a Calendar folder already bound stays listed too. */
static int test_cal_bad_url_keeps_contacts(void)
{
    struct mapistore_contexts_list *l = NULL, *e;
    struct dav_folder *f;
    uint64_t fid;
    bool soft;
    int seen;

    CHECK(!backend_up());
    test_settings.cal_template = talloc_asprintf(root, "%.*s/dav/%%u/Nope/", (int)(strstr(fake_base, "/dav/") - fake_base), fake_base);
    if (fi_get_fmid(&ictx, "u", "dav://calendar/personal/", false, &fid, &soft) == MAPISTORE_SUCCESS) fi_del_fmid(&ictx, "u", fid, 0);
    if (fi_get_fmid(&ictx, "u", "dav://tasks/personal/", false, &fid, &soft) == MAPISTORE_SUCCESS) fi_del_fmid(&ictx, "u", fid, 0);
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_SUCCESS);
    CHECK(l && !l->next && !strcmp(l->url, "dav://contacts/personal/") && l->role == MAPISTORE_CONTACTS_ROLE);
    /* once the Calendar folder is bound to the personal calendar, it stays an entry */
    CHECK((f = calendar("personal")) != NULL);
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_SUCCESS);
    for (seen = 0, e = l; e; e = e->next) {
        if (!strcmp(e->url, "dav://contacts/personal/")) seen |= 1;
        if (!strcmp(e->url, "dav://calendar/personal/") && e->role == MAPISTORE_CALENDAR_ROLE && e->main_folder) seen |= 2;
    }
    CHECK(seen == 3);
    /* the contacts down: an error, as before */
    CHECK(!ctl("fail?code=503"));
    CHECK(B.backend.list_contexts("u", &ictx, root, &l) == MAPISTORE_ERR_CONN_REFUSED && l == NULL);
    CHECK(!ctl("fail?code=0"));
    backend_down();
    return 0;
}

/* An invite's ATTENDEE lines are its recipients; an event without any has none. */
static int test_cal_attendees_recipients(void)
{
    struct dav_folder *f;
    struct mapistore_message *msg;
    uint64_t mid, cn;
    void *m;
    size_t len;
    char *inv = slurp("cal/invite_12_attendees.ics", &len);

    CHECK(!cal_up() && inv);
    if (cal_put(CALS "personal/rc-invite.ics", inv) || cal_put(CALS "personal/rc-plain.ics", CE("rc-plain"))) return 1;
    CHECK((f = calendar("personal")) != NULL);
    if (row_of(f, "Revisao trimestral", &mid, &cn, NULL)) return 1;
    CHECK(mid && B.folder.open_message(f, root, mid, false, &m) == MAPISTORE_SUCCESS);
    CHECK(B.message.get_message_data(m, root, &msg) == MAPISTORE_SUCCESS);
    CHECK(msg->recipients_count == 12 && msg->columns->cValues == 7 && msg->columns->aulPropTag[0] == PidTagDisplayName);
    /* each attendee's answer, for Outlook's tracking: the fixture's NEEDS-ACTION is none */
    CHECK(msg->columns->aulPropTag[6] == PidTagRecipientTrackStatus && *(uint32_t *)msg->recipients[0].data[6] == 0);
    CHECK(*(uint32_t *)msg->recipients[1].data[6] == 3);	/* ACCEPTED */
    CHECK(!strcmp(msg->recipients[0].data[0], "Pessoa Numero 00") && !strcmp(msg->recipients[0].data[3], "pessoa00@example.invalid"));
    CHECK(!strcmp(msg->recipients[0].data[2], "SMTP") && msg->recipients[0].data[5] && msg->recipients[0].type == MAPI_TO);
    CHECK(!strcmp(msg->recipients[11].data[3], "pessoa11@example.invalid"));
    {   /* the organizer is the sender, not a recipient */
        enum MAPITAGS t[] = { PidTagSentRepresentingEmailAddress };
        struct mapistore_property_data d[1];
        size_t i;
        CHECK(B.properties.get_properties(m, root, 1, t, d) == MAPISTORE_SUCCESS && !d[0].error && !strcmp(d[0].data, "ana@example.invalid"));
        for (i = 0; i < msg->recipients_count; i++) CHECK(strcmp(msg->recipients[i].data[3], "ana@example.invalid"));
    }
    if (row_of(f, "rc-plain", &mid, &cn, NULL)) return 1;
    CHECK(mid && B.folder.open_message(f, root, mid, false, &m) == MAPISTORE_SUCCESS);
    CHECK(B.message.get_message_data(m, root, &msg) == MAPISTORE_SUCCESS && msg->recipients_count == 0 && msg->recipients == NULL);
    backend_down();
    return 0;
}

/* Opens the series of cal/exceptions.ics (one moved occurrence, one retitled, one stale override). */
static int open_exceptions_series(struct dav_folder **fp, uint64_t *mid, void **msg)
{
    size_t len;
    char *ics = slurp("cal/exceptions.ics", &len);
    uint64_t cn;

    CHECK(!cal_up() && ics);
    if (cal_put(CALS "personal/exc.ics", ics) || cal_put(CALS "personal/exc-single.ics", CE("exc-single"))) return 1;
    CHECK((*fp = calendar("personal")) != NULL);
    if (row_of(*fp, "Serie excecoes", mid, &cn, NULL)) return 1;
    CHECK(*mid && B.folder.open_message(*fp, root, *mid, false, msg) == MAPISTORE_SUCCESS);
    return 0;
}

/* Each exception is a hidden attachment, in the order of the pattern's ExceptionInfo (Outlook pairs them);
   the stale override is in neither. Columns: what emsmdb asks of an attachment row in a FastTransfer export. */
/* SOGo's getlastmodified carries a numeric offset; an RFC 9110 server writes GMT. */
static int test_http_date(void)
{
	CHECK(dav_http_date("Fri, 04 Dec 2026 17:30:56 -0300") == dav_http_date("Fri, 04 Dec 2026 20:30:56 GMT"));
	CHECK(dav_http_date("Fri, 04 Dec 2026 20:30:56 GMT") == 1796416256);
	CHECK(dav_http_date("Fri, 04 Dec 2026 23:30:56 +0300") == 1796416256);
	CHECK(dav_http_date("yesterday") == 0 && dav_http_date(NULL) == 0 && dav_http_date("Fri, 04 Dec 2026 20:30:56 EST") == 0);
	return 0;
}

static int test_cal_exception_attachments(void)
{
    enum MAPITAGS cols[] = { PidTagAttachMethod, PidTagAttachTag, PidTagAttachSize, PidTagAttachEncoding, PidTagAttachFlags,
                             PidTagAttachmentFlags, PidTagAttachmentHidden, PidTagAttachmentLinkId, PidTagAttachExtension,
                             PidTagAttachFilename, PidTagAttachLongFilename, PidTagAttachContentId, PidTagAttachMimeTag,
                             PidTagDisplayName, PidTagCreationTime, PidTagLastModificationTime, PidTagAttachDataBinary,
                             PidTagAttachmentContactPhoto, PidTagRenderingPosition, PidTagRecordKey, PidTagExceptionStartTime,
                             PidTagExceptionEndTime, PidTagExceptionReplaceTime, PidTagAttachNumber };
    const size_t ncols = sizeof cols / sizeof cols[0];
    struct { int64_t start, end, replace; const char *name; } want[2] = {
        /* moved: 09:00 -> 14:00 local (São Paulo, -03) */
        { ft_utc(2026, 12, 3, 14, 0), ft_utc(2026, 12, 3, 15, 0), ft_utc(2026, 12, 3, 9, 0), "Serie excecoes" },
        /* retitled */
        { ft_utc(2026, 12, 10, 9, 0), ft_utc(2026, 12, 10, 10, 0), ft_utc(2026, 12, 10, 9, 0), "Titulo novo" },
    };
    struct mapistore_property_data *d, od[sizeof cols / sizeof cols[0]];
    struct AppointmentRecurrencePattern *arp;
    struct SPropTagArray *avail;
    struct dav_folder *f;
    uint64_t mid, cn;
    uint32_t n, i, k;
    void *msg, *t, *att;
    bool start = false;

    if (open_exceptions_series(&f, &mid, &msg)) return 1;
    CHECK(B.message.get_attachment_table(msg, root, &t, &n) == MAPISTORE_SUCCESS && n == 2);
    CHECK(B.table.set_columns(t, ncols, cols) == MAPISTORE_SUCCESS);
    CHECK(dav_recur_to_mapi(root, ((struct dav_message *)msg)->ical, &arp) == MAPISTORE_SUCCESS && arp->ExceptionCount == 2);
    for (i = 0; i < 2; i++) {
        CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, i, &d) == MAPISTORE_SUCCESS);
        CHECK(B.message.open_attachment(msg, root, i, &att) == MAPISTORE_SUCCESS);
        CHECK(B.properties.get_properties(att, root, ncols, cols, od) == MAPISTORE_SUCCESS);
        for (k = 0; k < 2; k++, d = od) {
            CHECK(!d[0].error && lv(d[0].data) == 5);                       /* afEmbeddedMessage */
            CHECK(!d[5].error && lv(d[5].data) == 2);                       /* afException */
            CHECK(!d[6].error && bv(d[6].data) == 1);                       /* hidden */
            CHECK(!d[13].error && !strcmp(d[13].data, want[i].name));
            CHECK(!d[18].error && lv(d[18].data) == (long)0xFFFFFFFF);
            CHECK(ftv(d[20].data) == want[i].start && ftv(d[21].data) == want[i].end);   /* local */
            CHECK(ftv(d[22].data) == want[i].replace);                                   /* local wall clock, as Outlook writes it (lab capture) */
            CHECK(!d[23].error && lv(d[23].data) == (long)i);
            CHECK(d[16].error == MAPISTORE_ERR_NOT_FOUND && d[17].error == MAPISTORE_ERR_NOT_FOUND && d[10].error == MAPISTORE_ERR_NOT_FOUND);
        }
        /* the pattern's ExceptionInfo at the same index is this occurrence */
        CHECK((int64_t)arp->ExceptionInfo[i].StartDateTime * 600000000LL == want[i].start);
    }
    CHECK(B.message.open_attachment(msg, root, 2, &att) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(B.message.open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
    CHECK(B.properties.get_available_properties(att, root, &avail) == MAPISTORE_SUCCESS);
    for (i = 0; i < avail->cValues; i++) start |= avail->aulPropTag[i] == PidTagExceptionStartTime;
    CHECK(start);
    /* Outlook deletes a series' exceptions before saving its new pattern, which is what drops their overrides */
    CHECK(B.message.delete_attachment(msg, 1) == MAPISTORE_SUCCESS);
    CHECK(B.message.delete_attachment(msg, 2) == MAPISTORE_ERR_NOT_FOUND);
    /* a single event has none */
    if (row_of(f, "exc-single", &mid, &cn, NULL)) return 1;
    CHECK(mid && B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.message.get_attachment_table(msg, root, &t, &n) == MAPISTORE_SUCCESS && n == 0);
    CHECK(B.message.open_attachment(msg, root, 0, &att) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(B.message.delete_attachment(msg, 0) == MAPISTORE_ERR_NOT_FOUND);
    backend_down();
    return 0;
}

/* An exception's embedded message: the override's properties, of the exception class; no series, no attachments. */
static int test_cal_embedded_message_props(void)
{
    struct dav_folder *f;
    struct mapistore_message *mm;
    struct mapistore_property_data d[10];
    struct SPropTagArray *avail;
    enum MAPITAGS cols[10];
    uint64_t mid, emid;
    uint32_t n, i;
    void *msg, *att, *emb, *t;
    bool start = false, recur = false;

    if (open_exceptions_series(&f, &mid, &msg)) return 1;
    cols[0] = PidTagMessageClass; cols[1] = PidTagSubject; cols[2] = f->ctx->cal_tags.start_whole;
    cols[3] = f->ctx->cal_tags.end_whole; cols[4] = f->ctx->cal_tags.recurring; cols[5] = f->ctx->cal_tags.recur;
    cols[6] = f->ctx->cal_tags.exception_replace_time; cols[7] = f->ctx->cal_tags.location; cols[8] = PidTagMid;
    cols[9] = PidTagChangeKey;
    /* the moved one */
    CHECK(B.message.open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
    CHECK(B.message.open_embedded_message(att, root, &emb, &emid, &mm) == MAPISTORE_SUCCESS);
    CHECK(emid == mid && mm && !strcmp(mm->normalized_subject, "Serie excecoes") && mm->recipients_count == 0);
    CHECK(B.properties.get_properties(emb, root, 10, cols, d) == MAPISTORE_SUCCESS);
    CHECK(!d[0].error && !strcmp(d[0].data, "IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}"));
    CHECK(!d[1].error && !strcmp(d[1].data, "Serie excecoes"));
    CHECK(ftv(d[2].data) == ft_utc(2026, 12, 3, 17, 0) && ftv(d[3].data) == ft_utc(2026, 12, 3, 18, 0));
    CHECK(!d[4].error && bv(d[4].data) == 0 && d[5].error == MAPISTORE_ERR_NOT_FOUND);
    CHECK(ftv(d[6].data) == ft_utc(2026, 12, 3, 12, 0) && !d[7].error && !strcmp(d[7].data, "Sala 1"));
    CHECK(d[8].error == MAPISTORE_ERR_NOT_FOUND && d[9].error == MAPISTORE_ERR_NOT_FOUND);
    /* [MS-OXOCAL] 2.2.1.27: the exception's GOID carries its original date (YH YL M D), the clean one does not */
    {
        enum MAPITAGS gt[2] = { f->ctx->cal_tags.global_object_id, f->ctx->cal_tags.clean_global_object_id };
        struct mapistore_property_data gd[2];
        const struct Binary_r *g, *c;
        CHECK(B.properties.get_properties(emb, root, 2, gt, gd) == MAPISTORE_SUCCESS && !gd[0].error && !gd[1].error);
        g = gd[0].data; c = gd[1].data;
        static const uint8_t date[4] = { 0x07, 0xEA, 12, 3 }, zero[4] = { 0 };
        CHECK(g->cb == c->cb && g->cb > 20 && memcmp(g->lpb + 16, date, 4) == 0 && memcmp(c->lpb + 16, zero, 4) == 0);
        CHECK(memcmp(g->lpb, c->lpb, 16) == 0 && memcmp(g->lpb + 20, c->lpb + 20, g->cb - 20) == 0);
        CHECK(B.properties.get_properties(msg, root, 1, gt, gd) == MAPISTORE_SUCCESS && !gd[0].error);
        CHECK(memcmp(((struct Binary_r *)gd[0].data)->lpb + 16, "\0\0\0\0", 4) == 0);   /* the series has no instance date */
    }
    /* what an ICS export asks of it */
    CHECK(B.properties.get_available_properties(emb, root, &avail) == MAPISTORE_SUCCESS);
    for (i = 0; i < avail->cValues; i++) {
        start |= avail->aulPropTag[i] == f->ctx->cal_tags.start_whole;
        recur |= avail->aulPropTag[i] == f->ctx->cal_tags.recur;
    }
    CHECK(start && !recur);
    CHECK(B.message.get_attachment_table(emb, root, &t, &n) == MAPISTORE_SUCCESS && n == 0);
    /* the retitled one */
    CHECK(B.message.open_attachment(msg, root, 1, &att) == MAPISTORE_SUCCESS);
    CHECK(B.message.open_embedded_message(att, root, &emb, &emid, &mm) == MAPISTORE_SUCCESS);
    CHECK(B.properties.get_properties(emb, root, 10, cols, d) == MAPISTORE_SUCCESS);
    CHECK(!strcmp(d[1].data, "Titulo novo") && ftv(d[2].data) == ft_utc(2026, 12, 10, 12, 0));
    /* the series itself replaces nothing */
    CHECK(B.properties.get_properties(msg, root, 10, cols, d) == MAPISTORE_SUCCESS);
    CHECK(!strcmp(d[0].data, "IPM.Appointment") && d[6].error == MAPISTORE_ERR_NOT_FOUND && !d[5].error);
    backend_down();
    return 0;
}

/* ---- appointments: write ---- */

#define WCAL CALS "personal/"

static char *unfold(char *body)
{
    char *o, *i;
    for (o = i = body; i && *i; ) {
        if (!strncmp(i, "\r\n ", 3)) i += 3;
        else *o++ = *i++;
    }
    if (o) *o = '\0';
    return body;
}

/* Outlook's attendees of the user's own meeting become ATTENDEE lines, the user the ORGANIZER; an answer SOGo
   recorded stays; someone else's meeting is not Outlook's to change. */
static int test_cal_set_attendees(void)
{
    struct dav_ical *ic = cal_ical("BEGIN:VEVENT\r\nUID:o1\r\nSUMMARY:Minha\r\nDTSTART:20261215T140000Z\r\nEND:VEVENT\r\n");
    struct dav_ical *other = cal_ical("BEGIN:VEVENT\r\nUID:o2\r\nORGANIZER:mailto:bruno@example.test\r\nATTENDEE:mailto:renan@example.test\r\nEND:VEVENT\r\n");
    struct dav_cal_attendee a[3] = {
        { "Renan", "renan.alias@example.test", MAPI_TO, 0 },	/* Outlook lists the organizer too */
        { "Ana, RH", "ana@example.invalid", MAPI_TO, 0 },
        { "Bruno", "bruno@example.test", MAPI_CC, 0 },
    }, *got;
    struct dav_icomp *m;
    char *body;
    size_t n;
    CHECK(ic && other && !dav_cal_set_attendees(root, other, a, 3, "renan@example.test", NULL, me));
    CHECK(dav_cal_set_attendees(root, ic, a, 3, "renan@example.test", "Renan", me));
    body = unfold(dav_ical_render(root, ic));
    CHECK(strstr(body, "ORGANIZER;CN=Renan:mailto:renan@example.test\r\n") && !strstr(body, "renan.alias"));
    CHECK(strstr(body, "ATTENDEE;CN=\"Ana, RH\";ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:ana@example.invalid\r\n"));
    CHECK(strstr(body, "ATTENDEE;CN=Bruno;ROLE=OPT-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bruno@example.test\r\n"));
    CHECK(lv(cprop(ic, cal_tags.response_status)) == 1);	/* organized */
    /* SOGo recorded Ana's answer; Outlook drops Bruno and sends again: Ana keeps it, Bruno goes */
    m = dav_ical_master(ic);
    dav_icomp_set(m, "ATTENDEE", 0, "mailto:ana@example.invalid", (const char *[]) { "CN=Ana", "PARTSTAT=ACCEPTED", NULL });
    CHECK(dav_cal_set_attendees(root, ic, a, 2, "renan@example.test", NULL, me));
    CHECK((got = dav_cal_attendees(root, ic, &n)) && n == 1 && !strcmp(got[0].email, "ana@example.invalid") && got[0].track == 3);
    CHECK(!strcmp(got[0].name, "Ana, RH") && got[0].type == MAPI_TO);
    /* no one left: an appointment again */
    CHECK(dav_cal_set_attendees(root, ic, a, 1, "renan@example.test", NULL, me));
    body = unfold(dav_ical_render(root, ic));
    CHECK(!strstr(body, "ATTENDEE") && !strstr(body, "ORGANIZER") && lv(cprop(ic, cal_tags.response_status)) == 0);
    return 0;
}

/* The stored event, unfolded. */
static char *cal_stored(const char *name)
{
    struct dav_http *h = client("p");
    char *body = NULL, *etag;
    if (dav_get(h, root, talloc_asprintf(root, WCAL "%s", name), &body, &etag) != MAPISTORE_SUCCESS) body = NULL;
    talloc_free(h);
    return unfold(body);
}

/* Name of the one event of the calendar whose body has needle (NULL if none); *n: the calendar's events. */
static char *cal_stored_with(const char *needle, size_t *count)
{
    struct dav_http *h = client("p");
    struct dav_change *ch;
    char *tok, *body, *etag, *found = NULL;
    size_t n, i;
    bool full;
    if (dav_sync(h, root, WCAL, NULL, &ch, &n, &tok, &full) != MAPISTORE_SUCCESS) n = 0;
    if (count) *count = 0;
    for (i = 0; i < n; i++) {
        if (!ch[i].etag) continue;
        if (count) (*count)++;
        if (dav_get(h, root, ch[i].href, &body, &etag) == MAPISTORE_SUCCESS && strstr(body, needle)) {
            found = talloc_strdup(root, strrchr(ch[i].href, '/') + 1);
        }
    }
    talloc_free(h);
    return found;
}

static char *cal_text(const char *vevents)
{
    return talloc_asprintf(root, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:" SP "\r\n"
                           "BEGIN:STANDARD\r\nTZOFFSETFROM:-0300\r\nTZOFFSETTO:-0300\r\nDTSTART:19700101T000000\r\n"
                           "END:STANDARD\r\nEND:VTIMEZONE\r\n%sEND:VCALENDAR\r\n", vevents);
}

static void row_put(struct SRow *row, uint32_t tag, const void *value)
{
    uint32_t i;
    for (i = 0; i < row->cValues && row->lpProps[i].ulPropTag != tag; i++);
    if (i == row->cValues) {
        row->lpProps = talloc_realloc(row, row->lpProps, struct SPropValue, row->cValues + 1);
        i = row->cValues++;
    }
    set_SPropValue_proptag(&row->lpProps[i], tag, value);
}

/* What Outlook holds of appointment mid (what it uploads back in cached mode). */
static struct SRow *outlook_has(struct dav_folder *f, uint64_t mid)
{
    const struct dav_cal_tags *t = &f->ctx->cal_tags;
    enum MAPITAGS tags[] = { PidTagMessageClass, PidTagSubject, PidTagBody, PidTagSensitivity, t->location, t->start_whole,
                             t->end_whole, t->sub_type, t->recur, t->recurring, t->tz_start_display, t->tz_end_display,
                             t->tz_recur, t->busy_status, t->reminder_set, t->reminder_delta, t->reminder_signal_time,
                             t->keywords, t->global_object_id };
    struct mapistore_property_data d[sizeof tags / sizeof tags[0]];
    struct SRow *row = talloc_zero(root, struct SRow);
    size_t i;
    void *msg;
    if (B.folder.open_message(f, root, mid, false, &msg) != MAPISTORE_SUCCESS ||
        B.properties.get_properties(msg, root, sizeof tags / sizeof tags[0], tags, d) != MAPISTORE_SUCCESS) return NULL;
    static uint8_t counter;
    struct Binary_r *ck = talloc_zero(root, struct Binary_r), *pcl = pcl_of(msg), *both;
    for (i = 0; i < sizeof tags / sizeof tags[0]; i++) if (!d[i].error) row_put(row, tags[i], d[i].data);
    /* its upload names the version it was given (ICS: its change key and PCL) */
    if (!ck || !pcl || !(ck->lpb = talloc_zero_array(ck, uint8_t, 22)) || !(both = talloc_zero(root, struct Binary_r)) ||
        !(both->lpb = talloc_array(both, uint8_t, pcl->cb + 23))) return NULL;
    ck->cb = 22;
    memset(ck->lpb, 0xAB, 16);
    ck->lpb[21] = ++counter;
    memcpy(both->lpb, pcl->lpb, pcl->cb);
    both->lpb[pcl->cb] = 22;
    memcpy(both->lpb + pcl->cb + 1, ck->lpb, 22);
    both->cb = pcl->cb + 23;
    row_put(row, PidTagChangeKey, ck);
    row_put(row, PidTagPredecessorChangeList, both);
    return row;
}

static struct FILETIME *ft_at(int64_t v) { return ft_new_for_test(v); }

static uint64_t cal_mid(struct dav_folder *f, const char *subject)
{
    uint64_t mid, cn;
    return row_of(f, subject, &mid, &cn, NULL) ? 0 : mid;
}

static int test_cal_save_new_put(void)
{
    struct dav_folder *f;
    struct dav_ical *zic = cal_ical(single_event);
    const struct dav_cal_tags *t;
    struct Binary_r *def = cprop(zic, cal_tags.tz_start_display), *goid = dav_cal_goid(root, "uid-do-outlook-1"), *blob;
    struct AppointmentRecurrencePattern *arp;
    uint32_t ten = 10, busy = 2, n;
    uint8_t yes = 1, no = 0;
    uint64_t mid, cn, fp[DAV_F_COUNT];
    char *name, *body, *etag;
    void *msg;

    CHECK(!cal_up() && def && goid);
    CHECK((f = calendar("personal")) != NULL);
    t = &f->ctx->cal_tags;
    CHECK(B.folder.create_message(f, root, 0x99990001, 1, &msg) == MAPISTORE_ERR_DENIED);	/* FAI */
    CHECK(B.folder.create_message(f, root, 0x99990001, 0, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(10, PidTagMessageClass, "IPM.Appointment", PidTagSubject, "Nova reuniao",
                                                 t->start_whole, ft_at(ft_utc(2026, 11, 25, 12, 0)), t->end_whole, ft_at(ft_utc(2026, 11, 25, 13, 0)),
                                                 t->tz_start_display, def, t->sub_type, &no, t->reminder_set, &yes,
                                                 t->reminder_delta, &ten, t->busy_status, &busy, t->global_object_id, goid)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK((name = cal_stored_with("UID:uid-do-outlook-1\r\n", NULL)) != NULL);
    CHECK(strcmp(name, "uid-do-outlook-1.ics") != 0 && strlen(name) == 36 + 4 && !strcmp(name + 36, ".ics"));	/* <uuid>.ics */
    body = cal_stored(name);
    CHECK(!strncmp(body, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//openchange-next//dav//EN\r\nBEGIN:VTIMEZONE\r\nTZID:" SP "\r\n",
                   strlen("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//openchange-next//dav//EN\r\nBEGIN:VTIMEZONE\r\nTZID:" SP "\r\n")));
    CHECK(strstr(body, "DTSTART;TZID=" SP ":20261125T090000\r\n") && strstr(body, "DTEND;TZID=" SP ":20261125T100000\r\n"));
    CHECK(strstr(body, "SUMMARY:Nova reuniao\r\n") && strstr(body, "TRIGGER:-PT10M\r\n") && strstr(body, "DTSTAMP:") && !strstr(body, "RRULE"));
    /* the row keeps Outlook's MID; fingerprints of the stored version */
    if (row_of(f, "Nova reuniao", &mid, &cn, &n)) return 1;
    CHECK(mid == 0x99990001 && n == 1);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", talloc_asprintf(root, WCAL "%s", name), fp, &etag) == MAPISTORE_SUCCESS);
    CHECK(fp[DAV_C_SUMMARY] == dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(DAV_C_SUMMARY), "Nova reuniao"));
    /* no GlobalObjectId: a new UID, the href's; a series: its rule from the pattern */
    CHECK(dav_recur_to_mapi(root, cal_ical("BEGIN:VEVENT\r\nUID:p\r\nDTSTART;TZID=" SP ":20261126T090000\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\n"
                                           "END:VEVENT\r\n"), &arp) == MAPISTORE_SUCCESS && (blob = set_AppointmentRecurrencePattern(root, arp)));
    CHECK(B.folder.create_message(f, root, 0x99990002, 0, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(7, PidTagMessageClass, "IPM.Appointment", PidTagSubject, "Nova serie",
                                                 t->start_whole, ft_at(ft_utc(2026, 11, 26, 12, 0)), t->end_whole, ft_at(ft_utc(2026, 11, 26, 13, 0)),
                                                 t->tz_start_display, def, t->recurring, &yes, t->recur, blob)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK((name = cal_stored_with("SUMMARY:Nova serie\r\n", NULL)) && (body = cal_stored(name)));
    CHECK(strstr(body, talloc_asprintf(root, "UID:%.36s\r\n", name)) && strstr(body, "RRULE:FREQ=WEEKLY;COUNT=4"));
    CHECK(strstr(body, "DTSTART;TZID=" SP ":20261126T090000\r\n"));
    /* I4: a vCal-Uid GOID with CR/LF (from someone else's meeting request) never reaches the UID line */
    CHECK((goid = dav_cal_goid(root, "evil\r\nX-EVIL:1")) && dav_cal_uid(root, goid) == NULL);
    CHECK(B.folder.create_message(f, root, 0x99990003, 0, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(5, PidTagMessageClass, "IPM.Appointment", PidTagSubject, "Injetado",
                                                 t->start_whole, ft_at(ft_utc(2026, 11, 27, 12, 0)), t->end_whole, ft_at(ft_utc(2026, 11, 27, 13, 0)),
                                                 t->global_object_id, goid)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK((name = cal_stored_with("SUMMARY:Injetado\r\n", NULL)) && (body = cal_stored(name)));
    CHECK(strstr(body, talloc_asprintf(root, "UID:%.36s\r\n", name)) && !strstr(body, "X-EVIL") && !strstr(body, "evil"));
    CHECK((goid = dav_cal_goid(root, "tab\there")) && dav_cal_uid(root, goid) == NULL);
    CHECK((goid = dav_cal_goid(root, "del\x7f")) && dav_cal_uid(root, goid) == NULL);
    backend_down();
    return 0;
}

/* ---- tasks: the VTODOs of the same calendars ---- */

#define TD(n, extra) "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:" n "\r\nSUMMARY:" n "\r\n" extra \
                     "END:VTODO\r\nEND:VCALENDAR\r\n"

static struct dav_folder *tasks(const char *segment)
{
    void *folder = NULL;
    char *uri = talloc_asprintf(root, "dav://tasks/%s/", segment);
    return B.backend.create_context(root, &dav_conn, &ictx, uri, &folder) == MAPISTORE_SUCCESS ? folder : NULL;
}

static int test_tasks_split_and_props(void)
{
    struct dav_folder *cal, *tk;
    const struct dav_cal_tags *t;
    struct mapistore_property_data d[11], fd[1];
    enum MAPITAGS tags[11], ftags[] = { PidTagContainerClass };
    uint64_t mid, cn;
    uint32_t n;
    void *msg;

    CHECK(!cal_up());
    if (cal_put(CALS "personal/ev.ics", CE("ev")) ||
        cal_put(CALS "personal/td.ics", TD("td", "DTSTART;VALUE=DATE:20261210\r\nDUE;VALUE=DATE:20261212\r\nSTATUS:IN-PROCESS\r\n"
                                       "PERCENT-COMPLETE:40\r\nPRIORITY:1\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\n"
                                       "TRIGGER;VALUE=DATE-TIME:20261212T110000Z\r\nEND:VALARM\r\n"))) return 1;
    CHECK((cal = calendar("personal")) != NULL && (tk = tasks("personal")) != NULL);
    /* the event only in the calendar, the task only among the tasks */
    if (row_of(cal, "ev", &mid, &cn, &n)) return 1;
    CHECK(mid && n == 1);
    if (row_of(tk, "td", &mid, &cn, &n)) return 1;
    CHECK(mid && n == 1);
    CHECK(B.properties.get_properties(tk, root, 1, ftags, fd) == MAPISTORE_SUCCESS && !fd[0].error && !strcmp(fd[0].data, "IPF.Task"));
    t = &tk->ctx->cal_tags;
    tags[0] = PidTagMessageClass; tags[1] = t->task_status; tags[2] = t->percent_complete; tags[3] = t->task_due;
    tags[4] = t->task_start; tags[5] = t->task_complete; tags[6] = PidTagImportance; tags[7] = t->reminder_set;
    tags[8] = t->reminder_time; tags[9] = t->start_whole; tags[10] = PidTagIconIndex;
    CHECK(B.folder.open_message(tk, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.get_properties(msg, root, 11, tags, d) == MAPISTORE_SUCCESS);
    CHECK(!d[0].error && !strcmp(d[0].data, "IPM.Task"));
    CHECK(!d[1].error && *(uint32_t *)d[1].data == 1 && !d[2].error && *(double *)d[2].data > 0.39 && *(double *)d[2].data < 0.41);
    CHECK(!d[3].error && ftv(d[3].data) == ft_utc(2026, 12, 12, 0, 0) && !d[4].error && ftv(d[4].data) == ft_utc(2026, 12, 10, 0, 0));
    CHECK(!d[5].error && !*(uint8_t *)d[5].data && !d[6].error && *(uint32_t *)d[6].data == 2);
    CHECK(!d[7].error && *(uint8_t *)d[7].data && !d[8].error && ftv(d[8].data) == ft_utc(2026, 12, 12, 11, 0));
    CHECK(d[9].error && !d[10].error && *(uint32_t *)d[10].data == 0x500);	/* no appointment time on a task */
    backend_down();
    return 0;
}

static int test_tasks_save(void)
{
    struct dav_folder *tk, *cal;
    const struct dav_cal_tags *t;
    double half = 0.5, all = 1.0;
    uint32_t inprog = 1, high = 2, complete = 2, n;
    uint8_t yes = 1;
    uint64_t mid, cn;
    char *name, *body;
    void *msg;

    CHECK(!cal_up());
    CHECK((tk = tasks("personal")) != NULL);
    t = &tk->ctx->cal_tags;
    CHECK(B.folder.create_message(tk, root, 0x9a9a0001, 0, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(8, PidTagMessageClass, "IPM.Task", PidTagSubject, "Tarefa do Outlook",
                                                 t->task_due, ft_at(ft_utc(2026, 12, 15, 0, 0)), t->task_status, &inprog,
                                                 t->percent_complete, &half, PidTagImportance, &high, t->reminder_set, &yes,
                                                 t->reminder_time, ft_at(ft_utc(2026, 12, 15, 12, 0)))) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK((name = cal_stored_with("SUMMARY:Tarefa do Outlook\r\n", NULL)) != NULL && (body = cal_stored(name)) != NULL);
    CHECK(strstr(body, "BEGIN:VTODO\r\n") && !strstr(body, "VEVENT") && strstr(body, "DUE;VALUE=DATE:20261215\r\n"));
    CHECK(strstr(body, "STATUS:IN-PROCESS\r\n") && strstr(body, "PERCENT-COMPLETE:50\r\n") && strstr(body, "PRIORITY:1\r\n"));
    CHECK(strstr(body, "TRIGGER;VALUE=DATE-TIME:20261215T120000Z\r\n") && !strstr(body, "DTEND") && !strstr(body, "TRANSP"));
    if (row_of(tk, "Tarefa do Outlook", &mid, &cn, &n)) return 1;
    CHECK(mid == 0x9a9a0001 && n == 1);
    /* not an appointment */
    CHECK((cal = calendar("personal")) != NULL);
    if (row_of(cal, "Tarefa do Outlook", &mid, &cn, &n)) return 1;
    CHECK(!mid && n == 0);
    /* Outlook marks it complete: the due date and the rest stay */
    CHECK(B.folder.open_message(tk, root, 0x9a9a0001, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(4, t->task_complete, &yes, t->task_status, &complete, t->percent_complete, &all,
                                                 t->task_date_completed, ft_at(ft_utc(2026, 12, 16, 0, 0)))) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK((body = cal_stored(name)) != NULL);
    CHECK(strstr(body, "STATUS:COMPLETED\r\n") && strstr(body, "PERCENT-COMPLETE:100\r\n") && strstr(body, "COMPLETED:20261216T000000Z\r\n"));
    CHECK(strstr(body, "DUE;VALUE=DATE:20261215\r\n") && strstr(body, "SUMMARY:Tarefa do Outlook\r\n"));
    backend_down();
    return 0;
}

/* body without the lines that begin with any of prefixes, and without VALARM blocks */
static char *without(const char *body, const char *const *prefixes, bool alarms)
{
    char *out = talloc_strdup(root, ""), *copy = talloc_strdup(root, body), *line, *save = NULL;
    bool in_alarm = false;
    size_t k;
    for (line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        bool skip = false;
        if (alarms && !strncmp(line, "BEGIN:VALARM", 12)) in_alarm = true;
        for (k = 0; prefixes[k]; k++) skip |= !strncmp(line, prefixes[k], strlen(prefixes[k]));
        if (!skip && !in_alarm) out = talloc_asprintf_append(out, "%s\n", line);
        if (alarms && !strncmp(line, "END:VALARM", 10)) in_alarm = false;
    }
    return out;
}

/* Review Focus 2: an invite from someone else, Outlook changes the reminder: only the VALARM and the stamps differ. */
static int test_cal_save_patch_only_touched(void)
{
    static const char *const stamps[] = { "DTSTAMP:", "LAST-MODIFIED:", NULL }, *const none[] = { NULL };
    struct dav_folder *f;
    struct SRow *row;
    uint32_t ten = 10;
    uint8_t yes = 1;
    uint64_t mid;
    size_t len;
    char *inv = slurp("cal/invite_12_attendees.ics", &len), *body;

    CHECK(!cal_up() && inv);
    if (cal_put(WCAL "inv.ics", inv)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Revisao trimestral")));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.reminder_set, &yes);
    row_put(row, f->ctx->cal_tags.reminder_delta, &ten);
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("inv.ics");
    CHECK(strstr(body, "BEGIN:VALARM\r\nTRIGGER:-PT10M\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\nEND:VALARM\r\n"));
    CHECK(strstr(body, "LAST-MODIFIED:") && !strstr(body, "DTSTAMP:20261120T140000Z") && !strstr(body, "SEQUENCE"));
    CHECK(!strcmp(without(body, stamps, true), without(unfold(talloc_strdup(root, inv)), stamps, false)));
    CHECK(strcmp(without(body, none, true), without(unfold(talloc_strdup(root, inv)), none, false)) != 0);
    backend_down();
    return 0;
}

/* I1: a Windows-name TZID (Exchange/M365 invites) is the zone Outlook sends back: an unchanged time stays byte for byte. */
static int test_cal_windows_tzid_kept(void)
{
    static const char *const stamps[] = { "DTSTAMP:", "LAST-MODIFIED:", "TRIGGER", NULL };
    struct dav_folder *f;
    struct SRow *row;
    uint32_t ten = 10;
    uint64_t mid;
    size_t len;
    char *inv = slurp("cal/invite_windows_tz.ics", &len), *own, *body;

    CHECK(!cal_up() && inv);
    /* someone else's invite, only the reminder changed: allowed, only the VALARM and the stamps differ */
    if (cal_put(WCAL "win.ics", inv)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Planejamento M365")));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.reminder_delta, &ten);
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("win.ics");
    CHECK(strstr(body, "TRIGGER;RELATED=START:-PT10M\r\n") && strstr(body, "SEQUENCE:0\r\n"));
    CHECK(!strcmp(without(body, stamps, false), without(unfold(talloc_strdup(root, inv)), stamps, false)));
    /* the user's own event with that TZID, a new title: no TZID, VTIMEZONE or SEQUENCE change */
    own = unfold(talloc_strdup(root, inv));
    own = talloc_asprintf(root, "%.*sUID:own-%s", (int)(strstr(own, "ORGANIZER") - own), own, strstr(own, "UID:") + 4);
    memcpy(strstr(own, "Planejamento M365"), "Evento proprio 01", 17);	/* same length */
    if (cal_put(WCAL "winown.ics", own)) return 1;
    CHECK((mid = cal_mid(f, "Evento proprio 01")));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, PidTagSubject, "Evento proprio 02");
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("winown.ics");
    CHECK(strstr(body, "SUMMARY;LANGUAGE=pt-BR:Evento proprio 02\r\n") && strstr(body, "SEQUENCE:0\r\n"));
    CHECK(strstr(body, "DTSTART;TZID=E. South America Standard Time:20261202T100000\r\n")
          && strstr(body, "DTEND;TZID=E. South America Standard Time:20261202T110000\r\n"));
    CHECK(!strstr(body, "America/Sao_Paulo") && !strstr(strstr(body, "BEGIN:VTIMEZONE") + 1, "BEGIN:VTIMEZONE"));
    backend_down();
    return 0;
}

/* Someone else's meeting: its time, subject and place are the organizer's. */
static int test_cal_invite_time_change_denied(void)
{
    struct dav_folder *f;
    struct SRow *row;
    uint64_t mid;
    size_t len;
    char *inv = slurp("cal/invite_12_attendees.ics", &len);

    CHECK(!cal_up() && inv);
    if (cal_put(WCAL "inv.ics", inv)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Revisao trimestral")));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.start_whole, ft_at(ft_utc(2026, 12, 1, 14, 0)));
    row_put(row, f->ctx->cal_tags.end_whole, ft_at(ft_utc(2026, 12, 1, 15, 0)));
    if (upload(f, mid, row, MAPISTORE_ERR_DENIED)) return 1;
    CHECK(!strcmp(cal_stored("inv.ics"), unfold(talloc_strdup(root, inv))));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, PidTagSubject, "Outro titulo");
    if (upload(f, mid, row, MAPISTORE_ERR_DENIED)) return 1;
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.location, "Outra sala");
    if (upload(f, mid, row, MAPISTORE_ERR_DENIED)) return 1;
    CHECK(!strcmp(cal_stored("inv.ics"), unfold(talloc_strdup(root, inv))));
    /* deleted on webmail, then Outlook's save: recreating it keeps the organizer's fields locked */
    {
        void *msg;
        size_t count;
        CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
        CHECK(!ctl("delete?path=" WCAL "inv.ics"));
        CHECK(B.properties.set_properties(msg, props(1, PidTagSubject, "Outro titulo")) == MAPISTORE_SUCCESS);
        CHECK(B.message.save(msg, root) == MAPISTORE_ERR_DENIED);
        CHECK(cal_stored_with("Outro titulo", &count) == NULL && count == 0);
    }
    backend_down();
    return 0;
}

/* Outlook's Accept of someone else's meeting: it deletes the item, then writes it again as a new one with the same
   GlobalObjectId (lab capture). The meeting comes back with its organizer and attendees and the user's answer. */
static int test_cal_accept_delete_recreate(void)
{
    static const char *const ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:conv-1\r\nSUMMARY:Convite\r\n"
        "DTSTART:20261204T170000Z\r\nDTEND:20261204T180000Z\r\nORGANIZER;CN=Bruno:mailto:bruno@example.invalid\r\n"
        "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=U:mailto:u\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:ana@example.invalid\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n";
    struct dav_folder *f, *f2;
    const struct dav_cal_tags *t;
    struct Binary_r *goid = dav_cal_goid(root, "conv-1");
    uint32_t accepted = 3;
    uint64_t mid;
    size_t count;
    char *name, *body;
    void *msg;

    CHECK(!cal_up() && goid);
    if (cal_put(WCAL "conv-1.ics", ev)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Convite")));
    t = &f->ctx->cal_tags;
    CHECK(B.folder.delete_message(f, mid, 0) == MAPISTORE_SUCCESS);
    CHECK(cal_stored_with("UID:conv-1", &count) == NULL && count == 0);
    /* Outlook writes it through another context of the same calendar (lab) */
    CHECK((f2 = calendar("personal")) && f2->ctx != f->ctx);
    CHECK(B.folder.create_message(f2, root, 0x99980001, 0, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(6, PidTagMessageClass, "IPM.Appointment", PidTagSubject, "Convite",
                                                 t->start_whole, ft_at(ft_utc(2026, 12, 4, 17, 0)), t->end_whole, ft_at(ft_utc(2026, 12, 4, 18, 0)),
                                                 t->global_object_id, goid, t->response_status, &accepted)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK((name = cal_stored_with("UID:conv-1\r\n", &count)) && count == 1 && (body = cal_stored(name)));
    CHECK(strstr(body, "ORGANIZER;CN=Bruno:mailto:bruno@example.invalid\r\n") && strstr(body, "ATTENDEE;PARTSTAT=ACCEPTED:mailto:ana@example.invalid\r\n"));
    CHECK(strstr(body, "ATTENDEE;CN=U;PARTSTAT=ACCEPTED:mailto:u\r\n") && !strstr(body, "RSVP"));
    /* any other new item is a plain new event */
    CHECK(dav_gone_meeting_take(root, f->ctx, "conv-1") == NULL);
    backend_down();
    return 0;
}

/* Outlook online answers the other way round: the new item with the meeting's GlobalObjectId first, then the delete
   of its copy, through another context (lab, Tentative). The new item is the meeting, answered; the delete removes
   nothing. */
static int test_cal_online_answer_create_first(void)
{
    static const char *const ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:conv-2\r\nSUMMARY:Convite 2\r\n"
        "DTSTART:20261204T170000Z\r\nDTEND:20261204T180000Z\r\nORGANIZER;CN=Bruno:mailto:bruno@example.invalid\r\n"
        "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=U:mailto:u\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    struct dav_folder *f, *f2;
    const struct dav_cal_tags *t;
    struct Binary_r *goid = dav_cal_goid(root, "conv-2");
    uint32_t tentative = 2;
    uint64_t mid, mid2 = 0x99980101;
    size_t count;
    char *body;
    void *msg;

    CHECK(!cal_up() && goid);
    if (cal_put(WCAL "conv-2.ics", ev)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Convite 2")));
    CHECK((f2 = calendar("personal")) && f2->ctx != f->ctx && cal_mid(f2, "Convite 2") == mid);
    t = &f2->ctx->cal_tags;
    CHECK(B.folder.create_message(f2, root, mid2, 0, &msg) == MAPISTORE_SUCCESS);
    /* Outlook's CopyTo gives the new item the meeting's attendees and reads them back before the save */
    {
        enum MAPITAGS cols[] = { PidTagDisplayName, PidTagEmailAddress, PidTagSmtpAddress };
        struct SPropTagArray columns = { .cValues = 3, .aulPropTag = cols };
        void *row[] = { talloc_strdup(root, "U"), talloc_strdup(root, "/o=x/cn=u"), talloc_strdup(root, "u@example.invalid") };
        struct mapistore_message_recipient r = { .type = MAPI_TO, .data = row };
        struct mapistore_message *md;

        CHECK(B.message.modify_recipients(msg, &columns, 1, &r) == MAPISTORE_SUCCESS);
        talloc_free(row[0]);
        CHECK(B.message.get_message_data(msg, root, &md) == MAPISTORE_SUCCESS && md->recipients_count == 1);
        CHECK(md->recipients[0].type == MAPI_TO && !strcmp(md->recipients[0].data[0], "U") &&
              !strcmp(md->recipients[0].data[1], "u@example.invalid"));
    }
    CHECK(B.properties.set_properties(msg, props(6, PidTagMessageClass, "IPM.Appointment", PidTagSubject, "Convite 2",
                                                 t->start_whole, ft_at(ft_utc(2026, 12, 4, 17, 0)), t->end_whole, ft_at(ft_utc(2026, 12, 4, 18, 0)),
                                                 t->global_object_id, goid, t->response_status, &tentative)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(cal_stored_with("UID:conv-2\r\n", &count) && count == 1 && (body = cal_stored("conv-2.ics")));
    CHECK(strstr(body, "ORGANIZER;CN=Bruno:mailto:bruno@example.invalid\r\n") && strstr(body, "PARTSTAT=TENTATIVE"));
    CHECK(cal_mid(f2, "Convite 2") == mid2);
    /* Outlook still holds its copy until it deletes it: the old MID opens, in both contexts */
    {
        void *old;
        CHECK(B.folder.open_message(f2, root, mid, false, &old) == MAPISTORE_SUCCESS);
        CHECK(B.folder.open_message(f, root, mid, false, &old) == MAPISTORE_SUCCESS);
    }
    /* the old copy's delete, from the other context and from this one: the meeting stays */
    CHECK(B.folder.delete_message(f, mid, 0) == MAPISTORE_SUCCESS);
    CHECK(B.folder.delete_message(f2, mid, 0) == MAPISTORE_SUCCESS);
    CHECK(cal_stored_with("UID:conv-2\r\n", &count) && count == 1 && (body = cal_stored("conv-2.ics")) && strstr(body, "PARTSTAT=TENTATIVE"));
    CHECK(cal_mid(f, "Convite 2") == mid2);
    {
        void *gone;
        CHECK(B.folder.open_message(f2, root, mid, false, &gone) == MAPISTORE_ERR_NOT_FOUND);
        CHECK(B.folder.open_message(f2, root, mid2, false, &gone) == MAPISTORE_SUCCESS);
    }
    backend_down();
    return 0;
}

/* One answer after another (lab: M18 had six "#was" rows): only the newest older MID stays an alias, and the
   meeting's going takes it along; an older MID stays a tombstone, reported deleted to a client that comes later. */
static int test_cal_online_answer_alias_bounded(void)
{
    static const char *const ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:conv-3\r\nSUMMARY:Convite 3\r\n"
        "DTSTART:20261204T170000Z\r\nDTEND:20261204T180000Z\r\nORGANIZER;CN=Bruno:mailto:bruno@example.invalid\r\n"
        "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=U:mailto:u\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    struct dav_folder *f, *f2;
    const struct dav_cal_tags *t;
    struct indexing_context *ix;
    struct UI8Array_r *ids;
    uint64_t dcn;
    struct Binary_r *goid = dav_cal_goid(root, "conv-3");
    uint32_t answers[] = { 2, 3 };
    uint64_t mid, mids[] = { 0x99970101, 0x99960101 };
    char *uri;
    bool soft;
    void *msg;
    int i;

    CHECK(!cal_up() && goid);
    if (cal_put(WCAL "conv-3.ics", ev)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Convite 3")));
    t = &f->ctx->cal_tags;
    ix = f->ctx->ictx;
    for (i = 0; i < 2; i++) {
        /* each answer through a context that saw the meeting's latest MID, as Outlook's are */
        CHECK((f2 = calendar("personal")) && cal_mid(f2, "Convite 3") == (i ? mids[0] : mid));
        CHECK(B.folder.create_message(f2, root, mids[i], 0, &msg) == MAPISTORE_SUCCESS);
        CHECK(B.properties.set_properties(msg, props(6, PidTagMessageClass, "IPM.Appointment", PidTagSubject, "Convite 3",
                                                     t->start_whole, ft_at(ft_utc(2026, 12, 4, 17, 0)), t->end_whole, ft_at(ft_utc(2026, 12, 4, 18, 0)),
                                                     t->global_object_id, goid, t->response_status, &answers[i])) == MAPISTORE_SUCCESS);
        CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    }
    CHECK((f2 = calendar("personal")) && cal_mid(f2, "Convite 3") == mids[1]);
    /* the first MID's alias went when the second became one: a tombstone */
    CHECK(ix->get_uri(ix, "u", root, mid, &uri, &soft) == MAPISTORE_SUCCESS && strstr(uri, "#gone") && !strstr(uri, "#was"));
    CHECK(ix->get_uri(ix, "u", root, mids[0], &uri, &soft) == MAPISTORE_SUCCESS && strstr(uri, "#was"));
    /* the meeting leaves the server: its alias leaves the index, a tombstone */
    CHECK(!ctl("delete?path=" WCAL "conv-3.ics"));
    CHECK(cal_mid(f2, "Convite 3") == 0);
    CHECK(ix->get_uri(ix, "u", root, mids[0], &uri, &soft) == MAPISTORE_SUCCESS && !strstr(uri, "#was"));
    /* a client back later (a new session) still learns both older MIDs went */
    CHECK((f2 = calendar("personal")) != NULL);
    CHECK(B.folder.get_deleted_fmids(f2, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS);
    CHECK(has_id(ids, mid) && has_id(ids, mids[0]));
    backend_down();
    return 0;
}

/* ... while the user's own fields are written, attendees and organizer kept. */
static int test_cal_invite_reminder_allowed(void)
{
    struct dav_folder *f;
    struct SRow *row;
    struct StringArrayW_r kw = { .cValues = 1, .lppszW = (const char *[]){ "Azul" } };
    uint32_t tentative = 1, priv = 2, n = 0;
    uint64_t mid;
    size_t len;
    char *inv = slurp("cal/invite_12_attendees.ics", &len), *body, *p;
    static const char *const stamps[] = { "DTSTAMP:", "LAST-MODIFIED:", "TRIGGER:", NULL };
    uint32_t ten = 10;

    CHECK(!cal_up() && inv);
    /* the invite with a reminder: Outlook changes it, only its TRIGGER and the stamps change (Review Focus 2) */
    inv = talloc_asprintf(root, "%.*sBEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nDESCRIPTION:Lembrete\r\nEND:VALARM\r\n%s",
                          (int)(strstr(inv, "END:VEVENT") - inv), inv, strstr(inv, "END:VEVENT"));
    if (cal_put(WCAL "inv.ics", inv)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Revisao trimestral")));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.reminder_delta, &ten);
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("inv.ics");
    CHECK(strstr(body, "BEGIN:VALARM\r\nTRIGGER:-PT10M\r\nACTION:DISPLAY\r\nDESCRIPTION:Lembrete\r\nEND:VALARM\r\n"));
    CHECK(strstr(body, "LAST-MODIFIED:") && !strstr(body, "DTSTAMP:20261120T140000Z") && !strstr(body, "SEQUENCE"));
    CHECK(!strcmp(without(body, stamps, false), without(unfold(talloc_strdup(root, inv)), stamps, false)));
    /* the user's other fields too */
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.keywords, &kw);
    row_put(row, f->ctx->cal_tags.busy_status, &tentative);
    row_put(row, PidTagSensitivity, &priv);
    row_put(row, PidTagBody, "minhas notas");
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("inv.ics");
    CHECK(strstr(body, "CATEGORIES:Azul\r\n") && strstr(body, "X-MICROSOFT-CDO-BUSYSTATUS:TENTATIVE\r\n") && strstr(body, "CLASS:PRIVATE\r\n"));
    CHECK(strstr(body, "DESCRIPTION:minhas notas\r\n") && strstr(body, "ORGANIZER;CN=Ana Exemplo:mailto:ana@example.invalid\r\n"));
    for (p = body; (p = strstr(p, "\r\nATTENDEE;")); p++) n++;
    CHECK(n == 12 && !strstr(body, "SEQUENCE"));
    backend_down();
    return 0;
}

#define MEV(summary, start, end) "BEGIN:VEVENT\r\nUID:mv\r\nSUMMARY:" summary "\r\nDTSTART;TZID=" SP ":" start "\r\n" \
    "DTEND;TZID=" SP ":" end "\r\nSEQUENCE:2\r\nEND:VEVENT\r\n"

static void cal_fps(struct dav_ical *ic, uint64_t fp[DAV_F_COUNT])
{
    int f;
    memset(fp, 0, DAV_F_COUNT * sizeof *fp);
    for (f = 0; f < DAV_C_COUNT; f++) fp[f] = dav_fp(test_key, sizeof test_key, DAV_C_FP_ID(f), dav_cfield_get(root, ic, dav_ical_master(ic), f));
}

static void no_cal(char *v[DAV_C_COUNT], bool p[DAV_C_COUNT])
{
    int f;
    for (f = 0; f < DAV_C_COUNT; f++) { v[f] = NULL; p[f] = false; }
}

static char *desc_of(struct dav_ical *ic)
{
    char *d = dav_cfield_get(root, ic, dav_ical_master(ic), DAV_C_DESCRIPTION);
    return d ? d : "";
}

static int cal_merge(struct dav_ical *server, char *v[DAV_C_COUNT], bool p[DAV_C_COUNT], const uint64_t *base,
                     struct dav_cal_override *o, size_t n, const uint64_t *bo, time_t ot, time_t st)
{
    return dav_cal_merge(root, server, (const char **)v, p, base, o, n, bo, ot, st, test_key, sizeof test_key, TODAY, 0);
}

/* Outlook moves it, webmail renames it: both kept, no conflict line; the move is a new SEQUENCE. */
static int test_cal_merge_move_vs_rename(void)
{
    struct dav_ical *server = cal_ical(MEV("Renomeado", "20261125T090000", "20261125T100000"));
    uint64_t base[DAV_F_COUNT];
    char *v[DAV_C_COUNT], *out;
    bool p[DAV_C_COUNT];

    cal_fps(cal_ical(MEV("Original", "20261125T090000", "20261125T100000")), base);
    no_cal(v, p);
    p[DAV_C_WHEN] = p[DAV_C_SUMMARY] = true;
    v[DAV_C_WHEN] = "20261125T130000Z/20261125T140000Z/" SP "/time";
    v[DAV_C_SUMMARY] = "Original";
    CHECK(cal_merge(server, v, p, base, NULL, 0, NULL, 200, 100) == MAPISTORE_SUCCESS);
    out = dav_ical_render(root, server);
    CHECK(strstr(out, "SUMMARY:Renomeado\r\n") && strstr(out, "DTSTART;TZID=" SP ":20261125T100000\r\n") && strstr(out, "SEQUENCE:3\r\n"));
    CHECK(!strstr(out, "conflito") && strstr(out, "DTSTAMP:") && strstr(out, "LAST-MODIFIED:"));
    return 0;
}

/* Both move it: the later move wins, the other time in a DESCRIPTION line. */
static int test_cal_merge_both_move_newer_wins_line(void)
{
    struct dav_ical *server;
    uint64_t base[DAV_F_COUNT];
    char *v[DAV_C_COUNT];
    bool p[DAV_C_COUNT];

    cal_fps(cal_ical(MEV("M", "20261125T090000", "20261125T100000")), base);
    no_cal(v, p);
    p[DAV_C_WHEN] = true;
    v[DAV_C_WHEN] = "20261125T130000Z/20261125T140000Z/" SP "/time";	/* 10:00 */
    server = cal_ical(MEV("M", "20261125T110000", "20261125T120000"));
    CHECK(cal_merge(server, v, p, base, NULL, 0, NULL, 200, 100) == MAPISTORE_SUCCESS);
    CHECK(strstr(dav_ical_render(root, server), "DTSTART;TZID=" SP ":20261125T100000\r\n"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] hor\xc3\xa1rio: 2026-11-25 11:00 - 2026-11-25 12:00 (" SP ")"));
    server = cal_ical(MEV("M", "20261125T110000", "20261125T120000"));
    CHECK(cal_merge(server, v, p, base, NULL, 0, NULL, 100, 200) == MAPISTORE_SUCCESS);
    CHECK(strstr(dav_ical_render(root, server), "DTSTART;TZID=" SP ":20261125T110000\r\n") && !strstr(dav_ical_render(root, server), "SEQUENCE:3"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] hor\xc3\xa1rio: 2026-11-25 10:00 - 2026-11-25 11:00 (" SP ")"));
    return 0;
}

#define RSER(rule, ovsum) "BEGIN:VEVENT\r\nUID:rs\r\nSUMMARY:Serie\r\nDTSTART;TZID=" SP ":20261126T090000\r\n" \
    "DTEND;TZID=" SP ":20261126T100000\r\nRRULE:" rule "\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:rs\r\n" \
    "RECURRENCE-ID;TZID=" SP ":20261210T090000\r\nSUMMARY:" ovsum "\r\nDTSTART;TZID=" SP ":20261210T090000\r\n" \
    "DTEND;TZID=" SP ":20261210T100000\r\nEND:VEVENT\r\n"

/* Outlook cuts the series to 2 occurrences (its pattern drops the exception of the 3rd); webmail retitled that
   exception meanwhile. */
static int rule_vs_override(struct dav_ical **server, time_t ot, time_t st)
{
    struct dav_ical *b = cal_ical(RSER("FREQ=WEEKLY;COUNT=5", "X"));
    struct dav_icomp **ov;
    struct dav_cal_override o;
    uint64_t base[DAV_F_COUNT], bo;
    char *v[DAV_C_COUNT], *ovv[DAV_C_COUNT];
    bool p[DAV_C_COUNT];
    size_t n;
    int f;

    cal_fps(b, base);
    ov = dav_ical_overrides(root, b, &n);
    for (f = 0; f < DAV_C_COUNT; f++) ovv[f] = dav_cfield_get(root, b, ov[0], f);
    bo = dav_cal_override_fp(test_key, sizeof test_key, ovv);
    no_cal(v, p);
    p[DAV_C_RULE] = true;
    v[DAV_C_RULE] = "RRULE:FREQ=WEEKLY;COUNT=2";
    memset(&o, 0, sizeof o);
    o.rid = ft_utc(2026, 12, 10, 12, 0);
    o.removed = true;
    *server = cal_ical(RSER("FREQ=WEEKLY;COUNT=5", "Y"));
    CHECK(cal_merge(*server, v, p, base, &o, 1, &bo, ot, st) == MAPISTORE_SUCCESS);
    return 0;
}

static int test_cal_merge_rule_vs_override_rule_newer(void)
{
    struct dav_ical *server;
    char *out;

    if (rule_vs_override(&server, 200, 100)) return 1;
    out = dav_ical_render(root, server);
    CHECK(strstr(out, "RRULE:FREQ=WEEKLY;COUNT=2\r\n") && !strstr(out, "RECURRENCE-ID") && strstr(out, "SEQUENCE:1\r\n"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] ocorr\xc3\xaancia 2026-12-10: t\xc3\xadtulo Y"));
    return 0;
}

static int test_cal_merge_rule_vs_override_override_newer(void)
{
    struct dav_ical *server;
    char *out;

    if (rule_vs_override(&server, 100, 200)) return 1;
    out = dav_ical_render(root, server);
    CHECK(strstr(out, "RRULE:FREQ=WEEKLY;COUNT=5\r\n") && strstr(out, "RECURRENCE-ID") && strstr(out, "SUMMARY:Y\r\n"));
    CHECK(!strstr(out, "SEQUENCE"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] recorr\xc3\xaancia: FREQ=WEEKLY;COUNT=2"));
    return 0;
}

/* No fingerprint: both changed, the most recent edit wins, the other in a line. */
static int test_cal_merge_no_base(void)
{
    struct dav_ical *server = cal_ical(MEV("A", "20261125T090000", "20261125T100000"));
    char *v[DAV_C_COUNT];
    bool p[DAV_C_COUNT];

    no_cal(v, p);
    p[DAV_C_SUMMARY] = p[DAV_C_WHEN] = true;
    v[DAV_C_SUMMARY] = "B";
    v[DAV_C_WHEN] = "20261125T120000Z/20261125T130000Z/" SP "/time";	/* the same time: nothing to decide */
    CHECK(cal_merge(server, v, p, NULL, NULL, 0, NULL, 200, 100) == MAPISTORE_SUCCESS);
    CHECK(!strcmp(dav_cfield_get(root, server, dav_ical_master(server), DAV_C_SUMMARY), "B"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] t\xc3\xadtulo: A") && strstr(dav_ical_render(root, server), "SEQUENCE:2\r\n"));
    server = cal_ical(MEV("A", "20261125T090000", "20261125T100000"));
    CHECK(cal_merge(server, v, p, NULL, NULL, 0, NULL, 100, 200) == MAPISTORE_SUCCESS);
    CHECK(!strcmp(dav_cfield_get(root, server, dav_ical_master(server), DAV_C_SUMMARY), "A"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] t\xc3\xadtulo: B"));
    return 0;
}

#define XSER "BEGIN:VEVENT\r\nUID:xs\r\nSUMMARY:Serie x\r\nORGANIZER:mailto:u@example.com\r\nATTENDEE;CN=Bia:mailto:bia@x.test\r\n" \
    "DTSTART;TZID=" SP ":20261126T090000\r\nDTEND;TZID=" SP ":20261126T100000\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nEND:VEVENT\r\n"
#define XOVR "BEGIN:VEVENT\r\nUID:xs\r\nRECURRENCE-ID;TZID=" SP ":20261203T090000\r\nSUMMARY:Excecao\r\n" \
    "DTSTART;TZID=" SP ":20261203T100000\r\nDTEND;TZID=" SP ":20261203T110000\r\nEND:VEVENT\r\n"
/* not an occurrence (a Friday): Review Focus 4, it stays untouched */
#define XORF "BEGIN:VEVENT\r\nUID:xs\r\nRECURRENCE-ID;TZID=" SP ":20261204T090000\r\nSUMMARY:Orfa\r\n" \
    "DTSTART;TZID=" SP ":20261204T090000\r\nDTEND;TZID=" SP ":20261204T100000\r\nEND:VEVENT\r\n"
#define EXC_CLASS "IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}"

static struct Binary_r *pattern_of(const char *vevents)
{
    struct AppointmentRecurrencePattern *arp;
    return dav_recur_to_mapi(root, cal_ical(vevents), &arp) == MAPISTORE_SUCCESS ? set_AppointmentRecurrencePattern(root, arp) : NULL;
}

static int count_of(const char *body, const char *needle)
{
    int n = 0;
    const char *p;
    for (p = body; (p = strstr(p, needle)); p++) n++;
    return n;
}

/* Outlook makes an exception (an attachment with an embedded message), edits it, removes it. */

/* Outlook's own order when it moves one occurrence (lab capture 2026-11-30): the attachment carries no
   replace time, the embedded message gets PidLidExceptionReplaceTime twice, then Outlook reads it back.
   (The lab daemon aborted in that read inside emsmdb; the backend alone does not, this pins its side.) */
static int test_cal_outlook_exception_sequence(void)
{
    struct dav_folder *f;
    const struct dav_cal_tags *t;
    struct mapistore_message *mm;
    struct mapistore_property_data d[4];
    enum MAPITAGS cols[4];
    uint64_t mid;
    uint32_t aid, five = 5, two = 2, linkid = 0, neg = 0xffffffff;
    uint8_t yes = 1;
    int i;
    void *msg, *att, *emb;

    CHECK(!cal_up());
    if (cal_put(WCAL "xq.ics", cal_text(XSER))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Serie x")));
    t = &f->ctx->cal_tags;
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.message.create_attachment(msg, root, &att, &aid) == MAPISTORE_SUCCESS);
    CHECK(B.message.create_embedded_message(att, root, &emb, &mm) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(emb, props(5, PidTagMessageClass, EXC_CLASS,
                                                 t->start_whole, ft_at(ft_utc(2026, 12, 3, 13, 0)),
                                                 t->end_whole, ft_at(ft_utc(2026, 12, 3, 14, 0)),
                                                 t->exception_replace_time, ft_at(ft_utc(2026, 12, 3, 12, 0)),
                                                 t->busy_status, &two)) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(att, props(5, PidTagAttachMethod, &five, PidTagRenderingPosition, &neg,
                                                 PidTagAttachmentHidden, &yes, PidTagAttachmentLinkId, &linkid,
                                                 PidTagAttachmentFlags, &two)) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(emb, props(1, PidTagMessageClass, EXC_CLASS)) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(emb, props(1, t->exception_replace_time, ft_at(ft_utc(2026, 12, 3, 12, 0)))) == MAPISTORE_SUCCESS);
    cols[0] = PidTagMessageClass; cols[1] = t->start_whole; cols[2] = t->exception_replace_time; cols[3] = t->busy_status;
    CHECK(B.properties.get_properties(emb, root, 4, cols, d) == MAPISTORE_SUCCESS);
    CHECK(!d[0].error && !strcmp(d[0].data, EXC_CLASS) && !d[2].error && ftv(d[2].data) == ft_utc(2026, 12, 3, 12, 0));
    /* emsmdb talloc_reference()s every value: each must be a talloc chunk of its own, not a pointer into a row */
    for (i = 0; i < 4; i++) if (!d[i].error) CHECK(talloc_reference(root, d[i].data) != NULL);
    cols[0] = PidTagAttachMethod; cols[1] = PidTagRenderingPosition; cols[2] = PidTagAttachmentHidden; cols[3] = PidTagAttachmentFlags;
    CHECK(B.properties.get_properties(att, root, 4, cols, d) == MAPISTORE_SUCCESS);
    for (i = 0; i < 4; i++) if (!d[i].error) CHECK(talloc_reference(root, d[i].data) != NULL);
    backend_down();
    return 0;
}

static int test_cal_save_exception_from_outlook(void)
{
    struct dav_folder *f;
    const struct dav_cal_tags *t;
    struct mapistore_message *mm;
    struct SRow *row;
    struct Binary_r *with = pattern_of(XSER XOVR), *plain = pattern_of(XSER);
    uint64_t mid, emid, fp[DAV_F_COUNT];
    uint32_t aid, five = 5, n;
    size_t count;
    void *msg, *att, *emb, *tab;
    char *body, *etag;

    CHECK(!cal_up() && with && plain);
    if (cal_put(WCAL "xs.ics", cal_text(XSER XORF))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Serie x")));
    t = &f->ctx->cal_tags;
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, t->recur, with);
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS && B.message.purge(msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, row) == MAPISTORE_SUCCESS);
    CHECK(B.message.create_attachment(msg, root, &att, &aid) == MAPISTORE_SUCCESS && aid == 0);
    {
        /* Outlook reads the new exception's record key first; without it, it gave up deleting the occurrence */
        enum MAPITAGS keytags[] = { PidTagRecordKey, PidTagAttachNumber };
        struct mapistore_property_data kd[2];
        CHECK(B.properties.get_properties(att, root, 2, keytags, kd) == MAPISTORE_SUCCESS);
        CHECK(kd[0].error == MAPISTORE_SUCCESS && ((struct Binary_r *) kd[0].data)->cb == 4);
        CHECK(kd[1].error == MAPISTORE_SUCCESS && *(uint32_t *) kd[1].data == 0);
    }
    CHECK(B.properties.set_properties(att, props(2, PidTagAttachMethod, &five, PidTagExceptionReplaceTime,
                                                 ft_at(ft_utc(2026, 12, 3, 9, 0)))) == MAPISTORE_SUCCESS);	/* local, as Outlook */
    CHECK(B.message.create_embedded_message(att, root, &emb, &mm) == MAPISTORE_SUCCESS && mm);
    {
        /* read before Outlook sets anything (its delete of one occurrence): the occurrence named by the attachment's
           local replace time, 09:00 -03 */
        enum MAPITAGS et[] = { PidTagMessageClass, t->start_whole, t->end_whole, PidTagSubject };
        struct mapistore_property_data ed[4];
        const struct FILETIME *st, *en;
        CHECK(B.properties.get_properties(emb, root, 4, et, ed) == MAPISTORE_SUCCESS);
        CHECK(ed[0].error == MAPISTORE_SUCCESS && !strcmp(ed[0].data, EXC_CLASS));
        CHECK(ed[1].error == MAPISTORE_SUCCESS && ed[2].error == MAPISTORE_SUCCESS && (st = ed[1].data) && (en = ed[2].data));
        CHECK((((int64_t) st->dwHighDateTime << 32) | st->dwLowDateTime) == ft_utc(2026, 12, 3, 12, 0));
        CHECK((((int64_t) en->dwHighDateTime << 32) | en->dwLowDateTime) == ft_utc(2026, 12, 3, 13, 0));
        CHECK(ed[3].error == MAPISTORE_SUCCESS && !strcmp(ed[3].data, "Serie x"));
    }
    CHECK(B.properties.set_properties(emb, props(5, PidTagMessageClass, EXC_CLASS, PidTagSubject, "Excecao",
                                                 t->exception_replace_time, ft_at(ft_utc(2026, 12, 3, 12, 0)),
                                                 t->start_whole, ft_at(ft_utc(2026, 12, 3, 13, 0)),
                                                 t->end_whole, ft_at(ft_utc(2026, 12, 3, 14, 0)))) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(emb, root) == MAPISTORE_SUCCESS);
    /* the exception is the series' override, never an item of its own */
    CHECK(cal_stored_with("SUMMARY:Excecao", &count) == NULL && count == 1);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(cal_stored_with("Excecao", &count) && count == 1);
    body = cal_stored("xs.ics");
    CHECK(strstr(body, "RECURRENCE-ID;TZID=" SP ":20261203T090000\r\n") && strstr(body, "SUMMARY:Excecao\r\n"));
    CHECK(strstr(body, "DTSTART;TZID=" SP ":20261203T100000\r\n") && strstr(body, "DTEND;TZID=" SP ":20261203T110000\r\n"));
    CHECK(strstr(body, "RRULE:FREQ=WEEKLY;COUNT=4\r\n") && count_of(body, "ATTENDEE;CN=Bia:mailto:bia@x.test\r\n") == 2);
    CHECK(count_of(body, "ORGANIZER:mailto:u@example.com\r\n") == 2 && count_of(body, "UID:xs\r\n") == 3);	/* master, new override, orphan */
    /* Outlook reads it back as its exception */
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.message.get_attachment_table(msg, root, &tab, &n) == MAPISTORE_SUCCESS && n == 1);
    /* an online edit of it: the embedded message has no recipients, which removes no attendee */
    CHECK(B.message.open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
    CHECK(B.message.open_embedded_message(att, root, &emb, &emid, &mm) == MAPISTORE_SUCCESS && mm->recipients_count == 0);
    CHECK(B.properties.set_properties(emb, props(1, PidTagSubject, "Excecao 2")) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(emb, root) == MAPISTORE_SUCCESS && B.message.save(msg, root) == MAPISTORE_SUCCESS);
    body = cal_stored("xs.ics");
    CHECK(strstr(body, "SUMMARY:Excecao 2\r\n") && count_of(body, "ATTENDEE;CN=Bia:mailto:bia@x.test\r\n") == 2);
    CHECK(strstr(body, "DTSTART;TZID=" SP ":20261203T100000\r\n"));
    CHECK(dav_fp_get(f->ctx->fp, root, "u", WCAL "xs.ics#20261203T120000Z", fp, &etag) == MAPISTORE_SUCCESS);
    /* Outlook removes it: its pattern lists no exception */
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, t->recur, plain);
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("xs.ics");
    CHECK(!strstr(body, "RECURRENCE-ID;TZID=" SP ":20261203") && !strstr(body, "Excecao") && strstr(body, "RRULE:FREQ=WEEKLY;COUNT=4\r\n"));
    CHECK(strstr(body, XORF));
    CHECK(dav_fp_get(f->ctx->fp, root, "u", WCAL "xs.ics#20261203T120000Z", fp, &etag) == MAPISTORE_ERR_NOT_FOUND);
    backend_down();
    return 0;
}

/* I2: webmail retitles the 12-03 exception after Outlook's last sync; Outlook (newer) retitles it too. Outlook's
   reopen before its upload must not make the server's version its base: a conflict line, nothing lost. */
static int test_cal_exception_concurrent_edit_line(void)
{
    struct dav_folder *f;
    const struct dav_cal_tags *t;
    struct mapistore_message *mm;
    struct SRow *row;
    struct Binary_r *with = pattern_of(XSER XOVR);
    uint64_t mid;
    uint32_t aid, five = 5;
    void *msg, *att, *emb;
    char *body, *web = cal_text(XSER XOVR);

    CHECK(!cal_up() && with);
    if (cal_put(WCAL "xc.ics", cal_text(XSER XOVR))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Serie x")));
    t = &f->ctx->cal_tags;
    CHECK((row = outlook_has(f, mid)) != NULL);	/* Outlook's last sync */
    row_put(row, t->recur, with);
    /* webmail, older than Outlook's edit */
    memcpy(strstr(web, "SUMMARY:Excecao"), "SUMMARY:Webmail", 15);
    web = talloc_asprintf(root, "%.*sLAST-MODIFIED:20261101T000000Z\r\n%s", (int)(strstr(web, "RRULE:") - web), web, strstr(web, "RRULE:"));
    if (cal_put(WCAL "xc.ics", web)) return 1;
    CHECK(cal_mid(f, "Serie x") == mid);	/* the server learns of it (a listing or another session's poll) */
    /* Outlook's upload: ImportMessageChange reopens the message first */
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS && B.message.purge(msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, row) == MAPISTORE_SUCCESS);
    CHECK(B.message.create_attachment(msg, root, &att, &aid) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(att, props(2, PidTagAttachMethod, &five, PidTagExceptionReplaceTime,
                                                 ft_at(ft_utc(2026, 12, 3, 9, 0)))) == MAPISTORE_SUCCESS);
    CHECK(B.message.create_embedded_message(att, root, &emb, &mm) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(emb, props(5, PidTagMessageClass, EXC_CLASS, PidTagSubject, "Outlook",
                                                 t->exception_replace_time, ft_at(ft_utc(2026, 12, 3, 12, 0)),
                                                 t->start_whole, ft_at(ft_utc(2026, 12, 3, 13, 0)),
                                                 t->end_whole, ft_at(ft_utc(2026, 12, 3, 14, 0)))) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(emb, root) == MAPISTORE_SUCCESS && B.message.save(msg, root) == MAPISTORE_SUCCESS);
    body = cal_stored("xc.ics");
    CHECK(strstr(body, "SUMMARY:Outlook\r\n") && strstr(body, "ocorr\xc3\xaancia 2026-12-03: t\xc3\xadtulo Webmail"));
    backend_down();
    return 0;
}

#define USER "BEGIN:VEVENT\r\nUID:us\r\nSUMMARY:Diaria\r\nDESCRIPTION:texto\r\nDTSTART:20261125T120000Z\r\n" \
    "DTEND:20261125T130000Z\r\nRRULE:FREQ=DAILY;BYHOUR=9,10\r\nEND:VEVENT\r\n"

/* A series Outlook cannot show: its body is written (without the view's line), its time is not. */
static int test_cal_unsupported_series_body_edit(void)
{
    struct dav_folder *f;
    struct SRow *row;
    const struct SPropValue *b;
    uint64_t mid;
    char *body;

    CHECK(!cal_up());
    if (cal_put(WCAL "us.ics", cal_text(USER))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Diaria")));
    CHECK((row = outlook_has(f, mid)) && (b = dav_prop_find(row, PidTagBody)) && strstr(b->value.lpszW, "suportada"));
    row_put(row, PidTagBody, talloc_asprintf(root, "%.*snovo texto", (int)(strstr(b->value.lpszW, "\r\n") + 2 - b->value.lpszW), b->value.lpszW));
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("us.ics");
    CHECK(strstr(body, "DESCRIPTION:novo texto\r\n") && strstr(body, "RRULE:FREQ=DAILY;BYHOUR=9,10\r\n") && !strstr(body, "suportada"));
    CHECK(strstr(body, "DTSTART:20261125T120000Z\r\n") && !strstr(body, "SEQUENCE"));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.start_whole, ft_at(ft_utc(2026, 11, 25, 13, 0)));
    row_put(row, f->ctx->cal_tags.end_whole, ft_at(ft_utc(2026, 11, 25, 14, 0)));
    if (upload(f, mid, row, MAPISTORE_ERR_DENIED)) return 1;
    CHECK(!strcmp(cal_stored("us.ics"), body));
    backend_down();
    return 0;
}

#define AEV "BEGIN:VEVENT\r\nUID:al\r\nSUMMARY:Alarme\r\nDTSTART:20261125T120000Z\r\nDTEND:20261125T130000Z\r\n" \
    "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nDESCRIPTION:Lembrete\r\nEND:VALARM\r\nEND:VEVENT\r\n"

/* Reminder off with a signal time already past (Outlook's dismiss): the alarm stays, ACKNOWLEDGED. Review Focus 3. */
static int reminder_off(int64_t signal_from_now, char **body)
{
    struct dav_folder *f;
    struct SRow *row;
    uint8_t no = 0;
    uint64_t mid;

    CHECK(!cal_up());
    if (cal_put(WCAL "al.ics", cal_text(AEV))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Alarme")));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.reminder_set, &no);
    row_put(row, f->ctx->cal_tags.reminder_signal_time, ft_at(((int64_t)time(NULL) + signal_from_now + 11644473600LL) * 10000000LL));
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    *body = cal_stored("al.ics");
    backend_down();
    return 0;
}

/* Outlook's dismiss of a single event may carry no signal time (lab): the stored reminder, already due, tells it;
   a reminder not yet due switched off is "no reminder". */
static int reminder_set_only(const char *start, bool never, char **body)
{
    struct dav_folder *f;
    uint8_t no = 0;
    uint64_t mid;
    void *msg;
    char *ev = talloc_asprintf(root, "BEGIN:VEVENT\r\nUID:al2\r\nSUMMARY:Alarme2\r\nDTSTART:%s\r\nDTEND:%s\r\n"
                               "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nDESCRIPTION:Lembrete\r\nEND:VALARM\r\nEND:VEVENT\r\n", start, start);

    CHECK(!cal_up());
    if (cal_put(WCAL "al2.ics", cal_text(ev))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Alarme2")));
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, never ? props(2, f->ctx->cal_tags.reminder_set, &no, f->ctx->cal_tags.reminder_signal_time,
                                                         ft_at(0x0CB34557A3DD4000LL))
                                               : props(1, f->ctx->cal_tags.reminder_set, &no)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    *body = cal_stored("al2.ics");
    backend_down();
    return 0;
}

static int test_cal_dismiss_without_signal(void)
{
    char *body;

    if (reminder_set_only("20261125T120000Z", false, &body)) return 1;
    CHECK(strstr(body, "TRIGGER:-PT15M\r\n") && strstr(body, "ACKNOWLEDGED:"));
    /* what Outlook sends (lab): the signal time "never" */
    if (reminder_set_only("20261125T120000Z", true, &body)) return 1;
    CHECK(strstr(body, "TRIGGER:-PT15M\r\n") && strstr(body, "ACKNOWLEDGED:"));
    if (reminder_set_only("20991125T120000Z", false, &body)) return 1;
    CHECK(!strstr(body, "VALARM") && strstr(body, "SUMMARY:Alarme2\r\n"));
    return 0;
}

static int test_cal_dismiss_acknowledged(void)
{
    struct dav_ical *ic;
    char *body;

    if (reminder_off(-3600, &body)) return 1;
    CHECK(strstr(body, "TRIGGER:-PT15M\r\n") && strstr(body, "SUMMARY:Alarme\r\n") && strstr(body, "ACKNOWLEDGED:"));
    /* not shown again when Outlook downloads it again */
    CHECK((ic = dav_ical_parse(root, body, strlen(body))) && bv(cprop(ic, cal_tags.reminder_set)) == 0);
    return 0;
}

/* A weekly series' reminder is the first occurrence's after the last dismiss (EXDATEs skipped), not the first one's. */
static int test_cal_series_reminder_after_dismiss(void)
{
#define RMSER(ack) "BEGIN:VEVENT\r\nUID:rs\r\nDTSTART:20261102T090000Z\r\nDTEND:20261102T093000Z\r\n" \
    "RRULE:FREQ=WEEKLY;COUNT=6\r\nEXDATE:20261123T090000Z\r\nBEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\n" ack \
    "END:VALARM\r\nEND:VEVENT\r\n"
    struct dav_ical *never = cal_ical(RMSER("")), *acked = cal_ical(RMSER("ACKNOWLEDGED:20261116T084600Z\r\n"));
    struct dav_ical *done = cal_ical(RMSER("ACKNOWLEDGED:20261208T084600Z\r\n"));
    const int64_t m15 = 15 * 60 * 10000000LL;

    CHECK(never && acked && done);
    CHECK(bv(cprop(never, cal_tags.reminder_set)) == 1 && ftv(cprop(never, cal_tags.reminder_signal_time)) == ft_utc(2026, 11, 2, 9, 0) - m15);
    /* dismissed on the 16th: the 23rd is an EXDATE, so the 30th */
    CHECK(bv(cprop(acked, cal_tags.reminder_set)) == 1 && ftv(cprop(acked, cal_tags.reminder_signal_time)) == ft_utc(2026, 11, 30, 9, 0) - m15);
    CHECK(ftv(cprop(acked, cal_tags.reminder_time)) == ft_utc(2026, 11, 30, 9, 0));
    /* the last one dismissed: no reminder left */
    CHECK(bv(cprop(done, cal_tags.reminder_set)) == 0 && cprop(done, cal_tags.reminder_signal_time) == NULL);
    CHECK(dav_cal_acknowledge(never, 1795000000) && strstr(dav_ical_render(root, never), "ACKNOWLEDGED:20261118T"));
    /* written on the 20th (elsewhere): the 23rd is the first reminder, none overdue; a later dismiss still wins */
    {
        struct dav_ical *w = cal_ical("BEGIN:VEVENT\r\nUID:rw\r\nDTSTART:20261102T090000Z\r\nDTEND:20261102T093000Z\r\n"
            "RRULE:FREQ=WEEKLY;COUNT=6\r\nLAST-MODIFIED:20261120T120000Z\r\nBEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\n"
            "ACKNOWLEDGED:20261201T084600Z\r\nEND:VALARM\r\nEND:VEVENT\r\n");
        struct dav_ical *w2 = cal_ical("BEGIN:VEVENT\r\nUID:rw2\r\nDTSTART:20261102T090000Z\r\nDTEND:20261102T093000Z\r\n"
            "RRULE:FREQ=WEEKLY;COUNT=6\r\nLAST-MODIFIED:20261120T120000Z\r\nBEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\n"
            "END:VALARM\r\nEND:VEVENT\r\n");
        CHECK(w && w2);
        CHECK(ftv(cprop(w2, cal_tags.reminder_signal_time)) == ft_utc(2026, 11, 23, 9, 0) - m15);
        CHECK(ftv(cprop(w, cal_tags.reminder_signal_time)) == ft_utc(2026, 12, 7, 9, 0) - m15);
    }
    return 0;
#undef RMSER
}

static int test_cal_reminder_off_before_fire_written(void)
{
    char *body;

    if (reminder_off(86400, &body)) return 1;
    CHECK(!strstr(body, "VALARM") && strstr(body, "SUMMARY:Alarme\r\n") && strstr(body, "LAST-MODIFIED:"));
    return 0;
}

#define DEV(n, extra) "BEGIN:VEVENT\r\nUID:" n "\r\nSUMMARY:" n "\r\nDTSTART:20261125T120000Z\r\nDTEND:20261125T130000Z\r\n" \
    extra "END:VEVENT\r\n"

/* Online: an event edited elsewhere while Outlook's view is open. The view's reload (a Restrict again) syncs; the
   edited event's row must come with its body, not empty (lab 2026-12-04: no subject, class or times, and Outlook
   dropped the event from the open calendar until it was opened again). */
static int test_cal_table_reload_reads_edit(void)
{
    enum MAPITAGS cols[] = { PidTagSubject, PidTagMessageClass };
    struct mapistore_property_data *d;
    struct dav_folder *f;
    uint8_t status;
    uint32_t n, i;
    void *t;
    bool seen = false;

    CHECK(!cal_up());
    if (cal_put(WCAL "rv.ics", cal_text(DEV("rv", "")))) return 1;
    CHECK((f = calendar("personal")) != NULL);
    CHECK(B.folder.open_table(f, root, MAPISTORE_MESSAGE_TABLE, 1, &t, &n) == MAPISTORE_SUCCESS && n == 1);
    CHECK(B.table.set_columns(t, 2, cols) == MAPISTORE_SUCCESS);
    if (cal_put(WCAL "rv.ics", cal_text("BEGIN:VEVENT\r\nUID:rv\r\nSUMMARY:rv novo\r\nDTSTART:20261125T120000Z\r\n"
                                       "DTEND:20261125T130000Z\r\nEND:VEVENT\r\n"))) return 1;
    if (cal_put(WCAL "rw.ics", cal_text(DEV("rw", "")))) return 1;
    f->ctx->synced_at = 0;	/* the poll saw the change: the window is over */
    CHECK(B.table.set_restrictions(t, NULL, &status) == MAPISTORE_SUCCESS);
    CHECK(B.table.get_row_count(t, MAPISTORE_PREFILTERED_QUERY, &n) == MAPISTORE_SUCCESS && n == 2);
    for (i = 0; i < n; i++) {
        CHECK(B.table.get_row(t, root, MAPISTORE_PREFILTERED_QUERY, i, &d) == MAPISTORE_SUCCESS);
        CHECK(d[0].error == MAPISTORE_SUCCESS && d[1].error == MAPISTORE_SUCCESS && !strcmp(d[1].data, "IPM.Appointment"));
        seen |= !strcmp(d[0].data, "rv novo");
    }
    CHECK(seen);
    backend_down();
    return 0;
}

static int test_cal_delete_after_remote_edit_survives(void)
{
    struct dav_folder *f, *f2;
    struct UI8Array_r *ids;
    uint64_t mid, mid2, mid_g, dcn, fp[DAV_F_COUNT];
    char *etag;
    void *msg;

    CHECK(!cal_up());
    if (cal_put(WCAL "ds.ics", cal_text(DEV("ds", ""))) || cal_put(WCAL "dg.ics", FP_SERIES)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "ds")) && (mid_g = cal_mid(f, "Serie fp")));
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.folder.open_message(f, root, mid_g, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", WCAL "dg.ics#20261203T120000Z", fp, &etag) == MAPISTORE_SUCCESS);
    if (cal_put(WCAL "ds.ics", cal_text(DEV("ds", "DESCRIPTION:editado no celular\r\n")))) return 1;
    /* the version Outlook saw goes; the newer one comes back under a new ID */
    CHECK(B.folder.delete_message(f, mid, 0) == MAPISTORE_SUCCESS);
    CHECK(cal_stored("ds.ics") && strstr(cal_stored("ds.ics"), "DESCRIPTION:editado no celular"));
    CHECK((mid2 = cal_mid(f, "ds")) && mid2 != mid);
    CHECK(B.folder.get_deleted_fmids(f, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && has_id(ids, mid) && !has_id(ids, mid2));
    /* unchanged elsewhere: deleted, with its override's row; the event's row a tombstone */
    CHECK(B.folder.delete_message(f, mid_g, 0) == MAPISTORE_SUCCESS);
    CHECK(cal_stored("dg.ics") == NULL);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", WCAL "dg.ics", fp, &etag) == MAPISTORE_ERR_NOT_FOUND);
    CHECK(dav_fp_get(f->ctx->fp, root, "u", WCAL "dg.ics#20261203T120000Z", fp, &etag) == MAPISTORE_ERR_NOT_FOUND);
    CHECK((f2 = calendar("personal")) != NULL);
    CHECK(B.folder.get_deleted_fmids(f2, root, MAPISTORE_MESSAGE_TABLE, 0, &ids, &dcn) == MAPISTORE_SUCCESS && has_id(ids, mid_g));
    backend_down();
    return 0;
}

static bool calendar_named(const char *displayname)
{
    struct dav_http *h = client("p");
    struct dav_book *b;
    size_t n, i;
    bool found = false;
    if (dav_list_books(h, root, DAV_KIND_CALENDAR, &b, &n) == MAPISTORE_SUCCESS) {
        for (i = 0; i < n; i++) if (b[i].displayname && !strcmp(b[i].displayname, displayname)) found = true;
    }
    talloc_free(h);
    return found;
}

static int test_cal_calendar_create_rename_delete(void)
{
    struct dav_folder *f, *child;
    enum MAPITAGS tags[] = { PidTagDisplayName, PidTagContainerClass };
    struct mapistore_property_data d[2];
    void *c;

    CHECK(!cal_up());
    CHECK((f = calendar("personal")) != NULL);
    CHECK(B.folder.create_folder(f, root, 0x88890001, props(2, PidTagDisplayName, "Contatos", PidTagContainerClass, "IPF.Contact"), &c)
          == MAPISTORE_ERR_DENIED);
    CHECK(B.folder.create_folder(f, root, 0x88890001, props(2, PidTagDisplayName, "Projetos", PidTagContainerClass, "IPF.Appointment"), &c)
          == MAPISTORE_SUCCESS);
    child = c;
    CHECK(child->fid == 0x88890001 && child->ctx->kind == DAV_KIND_CALENDAR && calendar_named("Projetos"));
    CHECK(!strncmp(child->ctx->uri, "dav://calendar/", 15) && !strncmp(child->ctx->book_href, CALS, strlen(CALS)));
    CHECK(B.properties.get_properties(child, root, 2, tags, d) == MAPISTORE_SUCCESS);
    CHECK(d[0].error == 0 && !strcmp(d[0].data, "Projetos") && d[1].error == 0 && !strcmp(d[1].data, "IPF.Appointment"));
    CHECK(B.folder.create_folder(child, root, 0x88890002, props(1, PidTagDisplayName, "Sub"), &c) == MAPISTORE_ERR_DENIED);
    CHECK(B.properties.set_properties(child, props(1, PidTagDisplayName, "Projetos 2")) == MAPISTORE_SUCCESS);
    CHECK(calendar_named("Projetos 2") && !calendar_named("Projetos"));
    CHECK(B.folder.delete(child) == MAPISTORE_SUCCESS);
    CHECK(!calendar_named("Projetos 2"));
    CHECK(B.folder.delete(f) == MAPISTORE_ERR_DENIED);
    backend_down();
    return 0;
}

/* SEQUENCE + 1 only when the time (or rule) changes; a 412 redone, at most 3 times; deleted elsewhere: recreated. */
static int test_cal_sequence_bump(void)
{
    struct dav_folder *f;
    struct SRow *row;
    uint64_t mid, mid2, cn;
    uint32_t n;
    void *msg;
    char *name, *body;

    CHECK(!cal_up());
    if (cal_put(WCAL "sq.ics", cal_text(DEV("sq", "SEQUENCE:3\r\nX-KEEP:yes\r\n")))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "sq")));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, PidTagSubject, "sq2");
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    CHECK(strstr(cal_stored("sq.ics"), "SEQUENCE:3\r\n") && strstr(cal_stored("sq.ics"), "SUMMARY:sq2\r\n"));
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, f->ctx->cal_tags.start_whole, ft_at(ft_utc(2026, 11, 25, 14, 0)));
    row_put(row, f->ctx->cal_tags.end_whole, ft_at(ft_utc(2026, 11, 25, 15, 0)));
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("sq.ics");
    CHECK(strstr(body, "SEQUENCE:4\r\n") && strstr(body, "DTSTART:20261125T140000Z\r\n") && strstr(body, "X-KEEP:yes\r\n"));
    /* changed again and again meanwhile */
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(1, PidTagSubject, "sq3")) == MAPISTORE_SUCCESS);
    CHECK(!ctl("conflict?n=4"));
    CHECK(B.message.save(msg, root) == MAPISTORE_ERR_CONFLICT);
    CHECK(!ctl("conflict?n=3"));
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS && strstr(cal_stored("sq.ics"), "SUMMARY:sq3\r\n"));
    /* deleted on webmail before Outlook's upload: Outlook's version again, at a fresh href, the same UID and MID */
    if (cal_put(WCAL "rc.ics", cal_text(DEV("rc", "X-KEEP:yes\r\n")))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "rc")));
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(!ctl("delete?path=" WCAL "rc.ics"));
    CHECK(B.properties.set_properties(msg, props(1, PidTagSubject, "rc novo")) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(msg, root) == MAPISTORE_SUCCESS);
    CHECK(cal_stored("rc.ics") == NULL);
    CHECK((name = cal_stored_with("UID:rc\r\n", NULL)) && strcmp(name, "rc.ics") != 0);
    body = cal_stored(name);
    CHECK(strstr(body, "SUMMARY:rc novo\r\n") && strstr(body, "X-KEEP:yes\r\n"));
    if (row_of(f, "rc novo", &mid2, &cn, &n)) return 1;
    CHECK(mid2 == mid && n == 2);	/* sq and rc */
    backend_down();
    return 0;
}

/* ---- fix round 1 ---- */

#define RSERM(rule) "BEGIN:VEVENT\r\nUID:rs\r\nSUMMARY:Serie\r\nDTSTART;TZID=" SP ":20261126T090000\r\n" \
    "DTEND;TZID=" SP ":20261126T100000\r\nRRULE:" rule "\r\nEND:VEVENT\r\n"

/* The mirror: webmail cut the series to 2 occurrences; Outlook, offline, retitled the 3rd (12-10). */
static int server_rule_vs_outlook_override(struct dav_ical **server, time_t ot, time_t st)
{
    struct dav_cal_override o;
    uint64_t base[DAV_F_COUNT];
    char *v[DAV_C_COUNT];
    bool p[DAV_C_COUNT];

    cal_fps(cal_ical(RSERM("FREQ=WEEKLY;COUNT=5")), base);
    no_cal(v, p);
    p[DAV_C_RULE] = true;
    v[DAV_C_RULE] = "RRULE:FREQ=WEEKLY;COUNT=5";	/* the one Outlook was given */
    memset(&o, 0, sizeof o);
    o.rid = ft_utc(2026, 12, 10, 12, 0);
    o.present[DAV_C_SUMMARY] = true;
    o.values[DAV_C_SUMMARY] = "Z";
    *server = cal_ical(RSERM("FREQ=WEEKLY;COUNT=2"));
    CHECK(cal_merge(*server, v, p, base, &o, 1, NULL, ot, st) == MAPISTORE_SUCCESS);
    return 0;
}

static int test_cal_merge_server_rule_newer(void)
{
    struct dav_ical *server;
    char *out;

    if (server_rule_vs_outlook_override(&server, 100, 200)) return 1;
    out = dav_ical_render(root, server);
    CHECK(strstr(out, "RRULE:FREQ=WEEKLY;COUNT=2\r\n") && !strstr(out, "RECURRENCE-ID") && !strstr(out, "SUMMARY:Z"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] ocorr\xc3\xaancia 2026-12-10: t\xc3\xadtulo Z"));
    return 0;
}

static int test_cal_merge_outlook_override_newer(void)
{
    struct dav_ical *server;
    char *out;

    if (server_rule_vs_outlook_override(&server, 200, 100)) return 1;
    out = dav_ical_render(root, server);
    CHECK(strstr(out, "RRULE:FREQ=WEEKLY;COUNT=5\r\n") && strstr(out, "RECURRENCE-ID;TZID=" SP ":20261210T090000\r\n")
          && strstr(out, "SUMMARY:Z\r\n"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] recorr\xc3\xaancia: FREQ=WEEKLY;COUNT=2"));
    return 0;
}

/* P1: a locked field the server wins anyway is no refusal and no line; one Outlook would write is refused. */
static int test_cal_merge_locked_server_wins_silent(void)
{
    struct dav_ical *server = cal_ical(MEV("Do organizador", "20261125T090000", "20261125T100000"));
    char *v[DAV_C_COUNT];
    bool p[DAV_C_COUNT];
    unsigned locked = 1u << DAV_C_SUMMARY;
    uint64_t base[DAV_F_COUNT];

    cal_fps(cal_ical(MEV("Base", "20261125T090000", "20261125T100000")), base);	/* both changed the subject since */
    no_cal(v, p);
    p[DAV_C_SUMMARY] = p[DAV_C_ALARM] = true;
    v[DAV_C_SUMMARY] = "Antigo";
    v[DAV_C_ALARM] = "10";
    CHECK(dav_cal_merge(root, server, (const char **)v, p, base, NULL, 0, NULL, 100, 200, test_key, sizeof test_key, TODAY, locked)
          == MAPISTORE_SUCCESS);
    CHECK(!strcmp(dav_cfield_get(root, server, dav_ical_master(server), DAV_C_SUMMARY), "Do organizador") && !strcmp(desc_of(server), ""));
    CHECK(!strcmp(dav_cfield_get(root, server, dav_ical_master(server), DAV_C_ALARM), "10"));
    server = cal_ical(MEV("Do organizador", "20261125T090000", "20261125T100000"));
    CHECK(dav_cal_merge(root, server, (const char **)v, p, base, NULL, 0, NULL, 200, 100, test_key, sizeof test_key, TODAY, locked)
          == MAPISTORE_ERR_DENIED);
    return 0;
}

#define XOVA "BEGIN:VEVENT\r\nUID:xs\r\nRECURRENCE-ID;TZID=" SP ":20261203T090000\r\nSUMMARY:Excecao\r\n" \
    "DTSTART;TZID=" SP ":20261203T100000\r\nDTEND;TZID=" SP ":20261203T110000\r\n" \
    "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nDESCRIPTION:Lembrete\r\nEND:VALARM\r\nEND:VEVENT\r\n"

/* I2: an occurrence's reminder off with the series' signal time past (dismiss) writes nothing; before it fires, it goes. */
static int exception_reminder_off(int64_t signal_from_now, char **body)
{
    struct dav_folder *f;
    struct mapistore_message *mm;
    uint64_t mid, emid;
    uint8_t no = 0;
    void *msg, *att, *emb;

    CHECK(!cal_up());
    if (cal_put(WCAL "xd.ics", cal_text(XSER XOVA))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Serie x")));
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, props(1, f->ctx->cal_tags.reminder_signal_time,
                                                 ft_at(((int64_t)time(NULL) + signal_from_now + 11644473600LL) * 10000000LL))) == MAPISTORE_SUCCESS);
    CHECK(B.message.open_attachment(msg, root, 0, &att) == MAPISTORE_SUCCESS);
    CHECK(B.message.open_embedded_message(att, root, &emb, &emid, &mm) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(emb, props(1, f->ctx->cal_tags.reminder_set, &no)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(emb, root) == MAPISTORE_SUCCESS && B.message.save(msg, root) == MAPISTORE_SUCCESS);
    *body = cal_stored("xd.ics");
    backend_down();
    return 0;
}

static int test_cal_exception_dismiss_not_written(void)
{
    char *body;

    if (exception_reminder_off(-3600, &body)) return 1;
    CHECK(!strcmp(body, cal_text(XSER XOVA)));
    if (exception_reminder_off(86400, &body)) return 1;
    CHECK(!strstr(body, "VALARM") && strstr(body, "SUMMARY:Excecao\r\n"));
    return 0;
}

/* P4 (Review Focus 1): a weekly Lisbon series across 2026-03-29, edited from Outlook with an exception after the change. */
static int test_cal_lisbon_series_write(void)
{
    struct dav_folder *f;
    struct mapistore_message *mm;
    struct SRow *row;
    struct AppointmentRecurrencePattern *arp;
    struct dav_ical *with;
    struct mapistore_property_data d[1];
    enum MAPITAGS st_tag[1];
    uint64_t mid;
    uint32_t aid, five = 5;
    size_t len;
    void *msg, *att, *emb;
    char *lis = slurp("cal/tz_lisbon.ics", &len), *text, *body;

    CHECK(!cal_up() && lis);
    if (cal_put(WCAL "lis.ics", lis)) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Weekly Lisboa")));
    /* the pattern Outlook sends: 2026-04-06 (summer time) moved to 10:00 */
    text = talloc_asprintf(root, "%.*sBEGIN:VEVENT\r\nUID:22222222-aaaa-bbbb-cccc-000000000002\r\n"
                           "RECURRENCE-ID;TZID=Europe/Lisbon:20260406T090000\r\nSUMMARY:Weekly Lisboa\r\n"
                           "DTSTART;TZID=Europe/Lisbon:20260406T100000\r\nDTEND;TZID=Europe/Lisbon:20260406T110000\r\n"
                           "END:VEVENT\r\nEND:VCALENDAR\r\n", (int)(strstr(lis, "END:VCALENDAR") - lis), lis);
    CHECK((with = dav_ical_parse(root, text, strlen(text))) && dav_recur_to_mapi(root, with, &arp) == MAPISTORE_SUCCESS);
    CHECK((row = outlook_has(f, mid)) != NULL);
    row_put(row, PidTagSubject, "Weekly Lisboa 2");
    row_put(row, f->ctx->cal_tags.recur, set_AppointmentRecurrencePattern(root, arp));
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS && B.message.purge(msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, row) == MAPISTORE_SUCCESS);
    CHECK(B.message.create_attachment(msg, root, &att, &aid) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(att, props(2, PidTagAttachMethod, &five, PidTagExceptionReplaceTime,
                                                 ft_at(ft_utc(2026, 4, 6, 9, 0)))) == MAPISTORE_SUCCESS);	/* 09:00 WEST, local */
    CHECK(B.message.create_embedded_message(att, root, &emb, &mm) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(emb, props(4, PidTagMessageClass, EXC_CLASS,
                                                 f->ctx->cal_tags.exception_replace_time, ft_at(ft_utc(2026, 4, 6, 8, 0)), f->ctx->cal_tags.start_whole,
                                                 ft_at(ft_utc(2026, 4, 6, 9, 0)), f->ctx->cal_tags.end_whole,
                                                 ft_at(ft_utc(2026, 4, 6, 10, 0)))) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(emb, root) == MAPISTORE_SUCCESS && B.message.save(msg, root) == MAPISTORE_SUCCESS);
    body = cal_stored("lis.ics");
    CHECK(strstr(body, "SUMMARY:Weekly Lisboa 2\r\n") && strstr(body, "DTSTART;TZID=Europe/Lisbon:20260323T090000\r\n"));
    CHECK(strstr(body, "RRULE:FREQ=WEEKLY;COUNT=4\r\n") && strstr(body, "SEQUENCE:0\r\n") && count_of(body, "BEGIN:VTIMEZONE") == 1);
    CHECK(strstr(body, "TZID:Europe/Lisbon\r\nX-LIC-LOCATION:Europe/Lisbon\r\n") && !strstr(body, "GMT Standard Time"));
    CHECK(strstr(body, "RECURRENCE-ID;TZID=Europe/Lisbon:20260406T090000\r\n") && strstr(body, "DTSTART;TZID=Europe/Lisbon:20260406T100000\r\n"));
    /* and read back: 09:00 local before the change is 09:00 UTC */
    st_tag[0] = f->ctx->cal_tags.start_whole;
    CHECK(B.folder.open_message(f, root, mid, false, &msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.get_properties(msg, root, 1, st_tag, d) == MAPISTORE_SUCCESS && ftv(d[0].data) == ft_utc(2026, 3, 23, 9, 0));
    backend_down();
    return 0;
}

/* P4: an all-day event moved a day from Outlook, and an all-day exception: DATE values, no shift. */
static int test_cal_all_day_write(void)
{
    struct dav_folder *f;
    struct mapistore_message *mm;
    struct SRow *row;
    const struct SPropValue *s, *e;
    uint64_t mid;
    uint32_t aid, five = 5;
    uint8_t yes = 1;
    size_t len;
    void *msg, *att, *emb;
    char *ad = slurp("cal/allday.ics", &len), *body;

#define ASER "BEGIN:VEVENT\r\nUID:ax\r\nSUMMARY:Dia\r\nDTSTART;VALUE=DATE:20261203\r\nDTEND;VALUE=DATE:20261204\r\n" \
    "RRULE:FREQ=WEEKLY;COUNT=3\r\nEND:VEVENT\r\n"
#define AOVR "BEGIN:VEVENT\r\nUID:ax\r\nRECURRENCE-ID;VALUE=DATE:20261210\r\nSUMMARY:Feriado\r\nDTSTART;VALUE=DATE:20261210\r\n" \
    "DTEND;VALUE=DATE:20261211\r\nEND:VEVENT\r\n"
    CHECK(!cal_up() && ad);
    if (cal_put(WCAL "ad.ics", ad) || cal_put(WCAL "ax.ics", cal_text(ASER))) return 1;
    CHECK((f = calendar("personal")) && (mid = cal_mid(f, "Natal")));
    CHECK((row = outlook_has(f, mid)) && (s = dav_prop_find(row, f->ctx->cal_tags.start_whole)) && (e = dav_prop_find(row, f->ctx->cal_tags.end_whole)));
    row_put(row, f->ctx->cal_tags.start_whole, ft_at(ftv((void *)&s->value.ft) + 86400 * 10000000LL));
    row_put(row, f->ctx->cal_tags.end_whole, ft_at(ftv((void *)&e->value.ft) + 86400 * 10000000LL));
    if (upload(f, mid, row, MAPISTORE_SUCCESS)) return 1;
    body = cal_stored("ad.ics");
    CHECK(strstr(body, "DTSTART;VALUE=DATE:20261226\r\n") && strstr(body, "DTEND;VALUE=DATE:20261227\r\n") && strstr(body, "TRANSP:TRANSPARENT\r\n"));
    /* an exception of an all-day series (São Paulo dates) */
    CHECK((mid = cal_mid(f, "Dia")) && (row = outlook_has(f, mid)));
    row_put(row, f->ctx->cal_tags.recur, pattern_of(ASER AOVR));
    CHECK(B.folder.open_message(f, root, mid, true, &msg) == MAPISTORE_SUCCESS && B.message.purge(msg) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(msg, row) == MAPISTORE_SUCCESS);
    CHECK(B.message.create_attachment(msg, root, &att, &aid) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(att, props(2, PidTagAttachMethod, &five, PidTagExceptionReplaceTime,
                                                 ft_at(ft_utc(2026, 12, 10, 0, 0)))) == MAPISTORE_SUCCESS);	/* local midnight */
    CHECK(B.message.create_embedded_message(att, root, &emb, &mm) == MAPISTORE_SUCCESS);
    CHECK(B.properties.set_properties(emb, props(6, PidTagMessageClass, EXC_CLASS, PidTagSubject, "Feriado",
                                                 f->ctx->cal_tags.exception_replace_time, ft_at(ft_utc(2026, 12, 10, 3, 0)),
                                                 f->ctx->cal_tags.start_whole, ft_at(ft_utc(2026, 12, 10, 3, 0)),
                                                 f->ctx->cal_tags.end_whole, ft_at(ft_utc(2026, 12, 11, 3, 0)),
                                                 f->ctx->cal_tags.sub_type, &yes)) == MAPISTORE_SUCCESS);
    CHECK(B.message.save(emb, root) == MAPISTORE_SUCCESS && B.message.save(msg, root) == MAPISTORE_SUCCESS);
    body = cal_stored("ax.ics");
    CHECK(strstr(body, "RECURRENCE-ID;VALUE=DATE:20261210\r\n") && strstr(body, "SUMMARY:Feriado\r\n"));
    CHECK(strstr(body, "DTSTART;VALUE=DATE:20261210\r\n") && strstr(body, "DTEND;VALUE=DATE:20261211\r\n"));
    CHECK(strstr(body, "DTSTART;VALUE=DATE:20261203\r\n") && strstr(body, "RRULE:FREQ=WEEKLY;COUNT=3\r\n"));
    backend_down();
    return 0;
}

/* ---- fix round 2 ---- */

static uint64_t ovr_fp_of(struct dav_ical *ic)
{
    struct dav_icomp **ov;
    char *v[DAV_C_COUNT];
    size_t n;
    int f;
    ov = dav_ical_overrides(root, ic, &n);
    for (f = 0; f < DAV_C_COUNT; f++) v[f] = n ? dav_cfield_get(root, ic, ov[0], f) : NULL;
    return dav_cal_override_fp(test_key, sizeof test_key, n ? v : NULL);
}

/* Both cut the series (webmail to 4, retitling the 12-10 exception; Outlook, newer, to 2): Outlook's rule drops 12-10,
   and the server's title of it is kept as a line. */
static int test_cal_merge_dropped_occurrence_line(void)
{
    struct dav_ical *b = cal_ical(RSER("FREQ=WEEKLY;COUNT=5", "X")), *server = cal_ical(RSER("FREQ=WEEKLY;COUNT=4", "Y"));
    struct dav_cal_override o;
    uint64_t base[DAV_F_COUNT], bo = ovr_fp_of(b);
    char *v[DAV_C_COUNT], *out;
    bool p[DAV_C_COUNT];

    cal_fps(b, base);
    no_cal(v, p);
    p[DAV_C_RULE] = true;
    v[DAV_C_RULE] = "RRULE:FREQ=WEEKLY;COUNT=2";
    memset(&o, 0, sizeof o);
    o.rid = ft_utc(2026, 12, 10, 12, 0);
    o.removed = true;	/* not in Outlook's pattern any more */
    CHECK(cal_merge(server, v, p, base, &o, 1, &bo, 200, 100) == MAPISTORE_SUCCESS);
    out = dav_ical_render(root, server);
    CHECK(strstr(out, "RRULE:FREQ=WEEKLY;COUNT=2\r\n") && !strstr(out, "RECURRENCE-ID"));
    CHECK(!strcmp(desc_of(server), "[2026-11-17 conflito] recorr\xc3\xaancia: FREQ=WEEKLY;COUNT=4\n"
                                   "[2026-11-17 conflito] ocorr\xc3\xaancia 2026-12-10: t\xc3\xadtulo Y"));
    return 0;
}

/* I3 (Review Focus 4): Outlook cuts the series; the 12-10 override (an occurrence of the old rule) goes, the 12-11
   one (a Friday, already stale before) stays byte for byte and gets no line. */
#define RORF "BEGIN:VEVENT\r\nUID:rs\r\nRECURRENCE-ID;TZID=" SP ":20261211T090000\r\nSUMMARY:Orfa\r\n" \
    "DTSTART;TZID=" SP ":20261211T090000\r\nDTEND;TZID=" SP ":20261211T100000\r\nEND:VEVENT\r\n"
static int test_cal_merge_rule_change_keeps_orphan(void)
{
    struct dav_ical *b = cal_ical(RSER("FREQ=WEEKLY;COUNT=5", "X") RORF), *server = cal_ical(RSER("FREQ=WEEKLY;COUNT=5", "X") RORF);
    struct dav_cal_override o;
    uint64_t base[DAV_F_COUNT], bo = ovr_fp_of(b);
    char *v[DAV_C_COUNT], *out;
    bool p[DAV_C_COUNT];

    cal_fps(b, base);
    no_cal(v, p);
    p[DAV_C_RULE] = true;
    v[DAV_C_RULE] = "RRULE:FREQ=WEEKLY;COUNT=2";
    memset(&o, 0, sizeof o);
    o.rid = ft_utc(2026, 12, 10, 12, 0);
    o.removed = true;
    CHECK(cal_merge(server, v, p, base, &o, 1, &bo, 200, 100) == MAPISTORE_SUCCESS);
    out = dav_ical_render(root, server);
    CHECK(strstr(out, "RRULE:FREQ=WEEKLY;COUNT=2\r\n") && !strstr(out, "RECURRENCE-ID;TZID=" SP ":20261210") && strstr(out, RORF));
    CHECK(!strcmp(desc_of(server), ""));
    return 0;
}

/* Someone else's meeting: the organizer cut the series and retitled 12-10; Outlook's (older) title of it, a field it
   may not write, is not written and gets no line; the override, stale since the organizer's cut, stays (Focus 4). */
static int test_cal_merge_locked_dropped_no_line(void)
{
    struct dav_ical *b = cal_ical(RSER("FREQ=WEEKLY;COUNT=5", "X")), *server = cal_ical(RSER("FREQ=WEEKLY;COUNT=2", "Y"));
    struct dav_cal_override o;
    uint64_t base[DAV_F_COUNT], bo = ovr_fp_of(b);
    char *v[DAV_C_COUNT], *out;
    bool p[DAV_C_COUNT];
    unsigned locked = 1u << DAV_C_SUMMARY | 1u << DAV_C_LOCATION | 1u << DAV_C_WHEN | 1u << DAV_C_RULE;

    cal_fps(b, base);
    no_cal(v, p);
    p[DAV_C_RULE] = true;
    v[DAV_C_RULE] = "RRULE:FREQ=WEEKLY;COUNT=5";
    memset(&o, 0, sizeof o);
    o.rid = ft_utc(2026, 12, 10, 12, 0);
    o.present[DAV_C_SUMMARY] = true;
    o.values[DAV_C_SUMMARY] = "Z";
    CHECK(dav_cal_merge(root, server, (const char **)v, p, base, &o, 1, &bo, 100, 200, test_key, sizeof test_key, TODAY, locked)
          == MAPISTORE_SUCCESS);
    out = dav_ical_render(root, server);
    CHECK(strstr(out, "RRULE:FREQ=WEEKLY;COUNT=2\r\n") && strstr(out, "RECURRENCE-ID") && strstr(out, "SUMMARY:Y\r\n") && !strstr(out, "SUMMARY:Z"));
    CHECK(!strcmp(desc_of(server), ""));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s <fixture dir> <vcf dir> <carddav_fake.py>\n", argv[0]);
        return 2;
    }
    root = talloc_new(NULL);
    fixture = argv[1];
    vcf_dir = argv[2];
    carddav_fake = argv[3];
    if (mkdir(fixture, 0700) && access(fixture, W_OK)) return 2;
    if (test_inert_when_unconfigured() || test_settings_key_file() || test_backend_registers() || test_cred_refcount()
        || test_vcard_roundtrip_untouched() || test_vcard_folding_utf8() || test_vcard_escape()
        || test_vcard_set_keeps_unknown() || test_vlist_parse()
        || test_vcard_trailing_data_rejected() || test_map_contact_full() || test_map_props_to_fields_roundtrip()
        || test_field_set_no_line_injection() || test_map_list_members() || test_map_list_empty() || test_photo_cap()
        || test_http_list_books() || test_http_list_calendars() || test_http_mkcalendar()
        || test_http_calendar_multiget() || test_http_calendar_sync_token() || test_http_user_addresses() || test_http_freebusy() || test_http_sync_incremental() || test_http_sync_invalid_token_full()
        || test_http_put_if_match_412() || test_http_put_if_none_match_exists() || test_http_sogo_fixtures() || test_href_norm()
        || test_http_hrefs_under_book() || test_http_401_denied()
        || test_http_timeout_conn_refused() || test_fpstore_memory() || test_list_contexts_books()
        || test_list_contexts_sogo_down_keeps() || test_contents_table_contacts_and_lists() || test_contents_table_sort_and_restrict()
        || test_open_contact_props_and_photo() || test_ics_incremental() || test_ics_token_invalid_no_dup_mids()
        || test_fp_written_on_read() || test_deletion_reaches_every_client()
        || test_merge_only_outlook() || test_merge_only_server() || test_merge_both_outlook_newer_note()
        || test_merge_both_server_newer_note() || test_merge_no_base_note() || test_merge_members_sets()
        || test_merge_keeps_unknown_lines() || test_fp_keyed() || test_save_new_contact_put()
        || test_save_concurrent_edit_merged() || test_save_412_three_times_conflict()
        || test_save_after_remote_delete_recreates() || test_delete_after_remote_edit_survives()
        || test_move_out_after_offline_delete()
        || test_folder_create_rename_delete() || test_delete_personal_denied() || test_stale_client_never_reverts()
        || test_books_are_subfolders() || test_second_save_same_handle() || test_offline_save_reopened_without_pcl()
        || test_ical_roundtrip_identical() || test_ical_set_only_touched() || test_ical_long_value_folded_utf8()
        || test_ical_master_and_overrides() || test_ical_malformed()
        || test_tz_sao_paulo_now() || test_tz_sao_paulo_2018_dst() || test_tz_lisbon_both_sides() || test_tz_windows_map()
        || test_tz_definition_roundtrip() || test_tz_daylight_until_no_phantom() || test_tz_all_day_no_shift()
        || test_recur_daily_count() || test_recur_weekly_mo_we_fr_until() || test_recur_monthly_day_15()
        || test_recur_monthly_second_tuesday() || test_recur_monthly_last_friday() || test_recur_yearly()
        || test_recur_no_end() || test_recur_exdate_and_override() || test_recur_override_fields()
        || test_recur_lisbon_dst_series() || test_recur_unsupported() || test_recur_orphan_override()
        || test_recur_daily_since_2010_fast() || test_recur_far_orphan_override() || test_recur_stale_exdate_kept()
        || test_cal_props_single() || test_cal_props_all_day_three_days() || test_cal_props_series()
        || test_cal_subject_from_normalized() || test_cal_props_unsupported_series() || test_cal_props_unexpandable_series() || test_cal_props_invite() || test_cal_response() || test_cal_set_attendees() || test_cal_goid_roundtrip() || test_cal_is_user()
        || test_cal_busy_table() || test_cal_alarm_only_display_mapped() || test_cal_fields_roundtrip()
        || test_cal_fields_strip_body_line() || test_cal_fields_set_when_and_rule() || test_cal_fix_round1() || test_cal_fix_round2()
        || test_poll_reports_contents_and_books() || test_sync_throttled_until_poll() || test_poll_reports_server_back()
        || test_cal_list_contexts() || test_cal_contents_rows() || test_cal_ics_incremental() || test_cal_poll_reports() || test_tasks_split_and_props() || test_tasks_save()
        || test_cal_fp_rows_written() || test_cal_sogo_down_keeps() || test_cal_bad_url_keeps_contacts()
        || test_cal_attendees_recipients() || test_cal_exception_attachments() || test_http_date() || test_deletion_from_index() || test_cal_embedded_message_props()
        || test_cal_save_new_put() || test_cal_save_patch_only_touched() || test_cal_merge_move_vs_rename()
        || test_cal_merge_both_move_newer_wins_line() || test_cal_merge_rule_vs_override_rule_newer()
        || test_cal_merge_rule_vs_override_override_newer() || test_cal_merge_no_base() || test_cal_outlook_exception_sequence() || test_cal_save_exception_from_outlook() || test_cal_exception_concurrent_edit_line()
        || test_cal_windows_tzid_kept() || test_cal_invite_time_change_denied() || test_cal_accept_delete_recreate() || test_cal_online_answer_create_first() || test_cal_online_answer_alias_bounded() || test_cal_invite_reminder_allowed() || test_cal_unsupported_series_body_edit()
        || test_cal_dismiss_acknowledged() || test_cal_dismiss_without_signal() || test_cal_series_reminder_after_dismiss() || test_cal_reminder_off_before_fire_written()
        || test_cal_delete_after_remote_edit_survives() || test_cal_calendar_create_rename_delete() || test_cal_sequence_bump()
        || test_cal_table_reload_reads_edit()
        || test_cal_merge_server_rule_newer() || test_cal_merge_outlook_override_newer() || test_cal_merge_locked_server_wins_silent()
        || test_cal_exception_dismiss_not_written() || test_cal_lisbon_series_write() || test_cal_all_day_write()
        || test_cal_merge_dropped_occurrence_line() || test_cal_merge_rule_change_keeps_orphan() || test_cal_merge_locked_dropped_no_line()) {
        fake_stop();
        return 1;
    }
    printf("dav backend smoke: ok\n");
    talloc_free(root);
    return 0;
}
