/*
   OpenChange Storage Abstraction Layer library

   Table restrictions and sort orders evaluated row by row, for backends whose store
   cannot run them (IMAP folders, DAV books and calendars).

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

#include "mapiproxy/libmapistore/mapistore.h"
#include "mapiproxy/libmapistore/mapistore_errors.h"
#include "libmapi/libmapi_private.h"

/* <0, 0, >0 for values of property type `type`; strings case-insensitive. */
static int compare_values(uint16_t type, const void *a, const void *b)
{
	switch (type) {
	case PT_LONG: {
		uint32_t x = *(const uint32_t *) a, y = *(const uint32_t *) b;
		return x < y ? -1 : x > y;
	}
	case PT_I8: {
		uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;
		return x < y ? -1 : x > y;
	}
	case PT_BOOLEAN:
		return (int) *(const uint8_t *) a - (int) *(const uint8_t *) b;
	case PT_SYSTIME: {
		const struct FILETIME *x = a, *y = b;
		uint64_t u = ((uint64_t) x->dwHighDateTime << 32) | x->dwLowDateTime;
		uint64_t v = ((uint64_t) y->dwHighDateTime << 32) | y->dwLowDateTime;
		return u < v ? -1 : u > v;
	}
	case PT_UNICODE:
	case PT_STRING8:
		return strcasecmp(a, b);
	case PT_BINARY: {
		const struct Binary_r *x = a, *y = b;
		int c = memcmp(x->lpb, y->lpb, x->cb < y->cb ? x->cb : y->cb);
		return c ? c : (x->cb < y->cb ? -1 : x->cb > y->cb);
	}
	default:
		return 0;
	}
}

/* The value a restriction compares against, as a row value is given. */
static const void *restriction_value(const struct mapi_SPropValue *p, struct Binary_r *bin)
{
	switch (p->ulPropTag & 0xFFFF) {
	case PT_LONG:		return &p->value.l;
	case PT_I8:		return &p->value.d;
	case PT_BOOLEAN:	return &p->value.b;
	case PT_SYSTIME:	return &p->value.ft;
	case PT_UNICODE:	return p->value.lpszW;
	case PT_STRING8:	return p->value.lpszA;
	case PT_BINARY:
		bin->cb = p->value.bin.cb;
		bin->lpb = p->value.bin.lpb;
		return bin;
	default:		return NULL;
	}
}

static bool is_string_tag(uint32_t tag)
{
	return (tag & 0xFFFF) == PT_UNICODE || (tag & 0xFFFF) == PT_STRING8;
}

static bool contains(const char *hay, const char *needle, uint32_t fuzzy)
{
	size_t hl = strlen(hay), nl = strlen(needle), i;
	bool icase = fuzzy & 0x00010000;	/* FL_IGNORECASE */

	switch (fuzzy & 0xFFFF) {
	case 0:	/* FL_FULLSTRING */
		return (icase ? strcasecmp(hay, needle) : strcmp(hay, needle)) == 0;
	case 2:	/* FL_PREFIX */
		return nl <= hl && (icase ? strncasecmp(hay, needle, nl) : strncmp(hay, needle, nl)) == 0;
	default: /* FL_SUBSTRING */
		for (i = 0; i + nl <= hl; i++) {
			if ((icase ? strncasecmp(hay + i, needle, nl) : strncmp(hay + i, needle, nl)) == 0) {
				return true;
			}
		}
		return nl == 0;
	}
}

static bool matches(TALLOC_CTX *mem_ctx, mapistore_row_value_fn value, void *priv, uint32_t row,
		    const struct mapi_SRestriction *r, int depth)
{
	struct Binary_r	bin;
	const void	*want;
	void		*have;
	uint16_t	i;
	int		c;

	if (!r || depth > 16) {
		return true;
	}
	switch (r->rt) {
	case RES_AND:
		for (i = 0; i < r->res.resAnd.cRes; i++) {
			if (!matches(mem_ctx, value, priv, row, (const struct mapi_SRestriction *) &r->res.resAnd.res[i], depth + 1)) return false;
		}
		return true;
	case RES_OR:
		for (i = 0; i < r->res.resOr.cRes; i++) {
			if (matches(mem_ctx, value, priv, row, (const struct mapi_SRestriction *) &r->res.resOr.res[i], depth + 1)) return true;
		}
		return r->res.resOr.cRes == 0;
	case RES_NOT:
		return !matches(mem_ctx, value, priv, row, (const struct mapi_SRestriction *) &r->res.resNot.res, depth + 1);
	case RES_COMMENT:
		/* a comment holds a restriction or none ([MS-OXCDATA] 2.12.11) */
		return !r->res.resComment.RestrictionPresent || !r->res.resComment.Restriction.res ||
		       matches(mem_ctx, value, priv, row, (const struct mapi_SRestriction *) r->res.resComment.Restriction.res, depth + 1);
	case RES_EXIST:
		return value(mem_ctx, priv, row, r->res.resExist.ulPropTag) != NULL;
	case RES_BITMASK:
		have = value(mem_ctx, priv, row, r->res.resBitmask.ulPropTag);
		if (!have || (r->res.resBitmask.ulPropTag & 0xFFFF) != PT_LONG) {
			return r->res.resBitmask.relMBR == BMR_EQZ;
		}
		return ((*(uint32_t *) have & r->res.resBitmask.ulMask) == 0) == (r->res.resBitmask.relMBR == BMR_EQZ);
	case RES_CONTENT:
		/* Both sides strings of the tag's type, or the value would be read as the wrong member. */
		if (!is_string_tag(r->res.resContent.ulPropTag) ||
		    (r->res.resContent.ulPropTag & 0xFFFF) != (r->res.resContent.lpProp.ulPropTag & 0xFFFF)) {
			break;
		}
		want = restriction_value(&r->res.resContent.lpProp, &bin);
		if (!want) {
			break;
		}
		have = value(mem_ctx, priv, row, r->res.resContent.ulPropTag);
		if (!have) {
			return false;
		}
		return contains(have, want, r->res.resContent.fuzzy);
	case RES_PROPERTY:
		if ((r->res.resProperty.ulPropTag & 0xFFFF) != (r->res.resProperty.lpProp.ulPropTag & 0xFFFF)) {
			break;
		}
		want = restriction_value(&r->res.resProperty.lpProp, &bin);
		if (!want) {
			break;
		}
		have = value(mem_ctx, priv, row, r->res.resProperty.ulPropTag);
		if (!have) {
			return r->res.resProperty.relop == 5; /* RELOP_NE */
		}
		c = compare_values(r->res.resProperty.ulPropTag & 0xFFFF, have, want);
		switch (r->res.resProperty.relop) {
		case 0: return c < 0;	/* RELOP_LT */
		case 1: return c <= 0;	/* RELOP_LE */
		case 2: return c > 0;	/* RELOP_GT */
		case 3: return c >= 0;	/* RELOP_GE */
		case 4: return c == 0;	/* RELOP_EQ */
		case 5: return c != 0;	/* RELOP_NE */
		default: break;
		}
		break;
	default:
		break;
	}
	OC_DEBUG(3, "mapistore: restriction type %u not supported; rows are not filtered by it\n", r->rt);
	return true;
}

static bool supported(const struct mapi_SRestriction *r, int depth)
{
	uint16_t i;

	if (!r || depth > 16) return false;
	switch (r->rt) {
	case RES_AND:
		for (i = 0; i < r->res.resAnd.cRes; i++)
			if (!supported((const struct mapi_SRestriction *) &r->res.resAnd.res[i], depth + 1)) return false;
		return true;
	case RES_OR:
		for (i = 0; i < r->res.resOr.cRes; i++)
			if (!supported((const struct mapi_SRestriction *) &r->res.resOr.res[i], depth + 1)) return false;
		return true;
	case RES_NOT:
		return supported((const struct mapi_SRestriction *) &r->res.resNot.res, depth + 1);
	case RES_COMMENT:
		return !r->res.resComment.RestrictionPresent || !r->res.resComment.Restriction.res ||
		       supported((const struct mapi_SRestriction *) r->res.resComment.Restriction.res, depth + 1);
	case RES_EXIST:
		return true;
	case RES_BITMASK:
		return (r->res.resBitmask.ulPropTag & 0xFFFF) == PT_LONG;
	case RES_CONTENT:
		return is_string_tag(r->res.resContent.ulPropTag) &&
		       (r->res.resContent.ulPropTag & 0xFFFF) == (r->res.resContent.lpProp.ulPropTag & 0xFFFF);
	case RES_PROPERTY: {
		struct Binary_r bin;
		return (r->res.resProperty.ulPropTag & 0xFFFF) == (r->res.resProperty.lpProp.ulPropTag & 0xFFFF) &&
		       r->res.resProperty.relop <= 5 && restriction_value(&r->res.resProperty.lpProp, &bin) != NULL;
	}
	default:
		return false;
	}
}

/**
   \details Whether mapistore_row_matches evaluates every term of `r` (none is taken as a match for want of support).
 */
_PUBLIC_ bool mapistore_restriction_supported(const struct mapi_SRestriction *r)
{
	return supported(r, 0);
}

/**
   \details Whether row `row` matches `r`, reading row values through `value`. Unsupported
   restrictions match (and are logged): showing a row too many beats an empty table.
 */
_PUBLIC_ bool mapistore_row_matches(TALLOC_CTX *mem_ctx, mapistore_row_value_fn value, void *priv, uint32_t row,
				    const struct mapi_SRestriction *r)
{
	return matches(mem_ctx, value, priv, row, r, 0);
}

struct sort_key {
	uint32_t	row;
	void		**values;
};

static const struct SSortOrder	*sort_spec;
static uint16_t			sort_spec_count;

static int sort_cmp(const void *a, const void *b)
{
	const struct sort_key	*x = a, *y = b;
	uint16_t		i;

	for (i = 0; i < sort_spec_count; i++) {
		const void *u = x->values[i], *v = y->values[i];
		int c = (!u || !v) ? (u ? 1 : v ? -1 : 0) : compare_values(sort_spec[i].ulPropTag & 0xFFFF, u, v);

		if (c) {
			return sort_spec[i].ulOrder == TABLE_SORT_DESCEND ? -c : c;
		}
	}
	return x->row < y->row ? -1 : x->row > y->row; /* stable */
}

/**
   \details Sort `rows` (row numbers, `count` of them) in place by `sort` (`sort_count` keys),
   reading values through `value`. Rows without a value sort first; ties keep their order.
 */
_PUBLIC_ enum mapistore_error mapistore_rows_sort(uint32_t *rows, uint32_t count, const struct SSortOrder *sort,
						  uint16_t sort_count, mapistore_row_value_fn value, void *priv)
{
	TALLOC_CTX	*tmp;
	struct sort_key	*keys;
	uint32_t	i;
	uint16_t	k;

	if (!sort_count || count < 2) {
		return MAPISTORE_SUCCESS;
	}
	tmp = talloc_new(NULL);
	keys = talloc_array(tmp, struct sort_key, count);
	if (!keys) {
		talloc_free(tmp);
		return MAPISTORE_ERR_NO_MEMORY;
	}
	for (i = 0; i < count; i++) {
		keys[i].row = rows[i];
		keys[i].values = talloc_array(keys, void *, sort_count);
		if (!keys[i].values) {
			talloc_free(tmp);
			return MAPISTORE_ERR_NO_MEMORY;
		}
		for (k = 0; k < sort_count; k++) {
			keys[i].values[k] = value(keys, priv, rows[i], sort[k].ulPropTag);
		}
	}
	/* qsort has no context argument; the C worker runs mapistore on one thread. */
	sort_spec = sort;
	sort_spec_count = sort_count;
	qsort(keys, count, sizeof keys[0], sort_cmp);
	for (i = 0; i < count; i++) {
		rows[i] = keys[i].row;
	}
	talloc_free(tmp);
	return MAPISTORE_SUCCESS;
}
