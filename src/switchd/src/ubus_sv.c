/* blobmsg <-> sv (target, libubox). Empty tables go out as arrays, as luci.jsonc does. */
#include "ubus_sv.h"
#include <math.h>
#include <stdint.h>

sv *blob_attr_sv(struct blob_attr *a)
{
	switch (blobmsg_type(a)) {
	case BLOBMSG_TYPE_TABLE: {
		sv *o = sv_obj();
		struct blob_attr *cur; size_t rem;
		blobmsg_for_each_attr(cur, a, rem) sv_set(o, blobmsg_name(cur), blob_attr_sv(cur));
		return o;
	}
	case BLOBMSG_TYPE_ARRAY: {
		sv *r = sv_arr();
		struct blob_attr *cur; size_t rem;
		blobmsg_for_each_attr(cur, a, rem) sv_push(r, blob_attr_sv(cur));
		return r;
	}
	case BLOBMSG_TYPE_STRING: return sv_str(blobmsg_get_string(a));
	case BLOBMSG_TYPE_INT8: return sv_bool(blobmsg_get_bool(a));
	case BLOBMSG_TYPE_INT16: return sv_num((int16_t)blobmsg_get_u16(a));
	case BLOBMSG_TYPE_INT32: return sv_num((int32_t)blobmsg_get_u32(a));
	case BLOBMSG_TYPE_INT64: return sv_num((double)(int64_t)blobmsg_get_u64(a));
	case BLOBMSG_TYPE_DOUBLE: return sv_num(blobmsg_get_double(a));
	default: return sv_nil();
	}
}
sv *blob_msg_sv(struct blob_attr *msg)
{
	sv *o = sv_obj();
	if (!msg) return o;
	struct blob_attr *cur; size_t rem;
	blob_for_each_attr(cur, msg, rem) sv_set(o, blobmsg_name(cur), blob_attr_sv(cur));
	return o;
}
void sv_blob_add(struct blob_buf *b, const char *name, sv *v)
{
	if (sv_isnil(v)) return;
	switch (v->t) {
	case SV_BOOL: blobmsg_add_u8(b, name, (uint8_t)v->u.b); break;
	case SV_NUM: {
		double n = v->u.n;
		if (floor(n) == n && n >= INT32_MIN && n <= INT32_MAX) blobmsg_add_u32(b, name, (uint32_t)(int32_t)n);
		else if (floor(n) == n && fabs(n) < 9007199254740992.0) blobmsg_add_u64(b, name, (uint64_t)(int64_t)n);
		else blobmsg_add_double(b, name, n);
		break;
	}
	case SV_STR: blobmsg_add_string(b, name, v->u.s.p); break;
	case SV_ARR: {
		void *c = blobmsg_open_array(b, name);
		for (int i = 0; i < v->u.a.n; i++) sv_blob_add(b, NULL, v->u.a.v[i]);
		blobmsg_close_array(b, c);
		break;
	}
	case SV_OBJ: {
		void *c;
		if (v->u.o.n == 0) { c = blobmsg_open_array(b, name); blobmsg_close_array(b, c); break; }
		c = blobmsg_open_table(b, name);
		for (int i = 0; i < v->u.o.n; i++) sv_blob_add(b, v->u.o.k[i], v->u.o.v[i]);
		blobmsg_close_table(b, c);
		break;
	}
	default: break;
	}
}
void sv_blob_fill(struct blob_buf *b, sv *obj)
{
	blob_buf_init(b, 0);
	if (sv_is(obj, SV_OBJ)) for (int i = 0; i < obj->u.o.n; i++) sv_blob_add(b, obj->u.o.k[i], obj->u.o.v[i]);
}
