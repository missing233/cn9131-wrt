#ifndef SWITCHD_UBUS_SV_H
#define SWITCHD_UBUS_SV_H
#include "sv.h"
#include <libubox/blobmsg.h>
sv *blob_attr_sv(struct blob_attr *a);
sv *blob_msg_sv(struct blob_attr *msg);      /* ubus method arguments / replies (table members) */
void sv_blob_add(struct blob_buf *b, const char *name, sv *v);
void sv_blob_fill(struct blob_buf *b, sv *obj);
#endif
