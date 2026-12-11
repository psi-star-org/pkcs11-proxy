/* Pointer-free, bounded attribute templates for protocol version 4.
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include "gck-rpc-private.h"
#include <limits.h>
#include <string.h>

#define MAX_ATTRIBUTES 65536U
#define MAX_VALUE (16U * 1024U * 1024U)
enum { RAW, ULONG_VALUE, ULONG_ARRAY, TEMPLATE };

static int attribute_kind(CK_ATTRIBUTE_TYPE type)
{
	if (type == CKA_WRAP_TEMPLATE || type == CKA_UNWRAP_TEMPLATE || type == CKA_DERIVE_TEMPLATE)
		return TEMPLATE;
	if (type == CKA_ALLOWED_MECHANISMS) return ULONG_ARRAY;
	return gck_rpc_has_ulong_parameter(type) ? ULONG_VALUE : RAW;
}

static int valid_template(CK_ATTRIBUTE_PTR attrs, CK_ULONG count, unsigned depth)
{
	if (depth > 8 || count > MAX_ATTRIBUTES || (count && !attrs)) return 0;
	for (CK_ULONG i = 0; i < count; ++i) {
		if (attrs[i].ulValueLen > MAX_VALUE || (attrs[i].ulValueLen && !attrs[i].pValue)) return 0;
		if (attribute_kind(attrs[i].type) == TEMPLATE &&
		    (attrs[i].ulValueLen % sizeof(CK_ATTRIBUTE) ||
		     !valid_template(attrs[i].pValue, attrs[i].ulValueLen / sizeof(CK_ATTRIBUTE), depth + 1)))
			return 0;
	}
	return 1;
}

int gck_rpc_attributes_valid(CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
	return valid_template(attrs, count, 0);
}

static int write_attributes(GckRpcMessage *msg, CK_ATTRIBUTE_PTR attrs, CK_ULONG count,
	int buffers, unsigned depth)
{
	if (depth > 8 || count > MAX_ATTRIBUTES || (count && !attrs)) return 0;
	if (!egg_buffer_add_uint32(&msg->buffer, count)) return 0;
	for (CK_ULONG i = 0; i < count; ++i) {
		CK_ATTRIBUTE *attr = attrs + i;
		int kind = attribute_kind(attr->type);
		int present = attr->pValue && attr->ulValueLen != CK_UNAVAILABLE_INFORMATION;
		uint64_t length = buffers && !present ? 0 : attr->ulValueLen;
		if (!buffers && attr->ulValueLen == CK_UNAVAILABLE_INFORMATION) length = UINT64_MAX;
		else if (kind == TEMPLATE) {
			if (length % sizeof(CK_ATTRIBUTE)) return 0;
			length /= sizeof(CK_ATTRIBUTE);
		} else if (kind == ULONG_ARRAY) {
			if (length % sizeof(CK_ULONG)) return 0;
			length /= sizeof(CK_ULONG);
		} else if (kind == ULONG_VALUE) {
			/* Preserve malformed scalar lengths for the module to validate. */
			if (length == sizeof(CK_ULONG)) length = 1;
			else kind = RAW;
		}
		if (!egg_buffer_add_uint64(&msg->buffer, attr->type) ||
		    !egg_buffer_add_byte(&msg->buffer, kind) ||
		    !egg_buffer_add_uint64(&msg->buffer, length) ||
		    !egg_buffer_add_byte(&msg->buffer, present)) return 0;
		if (!present) continue;
		if (kind == TEMPLATE) {
			if (!write_attributes(msg, attr->pValue, length, buffers, depth + 1)) return 0;
		} else if (!buffers) {
			if (kind == ULONG_VALUE || kind == ULONG_ARRAY) {
				for (uint64_t j = 0; j < length; ++j) {
					CK_ULONG value;
					memcpy(&value, (unsigned char *)attr->pValue + j * sizeof(value), sizeof(value));
					if (!egg_buffer_add_uint64(&msg->buffer, value)) return 0;
				}
			} else if (length > MAX_VALUE ||
			           !egg_buffer_append(&msg->buffer, attr->pValue, length)) return 0;
		}
	}
	return 1;
}

int gck_rpc_attributes_write(GckRpcMessage *msg, CK_ATTRIBUTE_PTR attrs, CK_ULONG count, int buffers)
{
	if (!gck_rpc_message_verify_part(msg, buffers ? "fA" : "aA")) return 0;
	return write_attributes(msg, attrs, count, buffers, 0);
}

static CK_RV read_attributes(GckRpcMessage *msg, CK_ATTRIBUTE_PTR *attrs, CK_ULONG_PTR count,
	int buffers, GckRpcAllocator allocate, void *context, unsigned depth)
{
	uint32_t n;
	if (depth > 8 || !egg_buffer_get_uint32(&msg->buffer, msg->parsed, &msg->parsed, &n) ||
	    n > MAX_ATTRIBUTES || n > (msg->buffer.len - msg->parsed) / 18) return CKR_DEVICE_ERROR;
	*count = n;
	*attrs = n ? allocate(context, n * sizeof(CK_ATTRIBUTE)) : NULL;
	if (n && !*attrs) return CKR_HOST_MEMORY;
	for (uint32_t i = 0; i < n; ++i) {
		uint64_t type, length, value;
		unsigned char kind, present;
		size_t bytes;
		CK_ATTRIBUTE *attr = *attrs + i;
		memset(attr, 0, sizeof(*attr));
		if (!egg_buffer_get_uint64(&msg->buffer, msg->parsed, &msg->parsed, &type) ||
		    type > ULONG_MAX ||
		    !egg_buffer_get_byte(&msg->buffer, msg->parsed, &msg->parsed, &kind) ||
		    !egg_buffer_get_uint64(&msg->buffer, msg->parsed, &msg->parsed, &length) ||
		    !egg_buffer_get_byte(&msg->buffer, msg->parsed, &msg->parsed, &present) ||
		    present > 1 || kind > TEMPLATE) return CKR_DEVICE_ERROR;
		attr->type = type;
		if (kind != attribute_kind(type) && !(kind == RAW && attribute_kind(type) == ULONG_VALUE))
			return CKR_DEVICE_ERROR;
		if (length == UINT64_MAX) {
			if (present) return CKR_DEVICE_ERROR;
			attr->ulValueLen = CK_UNAVAILABLE_INFORMATION;
			continue;
		}
		if (length > MAX_VALUE ||
		    (kind == ULONG_VALUE && length != 1) ||
		    ((kind == TEMPLATE || kind == ULONG_ARRAY) && length > MAX_ATTRIBUTES))
			return CKR_DEVICE_ERROR;
		bytes = length * (kind == TEMPLATE ? sizeof(CK_ATTRIBUTE) :
			(kind == ULONG_VALUE || kind == ULONG_ARRAY ? sizeof(CK_ULONG) : 1));
		attr->ulValueLen = bytes;
		if (!present) continue;
		if (kind == TEMPLATE) {
			CK_ULONG nested_count;
			CK_RV result = read_attributes(msg, (CK_ATTRIBUTE_PTR *)&attr->pValue, &nested_count,
				buffers, allocate, context, depth + 1);
			if (result != CKR_OK || nested_count != length) return CKR_DEVICE_ERROR;
			continue;
		}
		if (!buffers && (kind == RAW ? length : length * 8) > msg->buffer.len - msg->parsed)
			return CKR_DEVICE_ERROR;
		attr->pValue = allocate(context, bytes ? bytes : 1);
		if (!attr->pValue) return CKR_HOST_MEMORY;
		memset(attr->pValue, 0, bytes);
		if (buffers) continue;
		if (kind == ULONG_VALUE || kind == ULONG_ARRAY) {
			for (uint64_t j = 0; j < length; ++j) {
				CK_ULONG native;
				if (!egg_buffer_get_uint64(&msg->buffer, msg->parsed, &msg->parsed, &value) ||
				    value > ULONG_MAX) return CKR_DEVICE_ERROR;
				native = value;
				memcpy((unsigned char *)attr->pValue + j * sizeof(native), &native, sizeof(native));
			}
		} else {
			if (bytes) memcpy(attr->pValue, msg->buffer.buf + msg->parsed, bytes);
			msg->parsed += bytes;
		}
	}
	return CKR_OK;
}

CK_RV gck_rpc_attributes_read(GckRpcMessage *msg, CK_ATTRIBUTE_PTR *attrs, CK_ULONG_PTR count,
	int buffers, GckRpcAllocator allocate, void *context)
{
	if (!gck_rpc_message_verify_part(msg, buffers ? "fA" : "aA")) return CKR_DEVICE_ERROR;
	return read_attributes(msg, attrs, count, buffers, allocate, context, 0);
}

typedef struct Allocation {
	struct Allocation *next;
	unsigned char data[];
} Allocation;

static void *output_allocate(void *context, size_t size)
{
	Allocation **head = context, *block = malloc(sizeof(*block) + size);
	if (!block) return NULL;
	block->next = *head;
	*head = block;
	return block->data;
}

static CK_RV copy_attributes(CK_ATTRIBUTE_PTR target, CK_ATTRIBUTE_PTR source, CK_ULONG count, unsigned depth)
{
	CK_RV result = CKR_OK;
	if (depth > 8) return CKR_DEVICE_ERROR;
	for (CK_ULONG i = 0; i < count; ++i) {
		CK_ULONG capacity = target[i].ulValueLen;
		if (target[i].type != source[i].type) return CKR_DEVICE_ERROR;
		target[i].ulValueLen = source[i].ulValueLen;
		if (!target[i].pValue || source[i].ulValueLen == CK_UNAVAILABLE_INFORMATION) continue;
		if (capacity < source[i].ulValueLen) {
			result = CKR_BUFFER_TOO_SMALL;
		} else if (source[i].pValue) {
			if (attribute_kind(source[i].type) == TEMPLATE) {
				CK_RV nested = copy_attributes(target[i].pValue, source[i].pValue,
					source[i].ulValueLen / sizeof(CK_ATTRIBUTE), depth + 1);
				if (nested != CKR_OK) result = nested;
			} else memcpy(target[i].pValue, source[i].pValue, source[i].ulValueLen);
		}
	}
	return result;
}

CK_RV gck_rpc_attributes_read_output(GckRpcMessage *msg, CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
	Allocation *allocated = NULL, *next;
	CK_ATTRIBUTE_PTR result_attrs;
	CK_ULONG result_count;
	CK_RV result = gck_rpc_attributes_read(msg, &result_attrs, &result_count, 0,
		output_allocate, &allocated);
	if (result == CKR_OK)
		result = result_count == count ? copy_attributes(attrs, result_attrs, count, 0) : CKR_DEVICE_ERROR;
	while (allocated) {
		next = allocated->next;
		free(allocated);
		allocated = next;
	}
	return result;
}
