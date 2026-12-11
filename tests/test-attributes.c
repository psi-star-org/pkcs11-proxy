#include "gck-rpc-private.h"
#include <stdio.h>
#include <string.h>

#define CHECK(C) do { if (!(C)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #C); exit(1); } } while (0)
void gck_rpc_log(const char *format, ...) { (void)format; }
typedef struct { void *blocks[64]; size_t count; } Allocations;
static void *allocate(void *context, size_t size)
{
	Allocations *allocations = context;
	void *block = calloc(1, size);
	CHECK(allocations->count < 64);
	allocations->blocks[allocations->count++] = block;
	return block;
}
static void clear(Allocations *allocations)
{
	while (allocations->count) free(allocations->blocks[--allocations->count]);
}

int main(void)
{
	CK_ULONG parameter = CKP_ML_KEM_1024;
	CK_MECHANISM_TYPE allowed[] = {CKM_AES_GCM, CKM_ML_KEM, CKM_ECDH1_DERIVE};
	CK_BYTE label[] = {0, 0xff, 2, 0, 5};
	CK_ATTRIBUTE nested[] = {
		{CKA_LABEL, label, sizeof(label)}, {CKA_PARAMETER_SET, &parameter, sizeof(parameter)}
	};
	CK_ATTRIBUTE input[] = {
		{CKA_WRAP_TEMPLATE, nested, sizeof(nested)},
		{CKA_ALLOWED_MECHANISMS, allowed, sizeof(allowed)},
		{CKA_VALUE, NULL, CK_UNAVAILABLE_INFORMATION}
	};
	CK_BYTE output_label[sizeof(label)];
	CK_ULONG output_parameter = 0;
	CK_MECHANISM_TYPE output_allowed[3] = {0};
	CK_ATTRIBUTE output_nested[] = {
		{CKA_LABEL, output_label, sizeof(output_label)},
		{CKA_PARAMETER_SET, &output_parameter, sizeof(output_parameter)}
	};
	CK_ATTRIBUTE output[] = {
		{CKA_WRAP_TEMPLATE, output_nested, sizeof(output_nested)},
		{CKA_ALLOWED_MECHANISMS, output_allowed, sizeof(output_allowed)},
		{CKA_VALUE, NULL, 0}
	};
	GckRpcMessage *msg = gck_rpc_message_new(realloc);
	Allocations allocations = {{0}, 0};
	CK_ATTRIBUTE_PTR decoded, decoded_nested;
	CK_ULONG count;
	size_t length;
	CHECK(gck_rpc_attributes_write(msg, input, 3, 0));
	length = msg->buffer.len;
	CHECK(gck_rpc_attributes_read(msg, &decoded, &count, 0, allocate, &allocations) == CKR_OK);
	CHECK(count == 3 && decoded[0].ulValueLen == sizeof(nested) && decoded[0].pValue != nested);
	decoded_nested = decoded[0].pValue;
	CHECK(decoded_nested[0].pValue != label && !memcmp(decoded_nested[0].pValue, label, sizeof(label)));
	CHECK(*(CK_ULONG *)decoded_nested[1].pValue == parameter);
	CHECK(decoded[1].pValue != allowed && !memcmp(decoded[1].pValue, allowed, sizeof(allowed)));
	CHECK(decoded[2].ulValueLen == CK_UNAVAILABLE_INFORMATION && !decoded[2].pValue);
	clear(&allocations);
	msg->parsed = 0;
	CHECK(gck_rpc_attributes_read_output(msg, output, 3) == CKR_OK);
	CHECK(output[0].pValue == output_nested && output_nested[0].pValue == output_label);
	CHECK(output_parameter == parameter && !memcmp(output_label, label, sizeof(label)));
	CHECK(!memcmp(output_allowed, allowed, sizeof(allowed)));
	CHECK(output[2].ulValueLen == CK_UNAVAILABLE_INFORMATION);
	msg->parsed = 0;
	output_nested[0].ulValueLen = 1;
	CHECK(gck_rpc_attributes_read_output(msg, output, 3) == CKR_BUFFER_TOO_SMALL);
	CHECK(output_nested[0].ulValueLen == sizeof(label));
	for (size_t i = 0; i < length; ++i) {
		msg->parsed = 0;
		msg->buffer.len = i;
		CHECK(gck_rpc_attributes_read(msg, &decoded, &count, 0, allocate, &allocations) != CKR_OK);
		clear(&allocations);
	}
	msg->buffer.len = length;
	msg->parsed = 0;
	msg->buffer.buf[12] = 0; /* A template must never be treated as opaque native pointers. */
	CHECK(gck_rpc_attributes_read(msg, &decoded, &count, 0, allocate, &allocations) != CKR_OK);
	clear(&allocations);
	gck_rpc_message_reset(msg);
	CHECK(gck_rpc_attributes_write(msg, output, 3, 1));
	CHECK(gck_rpc_attributes_read(msg, &decoded, &count, 1, allocate, &allocations) == CKR_OK);
	CHECK(count == 3 && decoded[0].pValue && decoded[1].ulValueLen == sizeof(allowed));
	clear(&allocations);
	gck_rpc_message_free(msg);
	return 0;
}
