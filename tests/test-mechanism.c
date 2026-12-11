#include "gck-rpc-private.h"
#include <stdio.h>
#include <string.h>

#define CHECK(C) do { if (!(C)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #C); exit(1); } } while (0)
void gck_rpc_log(const char *format, ...) { (void)format; }

typedef struct { void *blocks[32]; size_t count; } Allocations;
static void *allocate(void *context, size_t size)
{
	Allocations *allocations = context;
	void *block = calloc(1, size);
	CHECK(allocations->count < 32);
	allocations->blocks[allocations->count++] = block;
	return block;
}
static void clear(Allocations *allocations)
{
	while (allocations->count) free(allocations->blocks[--allocations->count]);
}

static void roundtrip(CK_MECHANISM *input)
{
	GckRpcMessage *message = gck_rpc_message_new(realloc);
	GckRpcMessage *encoded = gck_rpc_message_new(realloc);
	Allocations allocations = {{0}, 0};
	CK_MECHANISM output;
	size_t i, length;
	message->signature = NULL;
	CHECK(gck_rpc_mechanism_encode(message, input) == CKR_OK);
	length = message->buffer.len;
	CHECK(gck_rpc_mechanism_decode(message, &output, allocate, &allocations) == CKR_OK);
	CHECK(output.mechanism == input->mechanism);
	CHECK(output.ulParameterLen == input->ulParameterLen);
	CHECK(gck_rpc_mechanism_encode(encoded, &output) == CKR_OK);
	CHECK(egg_buffer_equal(&encoded->buffer, &message->buffer));
	gck_rpc_message_free(encoded);
	if (input->mechanism == CKM_AES_GCM) {
		CK_GCM_PARAMS *before = input->pParameter, *after = output.pParameter;
		CHECK(before->ulIvLen == after->ulIvLen && before->ulTagBits == after->ulTagBits);
		CHECK(before->pIv != after->pIv && !memcmp(before->pIv, after->pIv, before->ulIvLen));
		CHECK(before->pAAD != after->pAAD && !memcmp(before->pAAD, after->pAAD, before->ulAADLen));
	} else if (input->mechanism == CKM_ML_DSA) {
		CK_SIGN_ADDITIONAL_CONTEXT *before = input->pParameter, *after = output.pParameter;
		CHECK(before->hedgeVariant == after->hedgeVariant);
		CHECK(before->ulContextLen == after->ulContextLen);
		CHECK(before->pContext != after->pContext &&
			!memcmp(before->pContext, after->pContext, before->ulContextLen));
	} else if (input->mechanism == CKM_ECDH1_DERIVE) {
		CK_ECDH1_DERIVE_PARAMS *before = input->pParameter, *after = output.pParameter;
		CHECK(after->pSharedData == NULL && after->ulSharedDataLen == 0);
		CHECK(before->ulPublicDataLen == after->ulPublicDataLen &&
			!memcmp(before->pPublicData, after->pPublicData, before->ulPublicDataLen));
	} else if (input->mechanism == CKM_RSA_AES_KEY_WRAP) {
		CK_RSA_AES_KEY_WRAP_PARAMS *before = input->pParameter, *after = output.pParameter;
		CHECK(before->ulAESKeyBits == after->ulAESKeyBits && after->pOAEPParams != before->pOAEPParams);
		CHECK(before->pOAEPParams->ulSourceDataLen == after->pOAEPParams->ulSourceDataLen);
		CHECK(!memcmp(before->pOAEPParams->pSourceData, after->pOAEPParams->pSourceData,
			before->pOAEPParams->ulSourceDataLen));
	}
	clear(&allocations);
	for (i = 1; i < length; ++i) {
		message->parsed = 0;
		message->buffer.len = i;
		CHECK(gck_rpc_mechanism_decode(message, &output, allocate, &allocations) != CKR_OK);
		clear(&allocations);
	}
	gck_rpc_message_free(message);
}

int main(void)
{
	CK_BYTE iv[12] = {1,2,3}, aad[] = {4,5,6}, peer[65] = {4};
	CK_GCM_PARAMS gcm = {iv, sizeof(iv), 96, aad, sizeof(aad), 128};
	CK_SIGN_ADDITIONAL_CONTEXT context = {CKH_DETERMINISTIC_REQUIRED, aad, sizeof(aad)};
	CK_ECDH1_DERIVE_PARAMS ecdh = {CKD_NULL, 0, NULL, sizeof(peer), peer};
	CK_RSA_PKCS_OAEP_PARAMS oaep = {CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, aad, sizeof(aad)};
	CK_RSA_AES_KEY_WRAP_PARAMS wrap = {256, &oaep};
	CK_RSA_PKCS_PSS_PARAMS pss = {CKM_SHA512, CKG_MGF1_SHA384, 48};
	CK_AES_CTR_PARAMS ctr = {64, {1,2,3,4}};
	CK_AES_CBC_ENCRYPT_DATA_PARAMS aes_data = {{1,2}, aad, sizeof(aad)};
	CK_KEY_DERIVATION_STRING_DATA concatenate = {aad, sizeof(aad)};
	CK_EDDSA_PARAMS eddsa = {CK_TRUE, sizeof(aad), aad};
	CK_ULONG other_key = 0x12345678UL;
	CK_MECHANISM mechanisms[] = {
		{CKM_AES_GCM, &gcm, sizeof(gcm)}, {CKM_ML_DSA, &context, sizeof(context)},
		{CKM_ECDH1_DERIVE, &ecdh, sizeof(ecdh)}, {CKM_RSA_AES_KEY_WRAP, &wrap, sizeof(wrap)},
		{CKM_RSA_PKCS_PSS, &pss, sizeof(pss)}, {CKM_AES_CTR, &ctr, sizeof(ctr)},
		{CKM_AES_CBC_ENCRYPT_DATA, &aes_data, sizeof(aes_data)},
		{CKM_CONCATENATE_BASE_AND_DATA, &concatenate, sizeof(concatenate)},
		{CKM_EDDSA, &eddsa, sizeof(eddsa)},
		{CKM_CONCATENATE_BASE_AND_KEY, &other_key, sizeof(other_key)}
	};
	GckRpcMessage *message = gck_rpc_message_new(realloc);
	size_t i;
	for (i = 0; i < sizeof(mechanisms)/sizeof(*mechanisms); ++i) roundtrip(mechanisms + i);
	gcm.pAAD = NULL;
	CHECK(gck_rpc_mechanism_encode(message, mechanisms) == CKR_MECHANISM_PARAM_INVALID);
	mechanisms[0].ulParameterLen--;
	CHECK(gck_rpc_mechanism_encode(message, mechanisms) == CKR_MECHANISM_PARAM_INVALID);
	mechanisms[0].mechanism = CKM_VENDOR_DEFINED + 123;
	CHECK(gck_rpc_mechanism_encode(message, mechanisms) == CKR_MECHANISM_PARAM_INVALID);
	{
		CK_MECHANISM digest = {CKM_SHA256, NULL, 0}, decoded;
		CK_ULONG session;
		Allocations allocations = {{0}, 0};
		CHECK(gck_rpc_message_prep(message, GCK_RPC_CALL_C_DigestInit, GCK_RPC_REQUEST));
		CHECK(gck_rpc_mechanism_encode(message, &digest) == CKR_DEVICE_ERROR);
		CHECK(gck_rpc_message_write_ulong(message, 123));
		CHECK(gck_rpc_mechanism_encode(message, &digest) == CKR_OK);
		CHECK(gck_rpc_message_is_verified(message));
		CHECK(gck_rpc_message_parse(message, GCK_RPC_REQUEST));
		CHECK(gck_rpc_message_read_ulong(message, &session) && session == 123);
		CHECK(gck_rpc_mechanism_decode(message, &decoded, allocate, &allocations) == CKR_OK);
		CHECK(decoded.mechanism == CKM_SHA256 && gck_rpc_message_is_verified(message));
		clear(&allocations);
	}
	gck_rpc_message_free(message);
	return 0;
}
