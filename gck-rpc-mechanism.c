/* Pointer-free PKCS #11 mechanism encoding, protocol version 4.
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include "gck-rpc-private.h"
#include <limits.h>
#include <stddef.h>
#include <string.h>

#define MAX_PARAMETER (16U * 1024U * 1024U)
enum { NUMBER, BOOLEAN, FIXED, BYTES, STRUCTURE };
typedef struct Field Field;
struct Field {
	int kind;
	size_t offset, length;
	const Field *fields;
};
#define U(T, F) { NUMBER, offsetof(T, F), 0, NULL }
#define B(T, F) { BOOLEAN, offsetof(T, F), 0, NULL }
#define F(T, M) { FIXED, offsetof(T, M), sizeof(((T *)0)->M), NULL }
#define P(T, M, L) { BYTES, offsetof(T, M), offsetof(T, L), NULL }
#define S(T, M, N, D) { STRUCTURE, offsetof(T, M), sizeof(N), D }
#define STOP { -1, 0, 0, NULL }

static const Field oaep[] = {
	U(CK_RSA_PKCS_OAEP_PARAMS, hashAlg), U(CK_RSA_PKCS_OAEP_PARAMS, mgf),
	U(CK_RSA_PKCS_OAEP_PARAMS, source),
	P(CK_RSA_PKCS_OAEP_PARAMS, pSourceData, ulSourceDataLen), STOP
};
static const Field pss[] = {
	U(CK_RSA_PKCS_PSS_PARAMS, hashAlg), U(CK_RSA_PKCS_PSS_PARAMS, mgf),
	U(CK_RSA_PKCS_PSS_PARAMS, sLen), STOP
};
static const Field gcm[] = {
	P(CK_GCM_PARAMS, pIv, ulIvLen), U(CK_GCM_PARAMS, ulIvBits),
	P(CK_GCM_PARAMS, pAAD, ulAADLen), U(CK_GCM_PARAMS, ulTagBits), STOP
};
static const Field ctr[] = {
	U(CK_AES_CTR_PARAMS, ulCounterBits), F(CK_AES_CTR_PARAMS, cb), STOP
};
static const Field ecdh[] = {
	U(CK_ECDH1_DERIVE_PARAMS, kdf),
	P(CK_ECDH1_DERIVE_PARAMS, pSharedData, ulSharedDataLen),
	P(CK_ECDH1_DERIVE_PARAMS, pPublicData, ulPublicDataLen), STOP
};
static const Field string_data[] = {
	P(CK_KEY_DERIVATION_STRING_DATA, pData, ulLen), STOP
};
static const Field aes_data[] = {
	F(CK_AES_CBC_ENCRYPT_DATA_PARAMS, iv),
	P(CK_AES_CBC_ENCRYPT_DATA_PARAMS, pData, length), STOP
};
static const Field des_data[] = {
	F(CK_DES_CBC_ENCRYPT_DATA_PARAMS, iv),
	P(CK_DES_CBC_ENCRYPT_DATA_PARAMS, pData, length), STOP
};
static const Field rsa_aes[] = {
	U(CK_RSA_AES_KEY_WRAP_PARAMS, ulAESKeyBits),
	S(CK_RSA_AES_KEY_WRAP_PARAMS, pOAEPParams, CK_RSA_PKCS_OAEP_PARAMS, oaep), STOP
};
static const Field eddsa[] = {
	B(CK_EDDSA_PARAMS, phFlag),
	P(CK_EDDSA_PARAMS, pContextData, ulContextDataLen), STOP
};
static const Field mldsa[] = {
	U(CK_SIGN_ADDITIONAL_CONTEXT, hedgeVariant),
	P(CK_SIGN_ADDITIONAL_CONTEXT, pContext, ulContextLen), STOP
};
static const Field scalar[] = { { NUMBER, 0, 0, NULL }, STOP };

static const Field *
layout(CK_MECHANISM_TYPE type, size_t *size, int *raw)
{
	*raw = 0;
#define L(T, D) do { *size = sizeof(T); return D; } while (0)
	switch (type) {
	case CKM_RSA_PKCS_OAEP: L(CK_RSA_PKCS_OAEP_PARAMS, oaep);
	case CKM_RSA_PKCS_PSS:
	case CKM_SHA1_RSA_PKCS_PSS: case CKM_SHA224_RSA_PKCS_PSS:
	case CKM_SHA256_RSA_PKCS_PSS: case CKM_SHA384_RSA_PKCS_PSS:
	case CKM_SHA512_RSA_PKCS_PSS: L(CK_RSA_PKCS_PSS_PARAMS, pss);
	case CKM_AES_GCM: L(CK_GCM_PARAMS, gcm);
	case CKM_AES_CTR: L(CK_AES_CTR_PARAMS, ctr);
	case CKM_ECDH1_DERIVE: case CKM_ECDH1_COFACTOR_DERIVE:
		L(CK_ECDH1_DERIVE_PARAMS, ecdh);
	case CKM_DES_ECB_ENCRYPT_DATA: case CKM_DES3_ECB_ENCRYPT_DATA:
	case CKM_AES_ECB_ENCRYPT_DATA: case CKM_CONCATENATE_DATA_AND_BASE:
	case CKM_CONCATENATE_BASE_AND_DATA:
		L(CK_KEY_DERIVATION_STRING_DATA, string_data);
	case CKM_AES_CBC_ENCRYPT_DATA: L(CK_AES_CBC_ENCRYPT_DATA_PARAMS, aes_data);
	case CKM_DES_CBC_ENCRYPT_DATA: case CKM_DES3_CBC_ENCRYPT_DATA:
		L(CK_DES_CBC_ENCRYPT_DATA_PARAMS, des_data);
	case CKM_RSA_AES_KEY_WRAP: L(CK_RSA_AES_KEY_WRAP_PARAMS, rsa_aes);
	case CKM_EDDSA: L(CK_EDDSA_PARAMS, eddsa);
	case CKM_ML_DSA: L(CK_SIGN_ADDITIONAL_CONTEXT, mldsa);
	case CKM_CONCATENATE_BASE_AND_KEY:
	case CKM_AES_MAC_GENERAL: case CKM_AES_CMAC_GENERAL:
	case CKM_DES_MAC_GENERAL: case CKM_DES3_MAC_GENERAL:
	case CKM_DES3_CMAC_GENERAL:
	case CKM_MD5_HMAC_GENERAL: case CKM_SHA_1_HMAC_GENERAL:
	case CKM_SHA224_HMAC_GENERAL: case CKM_SHA256_HMAC_GENERAL:
	case CKM_SHA384_HMAC_GENERAL: case CKM_SHA512_HMAC_GENERAL:
		L(CK_ULONG, scalar);
	case CKM_DH_PKCS_DERIVE:
	case CKM_AES_CBC: case CKM_AES_CBC_PAD:
	case CKM_DES_CBC: case CKM_DES_CBC_PAD:
	case CKM_DES3_CBC: case CKM_DES3_CBC_PAD:
	case CKM_AES_KEY_WRAP: case CKM_AES_KEY_WRAP_PAD:
		*raw = 1; break;
	default: break;
	}
	*size = 0;
	return NULL;
#undef L
}

static int
encode_fields(EggBuffer *out, const unsigned char *base, const Field *field)
{
	for (; field->kind != -1; ++field) {
		CK_ULONG value;
		void *pointer;
		switch (field->kind) {
		case NUMBER:
			memcpy(&value, base + field->offset, sizeof(value));
			if (!egg_buffer_add_uint64(out, value)) return 0;
			break;
		case BOOLEAN:
			if (!egg_buffer_add_byte(out, base[field->offset])) return 0;
			break;
		case FIXED:
			if (!egg_buffer_append(out, base + field->offset, field->length)) return 0;
			break;
		case BYTES:
			memcpy(&pointer, base + field->offset, sizeof(pointer));
			memcpy(&value, base + field->length, sizeof(value));
			if (value > MAX_PARAMETER || (value && !pointer)) return 0;
			if (!egg_buffer_add_byte(out, pointer != NULL) ||
			    !egg_buffer_add_byte_array(out, pointer, value)) return 0;
			break;
		case STRUCTURE:
			memcpy(&pointer, base + field->offset, sizeof(pointer));
			if (!pointer || !encode_fields(out, pointer, field->fields)) return 0;
			break;
		}
	}
	return 1;
}

static int
decode_fields(EggBuffer *in, size_t *offset, unsigned char *base,
              const Field *field, GckRpcAllocator allocate, void *context)
{
	for (; field->kind != -1; ++field) {
		uint64_t number;
		CK_ULONG value;
		unsigned char present;
		const unsigned char *data;
		size_t length;
		void *pointer;
		switch (field->kind) {
		case NUMBER:
			if (!egg_buffer_get_uint64(in, *offset, offset, &number) ||
			    number > ULONG_MAX) return 0;
			value = (CK_ULONG)number;
			memcpy(base + field->offset, &value, sizeof(value));
			break;
		case BOOLEAN:
			if (!egg_buffer_get_byte(in, *offset, offset, base + field->offset)) return 0;
			break;
		case FIXED:
			if (*offset > in->len || field->length > in->len - *offset) return 0;
			memcpy(base + field->offset, in->buf + *offset, field->length);
			*offset += field->length;
			break;
		case BYTES:
			if (!egg_buffer_get_byte(in, *offset, offset, &present) || present > 1 ||
			    !egg_buffer_get_byte_array(in, *offset, offset, &data, &length) ||
			    length > MAX_PARAMETER || (!present && length)) return 0;
			pointer = NULL;
			if (present) {
				pointer = allocate(context, length ? length : 1);
				if (!pointer) return 0;
				if (length) memcpy(pointer, data, length);
			}
			value = length;
			memcpy(base + field->offset, &pointer, sizeof(pointer));
			memcpy(base + field->length, &value, sizeof(value));
			break;
		case STRUCTURE:
			pointer = allocate(context, field->length);
			if (!pointer) return 0;
			memset(pointer, 0, field->length);
			memcpy(base + field->offset, &pointer, sizeof(pointer));
			if (!decode_fields(in, offset, pointer, field->fields, allocate, context)) return 0;
			break;
		}
	}
	return 1;
}

CK_RV
gck_rpc_mechanism_encode(GckRpcMessage *msg, const CK_MECHANISM *mechanism)
{
	EggBuffer parameters;
	const Field *fields;
	size_t size;
	int raw, ok = 1;
	CK_RV result = CKR_OK;
	if (!mechanism) return CKR_ARGUMENTS_BAD;
	if (!gck_rpc_message_verify_part(msg, "M")) return CKR_DEVICE_ERROR;
	fields = layout(mechanism->mechanism, &size, &raw);
	if (mechanism->ulParameterLen > MAX_PARAMETER ||
	    (mechanism->ulParameterLen && !mechanism->pParameter))
		return CKR_MECHANISM_PARAM_INVALID;
	if (!egg_buffer_init_full(&parameters, 64, realloc)) return CKR_HOST_MEMORY;
	if (mechanism->pParameter || mechanism->ulParameterLen) {
		if (raw)
			ok = egg_buffer_append(&parameters, mechanism->pParameter, mechanism->ulParameterLen);
		else if (!fields || mechanism->ulParameterLen != size)
			result = CKR_MECHANISM_PARAM_INVALID;
		else if (!encode_fields(&parameters, mechanism->pParameter, fields))
			result = CKR_MECHANISM_PARAM_INVALID;
	}
	if (result == CKR_OK &&
	    (!ok || !egg_buffer_add_uint64(&msg->buffer, mechanism->mechanism) ||
	     !egg_buffer_add_byte_array(&msg->buffer, parameters.buf, parameters.len)))
		result = CKR_HOST_MEMORY;
	egg_buffer_uninit(&parameters);
	return result;
}

CK_RV
gck_rpc_mechanism_decode(GckRpcMessage *msg, CK_MECHANISM *mechanism,
                        GckRpcAllocator allocate, void *context)
{
	const unsigned char *data;
	uint64_t type;
	size_t length, size, offset = 0;
	int raw;
	const Field *fields;
	EggBuffer parameters;
	if (!gck_rpc_message_verify_part(msg, "M") ||
	    !egg_buffer_get_uint64(&msg->buffer, msg->parsed, &msg->parsed, &type) ||
	    type > ULONG_MAX ||
	    !egg_buffer_get_byte_array(&msg->buffer, msg->parsed, &msg->parsed, &data, &length) ||
	    length > MAX_PARAMETER) return CKR_DEVICE_ERROR;
	memset(mechanism, 0, sizeof(*mechanism));
	mechanism->mechanism = (CK_MECHANISM_TYPE)type;
	if (!length) return CKR_OK;
	fields = layout(mechanism->mechanism, &size, &raw);
	if (!fields && !raw) return CKR_MECHANISM_PARAM_INVALID;
	mechanism->ulParameterLen = raw ? length : size;
	mechanism->pParameter = allocate(context, mechanism->ulParameterLen);
	if (!mechanism->pParameter) return CKR_DEVICE_MEMORY;
	memset(mechanism->pParameter, 0, mechanism->ulParameterLen);
	if (raw) {
		memcpy(mechanism->pParameter, data, length);
		return CKR_OK;
	}
	memset(&parameters, 0, sizeof(parameters));
	parameters.buf = (unsigned char *)data;
	parameters.len = length;
	if (!decode_fields(&parameters, &offset, mechanism->pParameter, fields, allocate, context) ||
	    offset != length) return CKR_DEVICE_ERROR;
	return CKR_OK;
}
