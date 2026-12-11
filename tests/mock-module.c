#include "pkcs11/pkcs11.h"
#include <stdlib.h>
#include <string.h>

static CK_RV initialize(void *args) { return CKR_OK; }
static CK_RV finalize(void *args) { return CKR_OK; }
static CK_RV open_session(CK_SLOT_ID slot, CK_FLAGS flags, void *application, CK_NOTIFY notify, CK_SESSION_HANDLE_PTR session)
{
	if (slot != 1) return CKR_SLOT_ID_INVALID;
	*session = flags & CKF_RW_SESSION ? 1001 : 1002;
	return CKR_OK;
}
static CK_RV close_session(CK_SESSION_HANDLE session)
{
	return session == 1001 || session == 1002 ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}
static CK_RV close_all(CK_SLOT_ID slot) { return CKR_FUNCTION_FAILED; }
static CK_RV login_user(CK_SESSION_HANDLE session, CK_USER_TYPE type,
	CK_UTF8CHAR_PTR pin, CK_ULONG pin_len, CK_UTF8CHAR_PTR username, CK_ULONG username_len)
{
	return session == 1001 && type == CKU_USER && pin_len == 4 && !memcmp(pin, "1234", 4) &&
		username_len == 4 && !memcmp(username, "user", 4) ? CKR_OK : CKR_ARGUMENTS_BAD;
}
static CK_RV generate(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism,
	CK_ATTRIBUTE_PTR pub, CK_ULONG pub_count, CK_ATTRIBUTE_PTR priv, CK_ULONG priv_count,
	CK_OBJECT_HANDLE_PTR public_key, CK_OBJECT_HANDLE_PTR private_key)
{
	if (session != 1001) return CKR_SESSION_HANDLE_INVALID;
	if (mechanism->mechanism != CKM_ML_KEM_KEY_PAIR_GEN || mechanism->pParameter ||
	    mechanism->ulParameterLen || pub_count != 1 || pub[0].type != CKA_PARAMETER_SET ||
	    pub[0].ulValueLen != sizeof(CK_ULONG) || *(CK_ULONG *)pub[0].pValue != CKP_ML_KEM_768)
		return CKR_ARGUMENTS_BAD;
	*public_key = 11;
	*private_key = 12;
	return CKR_OK;
}
static CK_RV encapsulate(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism,
	CK_OBJECT_HANDLE public_key, CK_ATTRIBUTE_PTR attrs, CK_ULONG count,
	CK_BYTE_PTR ciphertext, CK_ULONG_PTR length, CK_OBJECT_HANDLE_PTR key)
{
	if (session != 1001 || public_key != 11 || mechanism->mechanism != CKM_ML_KEM)
		return CKR_ARGUMENTS_BAD;
	*key = CK_INVALID_HANDLE;
	if (!ciphertext) { *length = 8; return CKR_OK; }
	if (*length < 8) return CKR_GENERAL_ERROR; /* Dispatcher must preflight. */
	memcpy(ciphertext, "cipher!!", 8);
	*length = 8;
	*key = 21;
	return CKR_OK;
}
static CK_RV decapsulate(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism,
	CK_OBJECT_HANDLE private_key, CK_ATTRIBUTE_PTR attrs, CK_ULONG count,
	CK_BYTE_PTR ciphertext, CK_ULONG length, CK_OBJECT_HANDLE_PTR key)
{
	if (length != 8) return CKR_ENCRYPTED_DATA_LEN_RANGE;
	if (session != 1001 || private_key != 12 || mechanism->mechanism != CKM_ML_KEM ||
	    memcmp(ciphertext, "cipher!!", 8)) return CKR_ARGUMENTS_BAD;
	*key = 22;
	return CKR_OK;
}
static CK_RV derive(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism,
	CK_OBJECT_HANDLE base, CK_ATTRIBUTE_PTR attrs, CK_ULONG count, CK_OBJECT_HANDLE_PTR key)
{
	CK_ECDH1_DERIVE_PARAMS *params = mechanism->pParameter;
	if (session != 1001 || base != 12 || mechanism->mechanism != CKM_ECDH1_DERIVE ||
	    mechanism->ulParameterLen != sizeof(*params) || !params ||
	    params->kdf != CKD_NULL || params->pSharedData || params->ulSharedDataLen ||
	    params->ulPublicDataLen != 4 || memcmp(params->pPublicData, "peer", 4))
		return CKR_MECHANISM_PARAM_INVALID;
	*key = 23;
	return CKR_OK;
}
static CK_RV attributes(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
	CK_RV result = CKR_OK;
	if ((session != 1001 && session != 1002) || key < 21 || key > 23) return CKR_OBJECT_HANDLE_INVALID;
	for (CK_ULONG i = 0; i < count; ++i) {
		if (attrs[i].type == CKA_TOKEN) {
			if (attrs[i].pValue && attrs[i].ulValueLen >= sizeof(CK_BBOOL))
				*(CK_BBOOL *)attrs[i].pValue = key == 23;
			attrs[i].ulValueLen = sizeof(CK_BBOOL);
			continue;
		}
		if (attrs[i].type != CKA_VALUE) return CKR_ATTRIBUTE_TYPE_INVALID;
		if (attrs[i].pValue && attrs[i].ulValueLen < 8) result = CKR_BUFFER_TOO_SMALL;
		else if (attrs[i].pValue) memcpy(attrs[i].pValue, "shared!!", 8);
		attrs[i].ulValueLen = 8;
	}
	return result;
}
static CK_RV digest_init(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism)
{
	return session == 1001 ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}
static CK_RV destroy(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key)
{
	return session == 1001 ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}
static CK_RV slot_info(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info)
{
	memset(info, 0, sizeof(*info));
	return slot == 1 ? CKR_OK : CKR_SLOT_ID_INVALID;
}
static CK_FUNCTION_LIST legacy = {
	.version = {2, 40}, .C_Initialize = initialize, .C_Finalize = finalize,
	.C_GetFunctionList = C_GetFunctionList, .C_OpenSession = open_session,
	.C_CloseSession = close_session, .C_GetSlotInfo = slot_info,
	.C_CloseAllSessions = close_all,
	.C_GenerateKeyPair = generate, .C_DeriveKey = derive,
	.C_GetAttributeValue = attributes, .C_DigestInit = digest_init, .C_DestroyObject = destroy
};
static CK_FUNCTION_LIST_3_2 modern;
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list)
{
	*list = &legacy;
	return CKR_OK;
}
CK_RV C_GetInterface(CK_UTF8CHAR_PTR name, CK_VERSION_PTR version, CK_INTERFACE_PTR_PTR interface, CK_FLAGS flags)
{
	static CK_INTERFACE result = {(char *)"PKCS 11", &modern, CKF_INTERFACE_FORK_SAFE};
	if (getenv("PKCS11_MOCK_LEGACY")) return CKR_FUNCTION_NOT_SUPPORTED;
	memcpy(&modern, &legacy, sizeof(legacy));
	modern.version.major = 3; modern.version.minor = 2;
	modern.C_LoginUser = login_user;
	modern.C_EncapsulateKey = encapsulate;
	modern.C_DecapsulateKey = decapsulate;
	*interface = &result;
	return CKR_OK;
}
