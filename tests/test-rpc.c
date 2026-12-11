#include "pkcs11/pkcs11.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(C) do { if (!(C)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #C); exit(1); } } while (0)
#define OK(C) CHECK((C) == CKR_OK)

int main(int argc, char **argv)
{
	void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
	CK_C_GetInterface get;
	CK_C_GetFunctionList get_legacy;
	CK_INTERFACE_PTR interface = NULL;
	CK_FUNCTION_LIST_3_2_PTR api;
	CK_FUNCTION_LIST_PTR legacy;
	CK_VERSION version = {3, 2};
	CK_SESSION_HANDLE session;
	CK_OBJECT_HANDLE pub, priv, encapsulated = 99, decapsulated = 99, derived, token_key;
	CK_ULONG parameter = CKP_ML_KEM_768, length = 0;
	CK_ATTRIBUTE pub_template = {CKA_PARAMETER_SET, &parameter, sizeof(parameter)};
	CK_ATTRIBUTE unused = {CKA_TOKEN, NULL, 0};
	CK_MECHANISM generate = {CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0}, kem = {CKM_ML_KEM, NULL, 0};
	unsigned char ciphertext[8], data[8];
	CK_ATTRIBUTE value = {CKA_VALUE, data, sizeof(data)};
	CHECK(library);
	get = (CK_C_GetInterface)dlsym(library, "C_GetInterface");
	get_legacy = (CK_C_GetFunctionList)dlsym(library, "C_GetFunctionList");
	CHECK(get && get_legacy);
	OK(get_legacy(&legacy));
	CHECK(legacy->version.major == 2 && legacy->version.minor == 40);
	OK(get(NULL, NULL, &interface, 0));
	if (argc > 2) {
		CK_VERSION *remote = interface->pFunctionList;
		CHECK(remote->major == 2);
		CHECK(get(NULL, &version, &interface, 0) == CKR_ARGUMENTS_BAD);
		OK(legacy->C_Initialize(NULL));
		OK(legacy->C_Finalize(NULL));
		return 0;
	}
	api = interface->pFunctionList;
	CHECK(api->version.major == 3 && api->version.minor == 2 && !interface->flags);
	OK(api->C_Initialize(NULL));
	OK(api->C_OpenSession(1, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session));
	CHECK(session != 1001);
	OK(api->C_LoginUser(session, CKU_USER, (CK_BYTE_PTR)"1234", 4, (CK_BYTE_PTR)"user", 4));
	CHECK(api->C_LoginUser(session, CKU_USER, NULL, 4, NULL, 0) == CKR_ARGUMENTS_BAD);
	OK(api->C_GenerateKeyPair(session, &generate, &pub_template, 1, &unused, 0, &pub, &priv));
	CHECK(pub != 11 && priv != 12);
	CHECK(api->C_EncapsulateKey(session, &kem, pub, NULL, 0, NULL, NULL, &encapsulated) == CKR_ARGUMENTS_BAD);
	CHECK(api->C_EncapsulateKey(session, &kem, pub, NULL, 0, NULL, &length, NULL) == CKR_ARGUMENTS_BAD);
	OK(api->C_EncapsulateKey(session, &kem, pub, NULL, 0, NULL, &length, &encapsulated));
	CHECK(length == 8 && encapsulated == CK_INVALID_HANDLE);
	length = 1;
	CHECK(api->C_EncapsulateKey(session, &kem, pub, NULL, 0, ciphertext, &length, &encapsulated) == CKR_BUFFER_TOO_SMALL);
	CHECK(length == 8 && encapsulated == CK_INVALID_HANDLE);
	OK(api->C_EncapsulateKey(session, &kem, pub, NULL, 0, ciphertext, &length, &encapsulated));
	CHECK(encapsulated && encapsulated != 21 && !memcmp(ciphertext, "cipher!!", 8));
	OK(api->C_DecapsulateKey(session, &kem, priv, NULL, 0, ciphertext, length, &decapsulated));
	CHECK(decapsulated && decapsulated != 22);
	CHECK(api->C_DecapsulateKey(session, &kem, priv, NULL, 0, ciphertext, 1, &derived) == CKR_ENCRYPTED_DATA_LEN_RANGE);
	OK(api->C_GetAttributeValue(session, encapsulated, &value, 1));
	CHECK(value.ulValueLen == 8 && !memcmp(data, "shared!!", 8));
	value.ulValueLen = 1;
	CHECK(api->C_GetAttributeValue(session, decapsulated, &value, 1) == CKR_BUFFER_TOO_SMALL);
	CHECK(value.ulValueLen == 8);
	{
		CK_ECDH1_DERIVE_PARAMS params = {CKD_NULL, 0, NULL, 4, (CK_BYTE_PTR)"peer"};
		CK_MECHANISM mechanism = {CKM_ECDH1_DERIVE, &params, sizeof(params)};
		OK(api->C_DeriveKey(session, &mechanism, priv, NULL, 0, &derived));
		value.ulValueLen = sizeof(data);
		OK(api->C_GetAttributeValue(session, derived, &value, 1));
		CHECK(!memcmp(data, "shared!!", 8));
	}
	token_key = derived;
	CHECK(api->C_EncapsulateKey(1001, &kem, pub, NULL, 0, NULL, &length, &derived) == CKR_SESSION_HANDLE_INVALID);
	CHECK(api->C_EncapsulateKey(session, &kem, 11, NULL, 0, NULL, &length, &derived) != CKR_OK);
	OK(api->C_DestroyObject(session, encapsulated));
	CHECK(api->C_GetAttributeValue(session, encapsulated, &value, 1) == CKR_OBJECT_HANDLE_INVALID);
	{
		CK_SESSION_HANDLE second;
		OK(api->C_OpenSession(1, CKF_SERIAL_SESSION, NULL, NULL, &second));
		CHECK(second != session);
		OK(api->C_CloseSession(session));
		/* A token object's application handle outlives its originating session. */
		value.ulValueLen = sizeof(data);
		OK(api->C_GetAttributeValue(second, token_key, &value, 1));
		CHECK(!memcmp(data, "shared!!", 8));
		session = second;
	}
	OK(api->C_CloseAllSessions(1));
	CHECK(api->C_CloseSession(session) == CKR_SESSION_HANDLE_INVALID);
	OK(api->C_Finalize(NULL));
	dlclose(library);
	return 0;
}
