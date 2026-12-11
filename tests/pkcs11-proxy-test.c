/* End-to-end tests, also installed for testing a separate daemon/container.
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include "pkcs11/pkcs11.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(A) (sizeof(A) / sizeof((A)[0]))
#define ATTR(T, V) { T, &(V), sizeof(V) }
#define CHECK(C) do { if (!(C)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #C); exit(1); } } while (0)
#define OK(C) do { CK_RV rv_ = (C); if (rv_ != CKR_OK) { fprintf(stderr, "%s:%d: %s returned 0x%lx\n", __FILE__, __LINE__, #C, rv_); exit(1); } } while (0)
static CK_FUNCTION_LIST_3_2_PTR api;
static CK_SESSION_HANDLE session;
static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
static CK_OBJECT_CLASS secret_class = CKO_SECRET_KEY;
static CK_KEY_TYPE generic = CKK_GENERIC_SECRET;
static CK_ULONG secret_length = 32;
static CK_ATTRIBUTE secret_template[] = {
	ATTR(CKA_CLASS, secret_class), ATTR(CKA_KEY_TYPE, generic),
	ATTR(CKA_TOKEN, no), ATTR(CKA_PRIVATE, no), ATTR(CKA_SENSITIVE, no),
	ATTR(CKA_EXTRACTABLE, yes), ATTR(CKA_VALUE_LEN, secret_length)
};
static CK_BYTE message[] = "remote PKCS11 cryptographic test";

static void destroy(CK_OBJECT_HANDLE key) { OK(api->C_DestroyObject(session, key)); }
static void value(CK_OBJECT_HANDLE key, unsigned char *data, CK_ULONG *length)
{
	CK_ATTRIBUTE attribute = {CKA_VALUE, data, *length};
	OK(api->C_GetAttributeValue(session, key, &attribute, 1));
	*length = attribute.ulValueLen;
}

static CK_SLOT_ID find_slot(CK_FUNCTION_LIST_PTR functions)
{
	CK_SLOT_ID slots[64];
	CK_ULONG count = COUNT(slots), i;
	const char *label = getenv("PKCS11_TEST_TOKEN_LABEL");
	if (!label) label = "SoftHSM";
	OK(functions->C_GetSlotList(CK_TRUE, slots, &count));
	for (i = 0; i < count; ++i) {
		CK_TOKEN_INFO info;
		char actual[33];
		OK(functions->C_GetTokenInfo(slots[i], &info));
		memcpy(actual, info.label, 32);
		actual[32] = 0;
		for (int j = 31; j >= 0 && actual[j] == ' '; --j) actual[j] = 0;
		if (!strcmp(actual, label)) return slots[i];
	}
	fprintf(stderr, "Token '%s' was not found\n", label);
	exit(1);
}

static void mechanisms(CK_SLOT_ID slot)
{
	CK_ULONG count = 0, direct_count = 0;
	CK_MECHANISM_TYPE *list, *direct_list;
	const char *module = getenv("PKCS11_TEST_MODULE");
	OK(api->C_GetMechanismList(slot, NULL, &count));
	CHECK(count > 0);
	list = calloc(count, sizeof(*list));
	CHECK(list);
	OK(api->C_GetMechanismList(slot, list, &count));
	for (CK_ULONG i = 0; i < count; ++i) {
		CK_MECHANISM_INFO info;
		OK(api->C_GetMechanismInfo(slot, list[i], &info));
	}
	if (module && *module) {
		void *library = dlopen(module, RTLD_NOW | RTLD_LOCAL);
		CK_C_GetFunctionList get;
		CK_FUNCTION_LIST_PTR direct;
		CK_SLOT_ID direct_slot;
		CHECK(library);
		get = (CK_C_GetFunctionList)dlsym(library, "C_GetFunctionList");
		CHECK(get);
		OK(get(&direct));
		OK(direct->C_Initialize(NULL));
		direct_slot = find_slot(direct);
		OK(direct->C_GetMechanismList(direct_slot, NULL, &direct_count));
		CHECK(count == direct_count);
		direct_list = calloc(direct_count, sizeof(*direct_list));
		CHECK(direct_list);
		OK(direct->C_GetMechanismList(direct_slot, direct_list, &direct_count));
		for (CK_ULONG i = 0; i < count; ++i) {
			CK_ULONG j;
			CK_MECHANISM_INFO remote_info, direct_info;
			for (j = 0; j < direct_count && direct_list[j] != list[i]; ++j) {}
			CHECK(j < direct_count);
			OK(api->C_GetMechanismInfo(slot, list[i], &remote_info));
			OK(direct->C_GetMechanismInfo(direct_slot, list[i], &direct_info));
			CHECK(remote_info.ulMinKeySize == direct_info.ulMinKeySize &&
				remote_info.ulMaxKeySize == direct_info.ulMaxKeySize &&
				remote_info.flags == direct_info.flags);
		}
		free(direct_list);
		OK(direct->C_Finalize(NULL));
		dlclose(library);
	}
	printf("PASS: %lu mechanisms, metadata%s\n", count, module ? ", exact direct-module parity" : "");
	free(list);
}

static void sign_verify(CK_OBJECT_HANDLE public_key, CK_OBJECT_HANDLE private_key,
	CK_MECHANISM *mechanism, int deterministic)
{
	CK_BYTE signature[8192], second[8192];
	CK_ULONG length = 0, second_length = sizeof(second);
	OK(api->C_SignInit(session, mechanism, private_key));
	OK(api->C_Sign(session, message, sizeof(message), NULL, &length));
	CHECK(length <= sizeof(signature) && length > 0);
	OK(api->C_Sign(session, message, sizeof(message), signature, &length));
	OK(api->C_VerifyInit(session, mechanism, public_key));
	OK(api->C_Verify(session, message, sizeof(message), signature, length));
	if (deterministic) {
		OK(api->C_SignInit(session, mechanism, private_key));
		OK(api->C_Sign(session, message, sizeof(message), second, &second_length));
		CHECK(length == second_length && !memcmp(signature, second, length));
	}
}

static void pqc(void)
{
	for (CK_ULONG parameter = CKP_ML_DSA_44; parameter <= CKP_ML_DSA_87; ++parameter) {
		CK_OBJECT_HANDLE public_key, private_key;
		CK_MECHANISM generate = {CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0};
		CK_ATTRIBUTE public_template[] = {
			ATTR(CKA_TOKEN, no), ATTR(CKA_PRIVATE, no),
			ATTR(CKA_VERIFY, yes), ATTR(CKA_PARAMETER_SET, parameter)
		};
		CK_ATTRIBUTE private_template[] = {
			ATTR(CKA_TOKEN, no), ATTR(CKA_PRIVATE, yes), ATTR(CKA_SIGN, yes)
		};
		CK_BYTE context_bytes[] = {0, 1, 0xff, 3};
		CK_SIGN_ADDITIONAL_CONTEXT context = {CKH_HEDGE_REQUIRED, context_bytes, sizeof(context_bytes)};
		CK_MECHANISM sign = {CKM_ML_DSA, &context, sizeof(context)};
		OK(api->C_GenerateKeyPair(session, &generate,
			public_template, COUNT(public_template), private_template, COUNT(private_template),
			&public_key, &private_key));
		sign_verify(public_key, private_key, &sign, 0);
		context.hedgeVariant = CKH_DETERMINISTIC_REQUIRED;
		sign_verify(public_key, private_key, &sign, 1);
		/* Exercise omitted parameters and multipart signing independently. */
		sign.pParameter = NULL;
		sign.ulParameterLen = 0;
		sign_verify(public_key, private_key, &sign, 0);
		{
			CK_BYTE signature[8192], altered[sizeof(message)];
			CK_ULONG length = sizeof(signature);
			sign.pParameter = &context;
			sign.ulParameterLen = sizeof(context);
			OK(api->C_SignInit(session, &sign, private_key));
			OK(api->C_SignUpdate(session, message, 5));
			OK(api->C_SignUpdate(session, message + 5, sizeof(message) - 5));
			OK(api->C_SignFinal(session, signature, &length));
			OK(api->C_VerifyInit(session, &sign, public_key));
			OK(api->C_Verify(session, message, sizeof(message), signature, length));
			memcpy(altered, message, sizeof(message));
			altered[0] ^= 1;
			OK(api->C_VerifyInit(session, &sign, public_key));
			CHECK(api->C_Verify(session, altered, sizeof(altered), signature, length) == CKR_SIGNATURE_INVALID);
			context_bytes[0] ^= 1;
			OK(api->C_VerifyInit(session, &sign, public_key));
			CHECK(api->C_Verify(session, message, sizeof(message), signature, length) == CKR_SIGNATURE_INVALID);
			context_bytes[0] ^= 1;
		}
		destroy(public_key);
		destroy(private_key);
		printf("PASS: ML-DSA parameter set %lu (hedged, deterministic, context, multipart signing)\n", parameter);
	}
	for (CK_ULONG parameter = CKP_ML_KEM_512; parameter <= CKP_ML_KEM_1024; ++parameter) {
		CK_OBJECT_HANDLE public_key, private_key, encapsulated = 0, decapsulated = 0;
		CK_MECHANISM generate = {CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0}, kem = {CKM_ML_KEM, NULL, 0};
		CK_ATTRIBUTE public_template[] = {
			ATTR(CKA_TOKEN, no), ATTR(CKA_PRIVATE, no),
			ATTR(CKA_ENCAPSULATE, yes), ATTR(CKA_PARAMETER_SET, parameter)
		};
		CK_ATTRIBUTE private_template[] = {
			ATTR(CKA_TOKEN, no), ATTR(CKA_PRIVATE, yes), ATTR(CKA_DECAPSULATE, yes)
		};
		CK_BYTE ciphertext[2048], left[64], right[64];
		CK_ULONG length = 0, needed, left_length = sizeof(left), right_length = sizeof(right);
		OK(api->C_GenerateKeyPair(session, &generate,
			public_template, COUNT(public_template), private_template, COUNT(private_template),
			&public_key, &private_key));
		CHECK(api->C_EncapsulateKey(session, &kem, public_key, secret_template, COUNT(secret_template),
			NULL, NULL, &encapsulated) == CKR_ARGUMENTS_BAD);
		OK(api->C_EncapsulateKey(session, &kem, public_key, secret_template, COUNT(secret_template),
			NULL, &length, &encapsulated));
		CHECK(encapsulated == CK_INVALID_HANDLE && length <= sizeof(ciphertext));
		needed = length;
		length = 1;
		CHECK(api->C_EncapsulateKey(session, &kem, public_key, secret_template, COUNT(secret_template),
			ciphertext, &length, &encapsulated) == CKR_BUFFER_TOO_SMALL);
		CHECK(length == needed && encapsulated == CK_INVALID_HANDLE);
		OK(api->C_EncapsulateKey(session, &kem, public_key, secret_template, COUNT(secret_template),
			ciphertext, &length, &encapsulated));
		CHECK(encapsulated != CK_INVALID_HANDLE);
		OK(api->C_DecapsulateKey(session, &kem, private_key, secret_template, COUNT(secret_template),
			ciphertext, length, &decapsulated));
		value(encapsulated, left, &left_length);
		value(decapsulated, right, &right_length);
		CHECK(left_length == 32 && right_length == left_length && !memcmp(left, right, left_length));
		destroy(encapsulated); destroy(decapsulated); destroy(public_key); destroy(private_key);
		printf("PASS: ML-KEM parameter set %lu (size query, short buffer, matching shared secrets)\n", parameter);
	}
}

static void classical(void)
{
	CK_MECHANISM generate = {CKM_AES_KEY_GEN, NULL, 0};
	CK_KEY_TYPE aes = CKK_AES;
	CK_ULONG size = 32;
	CK_ATTRIBUTE aes_template[] = {
		ATTR(CKA_CLASS, secret_class), ATTR(CKA_KEY_TYPE, aes), ATTR(CKA_VALUE_LEN, size),
		ATTR(CKA_ENCRYPT, yes), ATTR(CKA_DECRYPT, yes), ATTR(CKA_TOKEN, no)
	};
	CK_OBJECT_HANDLE key;
	CK_BYTE iv[12] = {0}, aad[] = {1,2,3,4}, ciphertext[256], plaintext[256];
	CK_GCM_PARAMS gcm = {iv, sizeof(iv), 96, aad, sizeof(aad), 128};
	CK_MECHANISM mechanism = {CKM_AES_GCM, &gcm, sizeof(gcm)};
	CK_ULONG encrypted = sizeof(ciphertext), decrypted = sizeof(plaintext);
	OK(api->C_GenerateKey(session, &generate, aes_template, COUNT(aes_template), &key));
	OK(api->C_EncryptInit(session, &mechanism, key));
	OK(api->C_Encrypt(session, message, sizeof(message), ciphertext, &encrypted));
	OK(api->C_DecryptInit(session, &mechanism, key));
	OK(api->C_Decrypt(session, ciphertext, encrypted, plaintext, &decrypted));
	CHECK(decrypted == sizeof(message) && !memcmp(message, plaintext, decrypted));
	destroy(key);
	puts("PASS: AES-GCM with IV and AAD");
	{
		CK_OBJECT_HANDLE public_key, private_key;
		CK_ULONG bits = 2048;
		CK_BYTE exponent[] = {1,0,1};
		CK_ATTRIBUTE pub[] = {
			ATTR(CKA_MODULUS_BITS, bits), {CKA_PUBLIC_EXPONENT, exponent, sizeof(exponent)},
			ATTR(CKA_ENCRYPT, yes), ATTR(CKA_VERIFY, yes), ATTR(CKA_PRIVATE, no)
		};
		CK_ATTRIBUTE priv[] = {ATTR(CKA_DECRYPT, yes), ATTR(CKA_SIGN, yes)};
		CK_RSA_PKCS_OAEP_PARAMS oaep = {CKM_SHA_1, CKG_MGF1_SHA1, CKZ_DATA_SPECIFIED, NULL, 0};
		CK_RSA_PKCS_PSS_PARAMS pss = {CKM_SHA256, CKG_MGF1_SHA256, 32};
		generate.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
		OK(api->C_GenerateKeyPair(session, &generate, pub, COUNT(pub), priv, COUNT(priv),
			&public_key, &private_key));
		mechanism.mechanism = CKM_RSA_PKCS_OAEP;
		mechanism.pParameter = &oaep; mechanism.ulParameterLen = sizeof(oaep);
		encrypted = sizeof(ciphertext); decrypted = sizeof(plaintext);
		OK(api->C_EncryptInit(session, &mechanism, public_key));
		OK(api->C_Encrypt(session, message, sizeof(message), ciphertext, &encrypted));
		OK(api->C_DecryptInit(session, &mechanism, private_key));
		OK(api->C_Decrypt(session, ciphertext, encrypted, plaintext, &decrypted));
		CHECK(decrypted == sizeof(message) && !memcmp(message, plaintext, decrypted));
		mechanism.mechanism = CKM_SHA256_RSA_PKCS_PSS;
		mechanism.pParameter = &pss; mechanism.ulParameterLen = sizeof(pss);
		sign_verify(public_key, private_key, &mechanism, 0);
		destroy(public_key); destroy(private_key);
		puts("PASS: RSA-OAEP and SHA256 RSA-PSS");
	}
	{
		CK_BYTE curve[] = {6,8,42,134,72,206,61,3,1,7};
		CK_ATTRIBUTE pub[] = {{CKA_EC_PARAMS, curve, sizeof(curve)}, ATTR(CKA_PRIVATE, no)};
		CK_ATTRIBUTE priv[] = {ATTR(CKA_DERIVE, yes)};
		CK_OBJECT_HANDLE public_keys[2], private_keys[2], shared[2];
		CK_BYTE points[2][80], secrets[2][64];
		CK_ULONG lengths[2] = {sizeof(points[0]), sizeof(points[1])};
		generate.mechanism = CKM_EC_KEY_PAIR_GEN;
		for (int i = 0; i < 2; ++i) {
			CK_ATTRIBUTE point = {CKA_EC_POINT, points[i], lengths[i]};
			OK(api->C_GenerateKeyPair(session, &generate, pub, COUNT(pub), priv, COUNT(priv),
				public_keys + i, private_keys + i));
			OK(api->C_GetAttributeValue(session, public_keys[i], &point, 1));
			lengths[i] = point.ulValueLen;
		}
		for (int i = 0; i < 2; ++i) {
			/* SoftHSM accepts the standard DER OCTET STRING EC point. */
			CK_ECDH1_DERIVE_PARAMS params = {CKD_NULL, 0, NULL, lengths[1-i], points[1-i]};
			CK_MECHANISM derive = {CKM_ECDH1_DERIVE, &params, sizeof(params)};
			CK_ULONG length = sizeof(secrets[i]);
			OK(api->C_DeriveKey(session, &derive, private_keys[i],
				secret_template, COUNT(secret_template), shared + i));
			value(shared[i], secrets[i], &length);
			CHECK(length == 32);
		}
		CHECK(!memcmp(secrets[0], secrets[1], 32));
		for (int i = 0; i < 2; ++i) {
			destroy(shared[i]); destroy(public_keys[i]); destroy(private_keys[i]);
		}
		puts("PASS: bidirectional ECDH key agreement");
	}
}

int main(int argc, char **argv)
{
	const char *module = argc > 1 ? argv[1] : DEFAULT_PROXY_MODULE;
	const char *pin = getenv("PKCS11_TEST_PIN"), *pin_file = getenv("PKCS11_TEST_PIN_FILE");
	char pin_buffer[1024];
	void *library = dlopen(module, RTLD_NOW | RTLD_LOCAL);
	CK_C_GetInterface get;
	CK_C_GetInterfaceList list;
	CK_INTERFACE_PTR interface = NULL;
	CK_INTERFACE discovery[3];
	CK_ULONG count = 0;
	CK_SLOT_ID slot;
	CHECK(library);
	get = (CK_C_GetInterface)dlsym(library, "C_GetInterface");
	list = (CK_C_GetInterfaceList)dlsym(library, "C_GetInterfaceList");
	CHECK(get && list);
	CHECK(get(NULL, NULL, NULL, 0) == CKR_ARGUMENTS_BAD);
	OK(list(NULL, &count));
	CHECK(count > 0 && count <= COUNT(discovery));
	count = 0;
	CHECK(list(discovery, &count) == CKR_BUFFER_TOO_SMALL);
	OK(list(discovery, &count));
	OK(get((CK_UTF8CHAR_PTR)"PKCS 11", NULL, &interface, 0));
	api = interface->pFunctionList;
	CHECK(api->version.major == 3 && api->version.minor >= 2 && !interface->flags);
	CHECK(get(NULL, NULL, &interface, CKF_INTERFACE_FORK_SAFE) == CKR_ARGUMENTS_BAD);
	OK(api->C_Initialize(NULL));
	slot = find_slot((CK_FUNCTION_LIST_PTR)api);
	mechanisms(slot);
	OK(api->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session));
	if (pin_file) {
		FILE *file = fopen(pin_file, "r");
		CHECK(file && fgets(pin_buffer, sizeof(pin_buffer), file));
		fclose(file);
		pin_buffer[strcspn(pin_buffer, "\r\n")] = 0;
		pin = pin_buffer;
	}
	if (!pin) pin = "1234";
	OK(api->C_LoginUser(session, CKU_USER, (CK_UTF8CHAR_PTR)pin, strlen(pin), NULL, 0));
	CHECK(api->C_SessionCancel(session, 0) == CKR_FUNCTION_NOT_SUPPORTED);
	classical();
	pqc();
	OK(api->C_Logout(session));
	OK(api->C_CloseSession(session));
	CHECK(api->C_CloseSession(session) == CKR_SESSION_HANDLE_INVALID);
	OK(api->C_Finalize(NULL));
	dlclose(library);
	puts("PASS: complete remote smoke test");
	return 0;
}
