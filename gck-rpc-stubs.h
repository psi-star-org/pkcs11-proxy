/* These PKCS #11 3.x functions are also unsupported by SoftHSM.
 * Use correctly typed entry points, never incompatible function-pointer casts.
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#define UNSUPPORTED(NAME, ARGS) static CK_RV rpc_##NAME ARGS { return CKR_FUNCTION_NOT_SUPPORTED; }
#define SESSION CK_SESSION_HANDLE session
#define PARAM void *parameter, CK_ULONG parameter_len
#define DATA CK_BYTE_PTR data, CK_ULONG data_len
#define INIT SESSION, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key
UNSUPPORTED(C_SessionCancel, (SESSION, CK_FLAGS flags))
UNSUPPORTED(C_MessageEncryptInit, (INIT))
UNSUPPORTED(C_MessageDecryptInit, (INIT))
UNSUPPORTED(C_MessageSignInit, (INIT))
UNSUPPORTED(C_MessageVerifyInit, (INIT))
UNSUPPORTED(C_EncryptMessage, (SESSION, PARAM, CK_BYTE_PTR aad, CK_ULONG aad_len, DATA, CK_BYTE_PTR out, CK_ULONG_PTR out_len))
UNSUPPORTED(C_DecryptMessage, (SESSION, PARAM, CK_BYTE_PTR aad, CK_ULONG aad_len, DATA, CK_BYTE_PTR out, CK_ULONG_PTR out_len))
UNSUPPORTED(C_EncryptMessageBegin, (SESSION, PARAM, CK_BYTE_PTR aad, CK_ULONG aad_len))
UNSUPPORTED(C_DecryptMessageBegin, (SESSION, PARAM, CK_BYTE_PTR aad, CK_ULONG aad_len))
UNSUPPORTED(C_EncryptMessageNext, (SESSION, PARAM, DATA, CK_BYTE_PTR out, CK_ULONG_PTR out_len, CK_FLAGS flags))
UNSUPPORTED(C_DecryptMessageNext, (SESSION, PARAM, DATA, CK_BYTE_PTR out, CK_ULONG_PTR out_len, CK_FLAGS flags))
UNSUPPORTED(C_MessageEncryptFinal, (SESSION))
UNSUPPORTED(C_MessageDecryptFinal, (SESSION))
UNSUPPORTED(C_SignMessage, (SESSION, PARAM, DATA, CK_BYTE_PTR signature, CK_ULONG_PTR signature_len))
UNSUPPORTED(C_SignMessageBegin, (SESSION, PARAM))
UNSUPPORTED(C_SignMessageNext, (SESSION, PARAM, DATA, CK_BYTE_PTR signature, CK_ULONG_PTR signature_len))
UNSUPPORTED(C_MessageSignFinal, (SESSION))
UNSUPPORTED(C_VerifyMessage, (SESSION, PARAM, DATA, CK_BYTE_PTR signature, CK_ULONG signature_len))
UNSUPPORTED(C_VerifyMessageBegin, (SESSION, PARAM))
UNSUPPORTED(C_VerifyMessageNext, (SESSION, PARAM, DATA, CK_BYTE_PTR signature, CK_ULONG signature_len))
UNSUPPORTED(C_MessageVerifyFinal, (SESSION))
UNSUPPORTED(C_VerifySignatureInit, (INIT, CK_BYTE_PTR signature, CK_ULONG signature_len))
UNSUPPORTED(C_VerifySignature, (SESSION, DATA))
UNSUPPORTED(C_VerifySignatureUpdate, (SESSION, DATA))
UNSUPPORTED(C_VerifySignatureFinal, (SESSION))
UNSUPPORTED(C_GetSessionValidationFlags, (SESSION, CK_SESSION_VALIDATION_FLAGS_TYPE type, CK_FLAGS_PTR flags))
UNSUPPORTED(C_AsyncComplete, (SESSION, CK_UTF8CHAR_PTR name, CK_ASYNC_DATA_PTR result))
UNSUPPORTED(C_AsyncGetID, (SESSION, CK_UTF8CHAR_PTR name, CK_ULONG_PTR id))
UNSUPPORTED(C_AsyncJoin, (SESSION, CK_UTF8CHAR_PTR name, CK_ULONG id, DATA))
UNSUPPORTED(C_WrapKeyAuthenticated, (SESSION, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE wrapping_key, CK_OBJECT_HANDLE key, CK_BYTE_PTR aad, CK_ULONG aad_len, CK_BYTE_PTR out, CK_ULONG_PTR out_len))
UNSUPPORTED(C_UnwrapKeyAuthenticated, (SESSION, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE wrapping_key, DATA, CK_ATTRIBUTE_PTR attributes, CK_ULONG count, CK_BYTE_PTR aad, CK_ULONG aad_len, CK_OBJECT_HANDLE_PTR key))
#undef INIT
#undef DATA
#undef PARAM
#undef SESSION
#undef UNSUPPORTED
