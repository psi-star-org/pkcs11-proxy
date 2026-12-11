
PKCS11 Proxy
============

This fork has the following additional features:

- support for running in "inetd mode", useful for calling directly from stunnel
- seccomp syscall filtering (only tested in inetd-mode)
- getaddrinfo support for IPv6, fallback and DNS resolution
- TLS-PSK support to optionally encrypt communication
- OS/X build support

Plus a number of important bug fixes. This version passes the SoftHSM test
suite.

SoftHSM PKCS #11 3.2 support
--------------------------

This fork mirrors the existing SoftHSM PKCS #11 API, including ML-DSA and
ML-KEM when the loaded module advertises them. Mechanism enumeration and
metadata are returned unchanged, not filtered through a proxy whitelist.
The daemon prefers ``C_GetInterface`` and falls back to ``C_GetFunctionList``
for older modules. The client exports both discovery entry points and the
legacy function-list ABI. Discovery contacts the configured server, even
before initialization, so unavailable/newer interfaces are not invented.
Fork-safety is deliberately not advertised.

The implemented 3.x additions are ``C_LoginUser``, ``C_EncapsulateKey`` and
``C_DecapsulateKey``. As in SoftHSM, message APIs, session cancellation,
verify-signature, validation, asynchronous and authenticated-wrap additions
return ``CKR_FUNCTION_NOT_SUPPORTED``. This is a SoftHSM mirror, not a
generic implementation of arbitrary newer module extensions. Composite
cryptography is not added or registered by this proxy.

Protocol **version 4** replaces the unsafe native mechanism/attribute
structures with bounded, pointer-free encodings. Client and daemon must be
upgraded together; v3 handshakes are rejected rather than interpreting
native pointers. Legacy PKCS #11 application APIs remain available.
Integers are network-order 64-bit values, byte strings have explicit
lengths, and nested buffers/templates are reconstructed in server memory.
OAEP, PSS, GCM, CTR, ECDH, RSA-AES wrapping, encryption-data derivation,
concatenation, EdDSA and ML-DSA context/hedge parameters are supported.
An unknown mechanism with no parameters can pass through; unknown
nonempty parameter layouts are rejected, never copied as possible
pointers. Every mechanism currently advertised by the matching SoftHSM
has a supported layout. ML-KEM key-generation parameter sets are
``CKA_PARAMETER_SET`` attributes, not mechanism parameters.

Session and object handles are mapped per remote application, including
handles returned by KEM and object searches. KEM encapsulation preserves
size-query/short-buffer behavior without creating a key on a short buffer.
RPC frames are capped at 64 MiB, individual mechanism parameters/attribute
values at 16 MiB, and nested templates at eight levels.

See BUILD.rst and USAGE for building, TLS configuration and integration tests.

Container packaging and deployment are maintained separately in
https://github.com/yamian2/quahog-hsm, which pins this fork together with
https://github.com/yamian2/SoftHSMv2. This repository owns the proxy
client/daemon, wire protocol, mechanism marshalling and their tests.
