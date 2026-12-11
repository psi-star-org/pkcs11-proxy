
Building PKCS11 Proxy
=====================

Make sure the relevant OpenSSL dev tools are installed.
For OS/X, just do :-
brew install openssl

On Linux (CMake 3.16+, C compiler, OpenSSL development files, pthreads,
and Python 3 for the tests)::

  cmake -S . -B build-linux -DCMAKE_BUILD_TYPE=RelWithDebInfo
  cmake --build build-linux -j
  ctest --test-dir build-linux --output-on-failure
  cmake --install build-linux

For a private OpenSSL installation, add
``-DOPENSSL_ROOT_DIR=/path/to/openssl``. Set ``LD_LIBRARY_PATH`` if its
shared libraries are not in the runtime loader's search path. The proxy
does not itself implement PQC: the server's PKCS #11 module supplies it.

``CMAKE_INSTALL_PREFIX`` and ``CMAKE_INSTALL_LIBDIR`` control the installed
module location. ``BUILD_TESTING=OFF`` omits test executables and the Python
dependency. The historical seccomp syscall filter is disabled by default:
it predates current SoftHSM/OpenSSL and is not a suitable modern sandbox.
``-DENABLE_SECCOMP=ON`` requires libseccomp development files and a filter
review for the module/provider actually in use.

On Linux RPM based systems, you can also create an RPM package via :-

make package
