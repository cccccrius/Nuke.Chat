#pragma once
/* Chargement dynamique d'OpenSSL (libssl.so.4 / libssl.so.3 / libssl.so.1.1 / libssl.so)
 * Permet d'exécuter le même binaire sur Ubuntu 24.04 (OpenSSL 3), Ubuntu 26.04/26.10 (OpenSSL 4),
 * Debian, Fedora ou Arch sans dépendance SONAME codée en dur ni en-têtes libssl-dev. */

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>

struct SSL;
struct SSL_CTX;
struct SSL_METHOD;

constexpr int SSL_ERROR_WANT_READ = 2;
constexpr int SSL_ERROR_WANT_WRITE = 3;
constexpr int SSL_FILETYPE_PEM = 1;
constexpr int TLS1_2_VERSION = 0x0303;
constexpr unsigned long SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
constexpr size_t SHA_DIGEST_LENGTH = 20;

struct DynSSL {
    void *h_crypto = nullptr;
    void *h_ssl = nullptr;

    // libcrypto
    void (*ERR_clear_error)() = nullptr;
    unsigned char *(*SHA1)(const unsigned char *, size_t, unsigned char *) = nullptr;
    int (*EVP_EncodeBlock)(unsigned char *, const unsigned char *, int) = nullptr;

    // libssl
    const SSL_METHOD *(*TLS_server_method)() = nullptr;
    SSL_CTX *(*SSL_CTX_new)(const SSL_METHOD *) = nullptr;
    void (*SSL_CTX_free)(SSL_CTX *) = nullptr;
    long (*SSL_CTX_ctrl)(SSL_CTX *, int, long, void *) = nullptr;
    int (*SSL_CTX_use_certificate_chain_file)(SSL_CTX *, const char *) = nullptr;
    int (*SSL_CTX_use_PrivateKey_file)(SSL_CTX *, const char *, int) = nullptr;

    SSL *(*SSL_new)(SSL_CTX *) = nullptr;
    void (*SSL_free)(SSL *) = nullptr;
    int (*SSL_set_fd)(SSL *, int) = nullptr;
    int (*SSL_accept)(SSL *) = nullptr;
    int (*SSL_read)(SSL *, void *, int) = nullptr;
    int (*SSL_write)(SSL *, const void *, int) = nullptr;
    int (*SSL_shutdown)(SSL *) = nullptr;
    int (*SSL_get_error)(const SSL *, int) = nullptr;
    int (*SSL_pending)(const SSL *) = nullptr;

    static void *open_any(const char *const *candidates, int flags) {
        for (int i = 0; candidates[i]; ++i) {
            if (void *h = dlopen(candidates[i], flags)) return h;
        }
        return nullptr;
    }

    template <typename Fn>
    static bool load_sym(void *handle, const char *name, Fn &out) {
        dlerror();
        void *p = dlsym(handle, name);
        if (!p) return false;
        out = reinterpret_cast<Fn>(p);
        return true;
    }

    bool init() {
        if (h_ssl && h_crypto) return true;
        static const char *const crypto_names[] = {
            "libcrypto.so.4", "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so", nullptr
        };
        static const char *const ssl_names[] = {
            "libssl.so.4", "libssl.so.3", "libssl.so.1.1", "libssl.so", nullptr
        };
        h_crypto = open_any(crypto_names, RTLD_NOW | RTLD_GLOBAL);
        h_ssl = open_any(ssl_names, RTLD_NOW | RTLD_GLOBAL);
        if (!h_crypto || !h_ssl) return false;

        bool ok = true;
        ok &= load_sym(h_crypto, "ERR_clear_error", ERR_clear_error);
        ok &= load_sym(h_crypto, "SHA1", SHA1);
        ok &= load_sym(h_crypto, "EVP_EncodeBlock", EVP_EncodeBlock);

        ok &= load_sym(h_ssl, "TLS_server_method", TLS_server_method);
        ok &= load_sym(h_ssl, "SSL_CTX_new", SSL_CTX_new);
        ok &= load_sym(h_ssl, "SSL_CTX_free", SSL_CTX_free);
        ok &= load_sym(h_ssl, "SSL_CTX_ctrl", SSL_CTX_ctrl);
        ok &= load_sym(h_ssl, "SSL_CTX_use_certificate_chain_file", SSL_CTX_use_certificate_chain_file);
        ok &= load_sym(h_ssl, "SSL_CTX_use_PrivateKey_file", SSL_CTX_use_PrivateKey_file);

        ok &= load_sym(h_ssl, "SSL_new", SSL_new);
        ok &= load_sym(h_ssl, "SSL_free", SSL_free);
        ok &= load_sym(h_ssl, "SSL_set_fd", SSL_set_fd);
        ok &= load_sym(h_ssl, "SSL_accept", SSL_accept);
        ok &= load_sym(h_ssl, "SSL_read", SSL_read);
        ok &= load_sym(h_ssl, "SSL_write", SSL_write);
        ok &= load_sym(h_ssl, "SSL_shutdown", SSL_shutdown);
        ok &= load_sym(h_ssl, "SSL_get_error", SSL_get_error);
        ok &= load_sym(h_ssl, "SSL_pending", SSL_pending);
        return ok;
    }
};

inline DynSSL &dyn_ssl() {
    static DynSSL inst;
    static bool initialized = false;
    if (!initialized) {
        initialized = true;
        if (!inst.init()) {
            std::fprintf(stderr, "[ERREUR FATALE] Aucune bibliothèque OpenSSL compatible (libssl.so.4 / libssl.so.3 / libssl.so.1.1) trouvée sur le système.\n");
            std::exit(1);
        }
    }
    return inst;
}

#define ERR_clear_error (dyn_ssl().ERR_clear_error)
#define SHA1 (dyn_ssl().SHA1)
#define EVP_EncodeBlock (dyn_ssl().EVP_EncodeBlock)
#define TLS_server_method (dyn_ssl().TLS_server_method)
#define SSL_CTX_new (dyn_ssl().SSL_CTX_new)
#define SSL_CTX_free (dyn_ssl().SSL_CTX_free)
#define SSL_CTX_set_min_proto_version(ctx, version) \
    (dyn_ssl().SSL_CTX_ctrl((ctx), SSL_CTRL_SET_MIN_PROTO_VERSION, (version), nullptr))
#define SSL_CTX_use_certificate_chain_file (dyn_ssl().SSL_CTX_use_certificate_chain_file)
#define SSL_CTX_use_PrivateKey_file (dyn_ssl().SSL_CTX_use_PrivateKey_file)
#define SSL_new (dyn_ssl().SSL_new)
#define SSL_free (dyn_ssl().SSL_free)
#define SSL_set_fd (dyn_ssl().SSL_set_fd)
#define SSL_accept (dyn_ssl().SSL_accept)
#define SSL_read (dyn_ssl().SSL_read)
#define SSL_write (dyn_ssl().SSL_write)
#define SSL_shutdown (dyn_ssl().SSL_shutdown)
#define SSL_get_error (dyn_ssl().SSL_get_error)
#define SSL_pending (dyn_ssl().SSL_pending)
