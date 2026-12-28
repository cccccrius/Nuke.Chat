#pragma once

#include <dlfcn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <string>

struct OpenSslDyn {
    void *crypto_handle = nullptr;
    void *ssl_handle = nullptr;

    unsigned char *(*fn_SHA1)(const unsigned char *, size_t, unsigned char *) = nullptr;
    int (*fn_EVP_EncodeBlock)(unsigned char *, const unsigned char *, int) = nullptr;
    unsigned long (*fn_ERR_get_error)(void) = nullptr;
    void (*fn_ERR_clear_error)(void) = nullptr;

    const SSL_METHOD *(*fn_TLS_server_method)(void) = nullptr;
    SSL_CTX *(*fn_SSL_CTX_new)(const SSL_METHOD *) = nullptr;
    void (*fn_SSL_CTX_free)(SSL_CTX *) = nullptr;
    long (*fn_SSL_CTX_ctrl)(SSL_CTX *, int, long, void *) = nullptr;
    int (*fn_SSL_CTX_use_certificate_chain_file)(SSL_CTX *, const char *) = nullptr;
    int (*fn_SSL_CTX_use_PrivateKey_file)(SSL_CTX *, const char *, int) = nullptr;

    SSL *(*fn_SSL_new)(SSL_CTX *) = nullptr;
    void (*fn_SSL_free)(SSL *) = nullptr;
    int (*fn_SSL_set_fd)(SSL *, int) = nullptr;
    int (*fn_SSL_accept)(SSL *) = nullptr;
    int (*fn_SSL_read)(SSL *, void *, int) = nullptr;
    int (*fn_SSL_write)(SSL *, const void *, int) = nullptr;
    int (*fn_SSL_shutdown)(SSL *) = nullptr;
    int (*fn_SSL_pending)(const SSL *) = nullptr;
    int (*fn_SSL_get_error)(const SSL *, int) = nullptr;
};

inline OpenSslDyn &openssl_dyn() {
    static OpenSslDyn inst;
    return inst;
}

template <typename Fn>
inline bool load_sym(void *handle, const char *name, Fn &out, std::string &err) {
    dlerror();
    void *sym = dlsym(handle, name);
    const char *e = dlerror();
    if (e || !sym) {
        err = std::string("Symbole OpenSSL introuvable : ") + name;
        return false;
    }
    out = reinterpret_cast<Fn>(sym);
    return true;
}

inline bool init_openssl_dyn(std::string &err) {
    auto &o = openssl_dyn();
    if (o.ssl_handle && o.crypto_handle) return true;

    const char *crypto_candidates[] = {"libcrypto.so.4", "libcrypto.so.3", "libcrypto.so"};
    const char *ssl_candidates[]    = {"libssl.so.4",    "libssl.so.3",    "libssl.so"};

    for (const char *name : crypto_candidates) {
        o.crypto_handle = dlopen(name, RTLD_NOW | RTLD_GLOBAL);
        if (o.crypto_handle) break;
    }
    if (!o.crypto_handle) {
        err = "Impossible de charger libcrypto (.so.4 / .so.3) via dlopen.";
        return false;
    }

    for (const char *name : ssl_candidates) {
        o.ssl_handle = dlopen(name, RTLD_NOW | RTLD_GLOBAL);
        if (o.ssl_handle) break;
    }
    if (!o.ssl_handle) {
        err = "Impossible de charger libssl (.so.4 / .so.3) via dlopen.";
        return false;
    }

    return load_sym(o.crypto_handle, "SHA1", o.fn_SHA1, err) &&
           load_sym(o.crypto_handle, "EVP_EncodeBlock", o.fn_EVP_EncodeBlock, err) &&
           load_sym(o.crypto_handle, "ERR_get_error", o.fn_ERR_get_error, err) &&
           load_sym(o.crypto_handle, "ERR_clear_error", o.fn_ERR_clear_error, err) &&
           load_sym(o.ssl_handle, "TLS_server_method", o.fn_TLS_server_method, err) &&
           load_sym(o.ssl_handle, "SSL_CTX_new", o.fn_SSL_CTX_new, err) &&
           load_sym(o.ssl_handle, "SSL_CTX_free", o.fn_SSL_CTX_free, err) &&
           load_sym(o.ssl_handle, "SSL_CTX_ctrl", o.fn_SSL_CTX_ctrl, err) &&
           load_sym(o.ssl_handle, "SSL_CTX_use_certificate_chain_file", o.fn_SSL_CTX_use_certificate_chain_file, err) &&
           load_sym(o.ssl_handle, "SSL_CTX_use_PrivateKey_file", o.fn_SSL_CTX_use_PrivateKey_file, err) &&
           load_sym(o.ssl_handle, "SSL_new", o.fn_SSL_new, err) &&
           load_sym(o.ssl_handle, "SSL_free", o.fn_SSL_free, err) &&
           load_sym(o.ssl_handle, "SSL_set_fd", o.fn_SSL_set_fd, err) &&
           load_sym(o.ssl_handle, "SSL_accept", o.fn_SSL_accept, err) &&
           load_sym(o.ssl_handle, "SSL_read", o.fn_SSL_read, err) &&
           load_sym(o.ssl_handle, "SSL_write", o.fn_SSL_write, err) &&
           load_sym(o.ssl_handle, "SSL_shutdown", o.fn_SSL_shutdown, err) &&
           load_sym(o.ssl_handle, "SSL_pending", o.fn_SSL_pending, err) &&
           load_sym(o.ssl_handle, "SSL_get_error", o.fn_SSL_get_error, err);
}

#undef SHA1
#define SHA1(...) (openssl_dyn().fn_SHA1(__VA_ARGS__))
#undef EVP_EncodeBlock
#define EVP_EncodeBlock(...) (openssl_dyn().fn_EVP_EncodeBlock(__VA_ARGS__))
#undef ERR_get_error
#define ERR_get_error() (openssl_dyn().fn_ERR_get_error())
#undef ERR_clear_error
#define ERR_clear_error() (openssl_dyn().fn_ERR_clear_error())

#undef TLS_server_method
#define TLS_server_method() (openssl_dyn().fn_TLS_server_method())
#undef SSL_CTX_new
#define SSL_CTX_new(...) (openssl_dyn().fn_SSL_CTX_new(__VA_ARGS__))
#undef SSL_CTX_free
#define SSL_CTX_free(...) (openssl_dyn().fn_SSL_CTX_free(__VA_ARGS__))
#undef SSL_CTX_set_min_proto_version
#define SSL_CTX_set_min_proto_version(ctx, ver) \
    (openssl_dyn().fn_SSL_CTX_ctrl((ctx), SSL_CTRL_SET_MIN_PROTO_VERSION, (ver), nullptr))
#undef SSL_CTX_use_certificate_chain_file
#define SSL_CTX_use_certificate_chain_file(...) (openssl_dyn().fn_SSL_CTX_use_certificate_chain_file(__VA_ARGS__))
#undef SSL_CTX_use_PrivateKey_file
#define SSL_CTX_use_PrivateKey_file(...) (openssl_dyn().fn_SSL_CTX_use_PrivateKey_file(__VA_ARGS__))

#undef SSL_new
#define SSL_new(...) (openssl_dyn().fn_SSL_new(__VA_ARGS__))
#undef SSL_free
#define SSL_free(...) (openssl_dyn().fn_SSL_free(__VA_ARGS__))
#undef SSL_set_fd
#define SSL_set_fd(...) (openssl_dyn().fn_SSL_set_fd(__VA_ARGS__))
#undef SSL_accept
#define SSL_accept(...) (openssl_dyn().fn_SSL_accept(__VA_ARGS__))
#undef SSL_read
#define SSL_read(...) (openssl_dyn().fn_SSL_read(__VA_ARGS__))
#undef SSL_write
#define SSL_write(...) (openssl_dyn().fn_SSL_write(__VA_ARGS__))
#undef SSL_shutdown
#define SSL_shutdown(...) (openssl_dyn().fn_SSL_shutdown(__VA_ARGS__))
#undef SSL_pending
#define SSL_pending(...) (openssl_dyn().fn_SSL_pending(__VA_ARGS__))
#undef SSL_get_error
#define SSL_get_error(...) (openssl_dyn().fn_SSL_get_error(__VA_ARGS__))
