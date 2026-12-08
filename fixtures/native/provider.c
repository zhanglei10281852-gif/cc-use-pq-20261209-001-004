#include <stddef.h>
#include <openssl/sha.h>

typedef void (*observer)(void *);

static int digest_impl(observer observe, const unsigned char *bytes, size_t length) {
    unsigned char digest[SHA512_DIGEST_LENGTH];

observed_inner:
    observe(&&observed_inner);
#ifdef CANDIDATE
    if (SHA512(bytes, length, digest) == NULL) {
        return -1;
    }
#else
    if (SHA256(bytes, length, digest) == NULL) {
        return -1;
    }
#endif
    return digest[0];
}

int provider_digest(observer observe, const unsigned char *bytes, size_t length) {
observed:
    observe(&&observed);
    return digest_impl(observe, bytes, length);
}
