#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/params.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c = (char)tolower((unsigned char)c);
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static unsigned char *decode_hex(const char *text, size_t *length)
{
    size_t i;
    unsigned char *result;
    *length = strlen(text);
    if ((*length & 1) != 0) return NULL;
    *length /= 2;
    result = (unsigned char *)OPENSSL_malloc(*length == 0 ? 1 : *length);
    if (result == NULL) return NULL;
    for (i = 0; i < *length; i++) {
        int hi = hex_value(text[2 * i]);
        int lo = hex_value(text[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            OPENSSL_free(result);
            return NULL;
        }
        result[i] = (unsigned char)((hi << 4) | lo);
    }
    return result;
}

static void print_hex(const unsigned char *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; i++) printf("%02x", data[i]);
    putchar('\n');
}

static EVP_PKEY *read_pem(const char *path, int private_key)
{
    BIO *bio = BIO_new_file(path, "rb");
    EVP_PKEY *key;
    if (bio == NULL) return NULL;
    key = private_key
        ? PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL)
        : PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
}

int main(int argc, char **argv)
{
    const char *algorithm;
    EVP_PKEY *private_key = NULL, *public_key = NULL;
    EVP_MD_CTX *ctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM params[2];
    unsigned char *message = NULL, *context = NULL, *signature = NULL, *output = NULL;
    size_t message_len = 0, context_len = 0, signature_len = 0, output_len = 0;
    int result = 1;

    if (argc != 7) {
        fprintf(stderr, "usage: mldsa_openssl <set> <private.pem> <public.pem> <message-hex> <context-hex> <signature-hex>\n");
        return 2;
    }
    algorithm = argv[1];
    private_key = read_pem(argv[2], 1);
    public_key = read_pem(argv[3], 0);
    message = decode_hex(argv[4], &message_len);
    context = decode_hex(argv[5], &context_len);
    signature = decode_hex(argv[6], &signature_len);
    if (private_key == NULL || public_key == NULL || message == NULL ||
        context == NULL || signature == NULL || context_len > 255) {
        fprintf(stderr, "invalid key, hex input, or context length\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    if (!EVP_PKEY_is_a(private_key, algorithm) || !EVP_PKEY_is_a(public_key, algorithm)) {
        fprintf(stderr, "key parameter set does not match %s\n", algorithm);
        goto cleanup;
    }
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, context_len);
    params[1] = OSSL_PARAM_construct_end();
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL ||
        EVP_DigestVerifyInit_ex(ctx, &pctx, NULL, NULL, NULL, public_key, params) != 1) {
        fprintf(stderr, "OpenSSL verify initialization failed\n");
        goto openssl_error;
    }
    if (EVP_DigestVerify(ctx, signature, signature_len, message, message_len) != 1) {
        fprintf(stderr, "OpenSSL rejected the C# signature\n");
        goto openssl_error;
    }
    EVP_MD_CTX_free(ctx);
    ctx = NULL;
    pctx = NULL;

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL ||
        EVP_DigestSignInit_ex(ctx, &pctx, NULL, NULL, NULL, private_key, params) != 1 ||
        EVP_DigestSign(ctx, NULL, &output_len, message, message_len) != 1) {
        fprintf(stderr, "OpenSSL signing initialization failed\n");
        goto openssl_error;
    }
    output = (unsigned char *)OPENSSL_malloc(output_len);
    if (output == NULL ||
        EVP_DigestSign(ctx, output, &output_len, message, message_len) != 1) {
        fprintf(stderr, "OpenSSL signing failed\n");
        goto openssl_error;
    }
    print_hex(output, output_len);
    result = 0;
    goto cleanup;

openssl_error:
    ERR_print_errors_fp(stderr);
cleanup:
    OPENSSL_free(output);
    OPENSSL_free(signature);
    OPENSSL_free(context);
    OPENSSL_free(message);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(public_key);
    EVP_PKEY_free(private_key);
    return result;
}
