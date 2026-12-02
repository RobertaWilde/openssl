/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * A minimal test provider offering a single trivial digest, "PRIVDIG".
 * It is built several times under different module names (priprov1,
 * priprov2, priprov3) so that tests can load several providers that all
 * offer the same algorithm, which is required to exercise provider
 * priority based algorithm resolution.
 *
 * The provider learns its own name from the core and advertises it in the
 * algorithm property definition, just like real providers do.
 */

#include <string.h>
#include <openssl/bio.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

#define PRIVDIG_NAME "PRIVDIG"
#define PRIVDIG_SIZE 32
#define PRIVDIG_BLOCK 64

typedef struct pri_prov_ctx_st {
    char propdef[64];
    OSSL_ALGORITHM digests[2];
} PRI_PROV_CTX;

static void *pri_digest_newctx(void *provctx)
{
    return OPENSSL_zalloc(1);
}

static void pri_digest_freectx(void *ctx)
{
    OPENSSL_free(ctx);
}

static int pri_digest_init(void *ctx, const OSSL_PARAM params[])
{
    return 1;
}

static int pri_digest_update(void *ctx, const unsigned char *in, size_t inl)
{
    return 1;
}

static int pri_digest_final(void *ctx, unsigned char *out, size_t *outl,
    size_t outsz)
{
    if (outsz < PRIVDIG_SIZE)
        return 0;
    memset(out, 0xA5, PRIVDIG_SIZE);
    *outl = PRIVDIG_SIZE;
    return 1;
}

static int pri_digest_get_params(OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, PRIVDIG_SIZE))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, PRIVDIG_BLOCK))
        return 0;
    return 1;
}

static const OSSL_DISPATCH pri_digest_functions[] = {
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))pri_digest_newctx },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))pri_digest_freectx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))pri_digest_init },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))pri_digest_update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))pri_digest_final },
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))pri_digest_get_params },
    OSSL_DISPATCH_END
};

static const OSSL_ALGORITHM *pri_query(void *provctx, int operation_id,
    int *no_cache)
{
    PRI_PROV_CTX *pctx = provctx;

    *no_cache = 0;
    if (operation_id == OSSL_OP_DIGEST)
        return pctx->digests;
    return NULL;
}

static void pri_teardown(void *provctx)
{
    OPENSSL_free(provctx);
}

static const OSSL_DISPATCH pri_method[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))pri_teardown },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))pri_query },
    OSSL_DISPATCH_END
};

OSSL_provider_init_fn OSSL_provider_init; /* Check the function signature */
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
    const OSSL_DISPATCH *oin,
    const OSSL_DISPATCH **out,
    void **provctx)
{
    OSSL_FUNC_provider_name_fn *c_provider_name = NULL;
    const OSSL_DISPATCH *fns;
    const char *provname = "unknown";
    PRI_PROV_CTX *pctx;

    for (fns = oin; fns->function_id != 0; fns++) {
        if (fns->function_id == OSSL_FUNC_PROVIDER_NAME) {
            c_provider_name = OSSL_FUNC_provider_name(fns);
            break;
        }
    }
    if (c_provider_name != NULL)
        provname = c_provider_name(handle);

    if ((pctx = OPENSSL_zalloc(sizeof(*pctx))) == NULL)
        return 0;

    BIO_snprintf(pctx->propdef, sizeof(pctx->propdef), "provider=%s",
        provname);
    pctx->digests[0].algorithm_names = PRIVDIG_NAME;
    pctx->digests[0].property_definition = pctx->propdef;
    pctx->digests[0].implementation = pri_digest_functions;
    pctx->digests[0].algorithm_description = "trivial priority test digest";
    pctx->digests[1].algorithm_names = NULL;

    *provctx = pctx;
    *out = pri_method;
    return 1;
}
