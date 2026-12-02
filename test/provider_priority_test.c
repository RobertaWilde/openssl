/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Tests for explicit provider load-order / algorithm-priority control:
 *
 * - algorithm resolution is deterministic and independent of provider
 *   load order when explicit priorities are configured;
 * - the provider that actually supplied a fetched algorithm is queryable;
 * - conflicting equal explicit priorities are reported as an error
 *   instead of silently picking one implementation;
 * - configurations without priorities keep the historical behaviour.
 *
 * The tests use the test providers priprov1, priprov2 and priprov3, which
 * all offer the same digest "PRIVDIG".
 */

#include <string.h>
#include <openssl/crypto.h>
#include <openssl/cryptoerr.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include "testutil.h"

#define PRIVDIG "PRIVDIG"

static char *config_distinct = NULL;
static char *config_conflict = NULL;
static char *config_deferred = NULL;

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_CONFIG_DISTINCT,
    OPT_CONFIG_CONFLICT,
    OPT_CONFIG_DEFERRED,
    OPT_TEST_ENUM
} OPTION_CHOICE;

const OPTIONS *test_get_options(void)
{
    static const OPTIONS test_options[] = {
        { "config-distinct", OPT_CONFIG_DISTINCT, '<',
            "Config file activating priprov1/priprov2 with distinct priorities" },
        { "config-conflict", OPT_CONFIG_CONFLICT, '<',
            "Config file activating priprov1/priprov2 with equal priorities" },
        { "config-deferred", OPT_CONFIG_DEFERRED, '<',
            "Config file declaring priprov1/priprov2 without activation" },
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { NULL }
    };
    return test_options;
}

static OSSL_PROVIDER *load_one(OSSL_LIB_CTX *libctx, const char *name,
    int priority, int set_priority)
{
    OSSL_PROVIDER *prov = OSSL_PROVIDER_load(libctx, name);

    if (prov == NULL
        || (set_priority && !OSSL_PROVIDER_set_priority(prov, priority))) {
        OSSL_PROVIDER_unload(prov);
        return NULL;
    }
    return prov;
}

/*
 * Fetch PRIVDIG from |libctx| and check that it is provided by
 * |expected_prov| (NULL means the fetch must fail).
 */
static int check_resolution(OSSL_LIB_CTX *libctx, const char *expected_prov,
    int expected_priority)
{
    EVP_MD *md = EVP_MD_fetch(libctx, PRIVDIG, NULL);
    const OSSL_PROVIDER *prov;
    int ret = 0;

    if (expected_prov == NULL) {
        ret = TEST_ptr_null(md);
        EVP_MD_free(md);
        return ret;
    }

    if (!TEST_ptr(md))
        return 0;

    prov = EVP_MD_get0_provider(md);
    if (TEST_ptr(prov)
        && TEST_str_eq(OSSL_PROVIDER_get0_name(prov), expected_prov)
        && TEST_int_eq(OSSL_PROVIDER_get_priority(prov), expected_priority))
        ret = 1;

    EVP_MD_free(md);
    return ret;
}

/*
 * The same three providers with the same explicit priorities are loaded
 * in three different orders.  The resolution must be identical (and
 * queryable) in all of them: priprov2 has the highest priority (30).
 */
static int test_load_order_independence(void)
{
    static const char *const orders[3][3] = {
        { "priprov1", "priprov2", "priprov3" },
        { "priprov3", "priprov2", "priprov1" },
        { "priprov2", "priprov3", "priprov1" }
    };
    static const struct {
        const char *name;
        int priority;
    } prios[] = {
        { "priprov1", 10 },
        { "priprov2", 30 },
        { "priprov3", 20 }
    };
    int ret = 0;
    size_t i, j;

    for (i = 0; i < OSSL_NELEM(orders); i++) {
        OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
        OSSL_PROVIDER *provs[3] = { NULL, NULL, NULL };
        int ok = 0;

        if (!TEST_ptr(libctx))
            goto end;
        for (j = 0; j < 3; j++) {
            size_t k;

            for (k = 0; k < OSSL_NELEM(prios); k++)
                if (strcmp(orders[i][j], prios[k].name) == 0)
                    break;
            if (!TEST_size_t_lt(k, OSSL_NELEM(prios)))
                goto next;
            provs[j] = load_one(libctx, prios[k].name, prios[k].priority, 1);
            if (!TEST_ptr(provs[j]))
                goto next;
        }

        ok = check_resolution(libctx, "priprov2", 30);

    next:
        for (j = 0; j < 3; j++)
            OSSL_PROVIDER_unload(provs[j]);
        OSSL_LIB_CTX_free(libctx);
        if (!ok)
            goto end;
    }

    ret = 1;
end:
    return ret;
}

/*
 * Two providers with the same explicitly configured priority offering the
 * same algorithm: the fetch must fail with an error, not silently pick
 * one.  Raising one provider's priority afterwards must resolve it.
 */
static int test_priority_conflict(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov1 = NULL, *prov2 = NULL;
    unsigned long err;
    int found_conflict_err = 0;
    int ret = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(prov1 = load_one(libctx, "priprov1", 50, 1))
        || !TEST_ptr(prov2 = load_one(libctx, "priprov2", 50, 1)))
        goto end;

    if (!check_resolution(libctx, NULL, 0))
        goto end;
    while ((err = ERR_get_error()) != 0)
        if (ERR_GET_REASON(err) == CRYPTO_R_AMBIGUOUS_PROVIDER_PRIORITY)
            found_conflict_err = 1;
    if (!TEST_true(found_conflict_err))
        goto end;

    /* Breaking the tie must make the resolution deterministic again */
    if (!TEST_true(OSSL_PROVIDER_set_priority(prov2, 51))
        || !check_resolution(libctx, "priprov2", 51))
        goto end;

    ret = 1;
end:
    OSSL_PROVIDER_unload(prov1);
    OSSL_PROVIDER_unload(prov2);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * Without explicit priorities the historical behaviour is preserved:
 * no error is raised and the first loaded provider wins.
 */
static int test_legacy_resolution(void)
{
    static const char *const orders[2][2] = {
        { "priprov1", "priprov2" },
        { "priprov2", "priprov1" }
    };
    int ret = 0;
    size_t i, j;

    for (i = 0; i < OSSL_NELEM(orders); i++) {
        OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
        OSSL_PROVIDER *provs[2] = { NULL, NULL };
        int ok = 0;

        if (!TEST_ptr(libctx))
            goto end;
        for (j = 0; j < 2; j++) {
            provs[j] = load_one(libctx, orders[i][j], 0, 0);
            if (!TEST_ptr(provs[j]))
                goto next;
        }

        ok = check_resolution(libctx, orders[i][0], 0);

    next:
        for (j = 0; j < 2; j++)
            OSSL_PROVIDER_unload(provs[j]);
        OSSL_LIB_CTX_free(libctx);
        if (!ok)
            goto end;
    }

    ret = 1;
end:
    return ret;
}

/*
 * A property query that matches only one provider must win over provider
 * priorities.
 */
static int test_property_query_dominates(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov1 = NULL, *prov2 = NULL;
    EVP_MD *md = NULL;
    int ret = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(prov1 = load_one(libctx, "priprov1", 10, 1))
        || !TEST_ptr(prov2 = load_one(libctx, "priprov2", 20, 1)))
        goto end;

    if (!TEST_ptr(md = EVP_MD_fetch(libctx, PRIVDIG, "provider=priprov1")))
        goto end;
    if (!TEST_str_eq(OSSL_PROVIDER_get0_name(EVP_MD_get0_provider(md)),
            "priprov1"))
        goto end;

    ret = 1;
end:
    EVP_MD_free(md);
    OSSL_PROVIDER_unload(prov1);
    OSSL_PROVIDER_unload(prov2);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * Priorities configured through a config file must be honoured, both for
 * immediately activated providers and for providers that are only
 * declared (activated later on demand).
 */
static int test_config_priorities(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov1 = NULL, *prov2 = NULL;
    int ret = 0;

    /* Distinct priorities: priprov2 (20) beats priprov1 (10) */
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_LIB_CTX_load_config(libctx, config_distinct))
        || !check_resolution(libctx, "priprov2", 20))
        goto end;
    OSSL_LIB_CTX_free(libctx);
    libctx = NULL;

    /* Conflicting equal priorities in a config file must error out */
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_LIB_CTX_load_config(libctx, config_conflict))
        || !check_resolution(libctx, NULL, 0))
        goto end;
    ERR_clear_error();
    OSSL_LIB_CTX_free(libctx);
    libctx = NULL;

    /* Deferred (not pre-activated) providers pick up their priority too */
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_LIB_CTX_load_config(libctx, config_deferred))
        || !TEST_ptr(prov1 = OSSL_PROVIDER_load(libctx, "priprov1"))
        || !TEST_ptr(prov2 = OSSL_PROVIDER_load(libctx, "priprov2"))
        || !TEST_int_eq(OSSL_PROVIDER_get_priority(prov1), 10)
        || !TEST_int_eq(OSSL_PROVIDER_get_priority(prov2), 20)
        || !check_resolution(libctx, "priprov2", 20))
        goto end;

    ret = 1;
end:
    OSSL_PROVIDER_unload(prov1);
    OSSL_PROVIDER_unload(prov2);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

int setup_tests(void)
{
    OPTION_CHOICE o;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_CONFIG_DISTINCT:
            config_distinct = (char *)opt_arg();
            break;
        case OPT_CONFIG_CONFLICT:
            config_conflict = (char *)opt_arg();
            break;
        case OPT_CONFIG_DEFERRED:
            config_deferred = (char *)opt_arg();
            break;
        case OPT_TEST_CASES:
            break;
        default:
        case OPT_ERR:
            return 0;
        }
    }

    if (config_distinct == NULL || config_conflict == NULL
        || config_deferred == NULL) {
        TEST_error("config file arguments are required");
        return 0;
    }

    ADD_TEST(test_load_order_independence);
    ADD_TEST(test_priority_conflict);
    ADD_TEST(test_legacy_resolution);
    ADD_TEST(test_property_query_dominates);
    ADD_TEST(test_config_priorities);
    return 1;
}
