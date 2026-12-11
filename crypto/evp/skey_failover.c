/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "internal/common.h"

typedef struct evp_skey_failover_entry_st {
    char *name;
    char *type_name;
    EVP_SKEY *keys[2];
} EVP_SKEY_FAILOVER_ENTRY;

struct evp_skey_failover_st {
    OSSL_LIB_CTX *libctx[2];
    char *propquery;
    CRYPTO_RWLOCK *lock;
    EVP_SKEY_FAILOVER_ENTRY **entries;
    size_t num_entries;
    size_t capacity;
    int active;
};

static void failover_entry_free(EVP_SKEY_FAILOVER_ENTRY *entry)
{
    if (entry == NULL)
        return;

    EVP_SKEY_free(entry->keys[0]);
    EVP_SKEY_free(entry->keys[1]);
    OPENSSL_free(entry->type_name);
    OPENSSL_free(entry->name);
    OPENSSL_free(entry);
}

static size_t find_entry(const EVP_SKEY_FAILOVER *failover, const char *name,
    int *found)
{
    size_t lo = 0, hi = failover->num_entries;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int cmp = strcmp(name, failover->entries[mid]->name);

        if (cmp == 0) {
            *found = 1;
            return mid;
        }
        if (cmp < 0)
            hi = mid;
        else
            lo = mid + 1;
    }

    *found = 0;
    return lo;
}

static int capture_params(const OSSL_PARAM params[], void *arg)
{
    OSSL_PARAM **captured = arg;

    *captured = OSSL_PARAM_dup(params);
    return *captured != NULL;
}

static EVP_SKEY *import_to_region(OSSL_LIB_CTX *libctx,
    const char *type_name,
    const char *propquery,
    const OSSL_PARAM *params)
{
    EVP_SKEYMGMT *skeymgmt = NULL;
    EVP_SKEY *key = NULL;

    skeymgmt = EVP_SKEYMGMT_fetch(libctx, type_name, propquery);
    if (skeymgmt == NULL) {
        ERR_raise_data(ERR_LIB_EVP, EVP_R_UNSUPPORTED_KEY_TYPE,
            "key type=%s", type_name);
        return NULL;
    }

    key = EVP_SKEY_import_SKEYMGMT(libctx, skeymgmt,
        OSSL_SKEYMGMT_SELECT_ALL, params);
    EVP_SKEYMGMT_free(skeymgmt);
    return key;
}

EVP_SKEY_FAILOVER *EVP_SKEY_FAILOVER_new(OSSL_LIB_CTX *primary_libctx,
    OSSL_LIB_CTX *standby_libctx,
    const char *propquery)
{
    EVP_SKEY_FAILOVER *failover = NULL;

    if (primary_libctx == standby_libctx) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_INVALID_ARGUMENT);
        return NULL;
    }

    failover = OPENSSL_zalloc(sizeof(*failover));
    if (failover == NULL)
        return NULL;

    failover->lock = CRYPTO_THREAD_lock_new();
    if (failover->lock == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_CRYPTO_LIB);
        goto err;
    }

    if (propquery != NULL) {
        failover->propquery = OPENSSL_strdup(propquery);
        if (failover->propquery == NULL)
            goto err;
    }

    failover->libctx[EVP_SKEY_REGION_PRIMARY] = primary_libctx;
    failover->libctx[EVP_SKEY_REGION_STANDBY] = standby_libctx;
    failover->active = EVP_SKEY_REGION_PRIMARY;
    return failover;

err:
    EVP_SKEY_FAILOVER_free(failover);
    return NULL;
}

void EVP_SKEY_FAILOVER_free(EVP_SKEY_FAILOVER *failover)
{
    size_t i;

    if (failover == NULL)
        return;

    for (i = 0; i < failover->num_entries; i++)
        failover_entry_free(failover->entries[i]);
    OPENSSL_free(failover->entries);
    OPENSSL_free(failover->propquery);
    CRYPTO_THREAD_lock_free(failover->lock);
    OPENSSL_free(failover);
}

int EVP_SKEY_FAILOVER_publish(EVP_SKEY_FAILOVER *failover, const char *name,
    EVP_SKEY *key)
{
    EVP_SKEY_FAILOVER_ENTRY *entry = NULL, *old = NULL;
    const char *type_name = NULL;
    OSSL_PARAM *params = NULL;
    size_t insert_at;
    int found, ret = 0;

    if (failover == NULL || name == NULL || name[0] == '\0' || key == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    type_name = EVP_SKEY_get0_skeymgmt_name(key);
    if (type_name == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    /*
     * The source may belong to either region.  Export it once into a
     * provider-neutral parameter set and import independent copies into both
     * regions before publishing the entry.  This keeps the costly work off the
     * switch path and guarantees that a reader can never observe a partially
     * replicated key.
     */
    if (!EVP_SKEY_export(key, OSSL_SKEYMGMT_SELECT_ALL,
            capture_params, &params)) {
        ERR_raise(ERR_LIB_EVP, EVP_R_INACCESSIBLE_KEY);
        goto err;
    }

    entry = OPENSSL_zalloc(sizeof(*entry));
    if (entry == NULL)
        goto err;

    entry->name = OPENSSL_strdup(name);
    entry->type_name = OPENSSL_strdup(type_name);
    if (entry->name == NULL || entry->type_name == NULL)
        goto err;

    entry->keys[EVP_SKEY_REGION_PRIMARY]
        = import_to_region(failover->libctx[EVP_SKEY_REGION_PRIMARY],
            entry->type_name, failover->propquery, params);
    entry->keys[EVP_SKEY_REGION_STANDBY]
        = import_to_region(failover->libctx[EVP_SKEY_REGION_STANDBY],
            entry->type_name, failover->propquery, params);
    if (entry->keys[EVP_SKEY_REGION_PRIMARY] == NULL
        || entry->keys[EVP_SKEY_REGION_STANDBY] == NULL)
        goto err;

    if (!CRYPTO_THREAD_write_lock(failover->lock))
        goto err;

    insert_at = find_entry(failover, name, &found);
    if (found) {
        old = failover->entries[insert_at];
        failover->entries[insert_at] = entry;
        entry = NULL;
    } else {
        if (failover->num_entries == failover->capacity) {
            size_t new_capacity = failover->capacity == 0
                ? 8
                : failover->capacity * 2;
            EVP_SKEY_FAILOVER_ENTRY **new_entries;

            new_entries = OPENSSL_realloc(failover->entries,
                new_capacity * sizeof(*new_entries));
            if (new_entries == NULL) {
                CRYPTO_THREAD_unlock(failover->lock);
                goto err;
            }
            failover->entries = new_entries;
            failover->capacity = new_capacity;
        }

        memmove(&failover->entries[insert_at + 1],
            &failover->entries[insert_at],
            (failover->num_entries - insert_at)
                * sizeof(*failover->entries));
        failover->entries[insert_at] = entry;
        entry = NULL;
        failover->num_entries++;
    }

    CRYPTO_THREAD_unlock(failover->lock);
    failover_entry_free(old);
    ret = 1;

err:
    failover_entry_free(entry);
    OSSL_PARAM_free(params);
    return ret;
}

EVP_SKEY *EVP_SKEY_FAILOVER_get1(EVP_SKEY_FAILOVER *failover,
    const char *name)
{
    return EVP_SKEY_FAILOVER_get1_ex(failover, name, NULL);
}

EVP_SKEY *EVP_SKEY_FAILOVER_get1_ex(EVP_SKEY_FAILOVER *failover,
    const char *name, OSSL_LIB_CTX **libctx)
{
    EVP_SKEY *key = NULL;
    size_t idx;
    int found;

    if (libctx != NULL)
        *libctx = NULL;
    if (failover == NULL || name == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    if (!CRYPTO_THREAD_read_lock(failover->lock))
        return NULL;

    idx = find_entry(failover, name, &found);
    if (found) {
        key = failover->entries[idx]->keys[failover->active];
        if (key != NULL && !EVP_SKEY_up_ref(key)) {
            key = NULL;
        } else if (key != NULL && libctx != NULL) {
            *libctx = failover->libctx[failover->active];
        }
    }

    CRYPTO_THREAD_unlock(failover->lock);
    return key;
}

int EVP_SKEY_FAILOVER_remove(EVP_SKEY_FAILOVER *failover, const char *name)
{
    EVP_SKEY_FAILOVER_ENTRY *old = NULL;
    size_t idx;
    int found;

    if (failover == NULL || name == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    if (!CRYPTO_THREAD_write_lock(failover->lock))
        return 0;

    idx = find_entry(failover, name, &found);
    if (found) {
        old = failover->entries[idx];
        memmove(&failover->entries[idx], &failover->entries[idx + 1],
            (failover->num_entries - idx - 1)
                * sizeof(*failover->entries));
        failover->num_entries--;
    }

    CRYPTO_THREAD_unlock(failover->lock);
    failover_entry_free(old);

    if (!found)
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_INVALID_ARGUMENT);
    return found;
}

int EVP_SKEY_FAILOVER_switch(EVP_SKEY_FAILOVER *failover, int region)
{
    if (failover == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (region != EVP_SKEY_REGION_PRIMARY
        && region != EVP_SKEY_REGION_STANDBY) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    if (!CRYPTO_THREAD_write_lock(failover->lock))
        return 0;

    failover->active = region;
    CRYPTO_THREAD_unlock(failover->lock);
    return 1;
}

int EVP_SKEY_FAILOVER_get_region(const EVP_SKEY_FAILOVER *failover)
{
    int region;

    if (failover == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
        return -1;
    }

    if (!CRYPTO_THREAD_read_lock(failover->lock))
        return -1;
    region = failover->active;
    CRYPTO_THREAD_unlock(failover->lock);
    return region;
}

OSSL_LIB_CTX *EVP_SKEY_FAILOVER_get0_libctx(
    const EVP_SKEY_FAILOVER *failover)
{
    OSSL_LIB_CTX *libctx;

    if (failover == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    if (!CRYPTO_THREAD_read_lock(failover->lock))
        return NULL;
    libctx = failover->libctx[failover->active];
    CRYPTO_THREAD_unlock(failover->lock);
    return libctx;
}

size_t EVP_SKEY_FAILOVER_get_key_count(const EVP_SKEY_FAILOVER *failover)
{
    size_t count;

    if (failover == NULL) {
        ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    if (!CRYPTO_THREAD_read_lock(failover->lock))
        return 0;
    count = failover->num_entries;
    CRYPTO_THREAD_unlock(failover->lock);
    return count;
}
