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
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include "internal/time.h"
#include "testutil.h"
#include "threadstest.h"

#define KEY_LEN 16
#define IV_LEN 16
#define PLAIN_LEN 32
#define SWITCH_SAMPLES 2000
#define SWITCH_P99_LIMIT_MS 500

typedef struct {
    OSSL_LIB_CTX *libctx[2];
    OSSL_PROVIDER *provider[2];
    EVP_SKEY_FAILOVER *failover;
} FAILOVER_FIXTURE;

static const unsigned char key1[KEY_LEN] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F
};
static const unsigned char key2[KEY_LEN] = {
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F
};
static const unsigned char iv[IV_LEN] = {
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};
static const unsigned char plaintext[PLAIN_LEN] = {
    0x53, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x20,
    0x73, 0x74, 0x61, 0x72, 0x74, 0x73, 0x20, 0x69,
    0x6E, 0x20, 0x74, 0x68, 0x65, 0x20, 0x62, 0x61,
    0x63, 0x6B, 0x75, 0x70, 0x20, 0x72, 0x65, 0x67
};

static int fixture_init(FAILOVER_FIXTURE *fixture)
{
    int i;

    memset(fixture, 0, sizeof(*fixture));
    for (i = 0; i < 2; i++) {
        fixture->libctx[i] = OSSL_LIB_CTX_new();
        if (!TEST_ptr(fixture->libctx[i]))
            return 0;
        fixture->provider[i] = OSSL_PROVIDER_load(fixture->libctx[i],
            "default");
        if (!TEST_ptr(fixture->provider[i]))
            return 0;
    }

    fixture->failover = EVP_SKEY_FAILOVER_new(fixture->libctx[0],
        fixture->libctx[1], NULL);
    return TEST_ptr(fixture->failover);
}

static void fixture_cleanup(FAILOVER_FIXTURE *fixture)
{
    int i;

    EVP_SKEY_FAILOVER_free(fixture->failover);
    for (i = 0; i < 2; i++) {
        OSSL_PROVIDER_unload(fixture->provider[i]);
        OSSL_LIB_CTX_free(fixture->libctx[i]);
    }
}

static int encrypt_with_raw_key(OSSL_LIB_CTX *libctx,
    const unsigned char *key,
    const unsigned char *in, size_t inlen,
    unsigned char *out, int *outlen)
{
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int len = 0, final_len = 0, ret = 0;

    cipher = EVP_CIPHER_fetch(libctx, "AES-128-CBC", NULL);
    ctx = EVP_CIPHER_CTX_new();
    if (!TEST_ptr(cipher) || !TEST_ptr(ctx))
        goto end;
    if (!TEST_int_gt(EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL), 0)
        || !TEST_int_gt(EVP_EncryptUpdate(ctx, out, &len, in, (int)inlen), 0)
        || !TEST_int_gt(EVP_EncryptFinal_ex(ctx, out + len, &final_len), 0))
        goto end;

    *outlen = len + final_len;
    ret = 1;

end:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ret;
}

static int decrypt_from_active_region(EVP_SKEY_FAILOVER *failover,
    const char *name,
    const unsigned char *ciphertext,
    size_t ciphertext_len,
    const unsigned char *expected_key)
{
    OSSL_LIB_CTX *libctx = NULL;
    EVP_SKEY *key = NULL;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    const unsigned char *raw_key = NULL;
    size_t raw_key_len = 0;
    unsigned char recovered[PLAIN_LEN + EVP_MAX_BLOCK_LENGTH];
    int len = 0, final_len = 0, ret = 0;

    key = EVP_SKEY_FAILOVER_get1_ex(failover, name, &libctx);
    if (!TEST_ptr(libctx))
        goto end;
    cipher = EVP_CIPHER_fetch(libctx, "AES-128-CBC", NULL);
    ctx = EVP_CIPHER_CTX_new();
    if (!TEST_ptr(key) || !TEST_ptr(cipher) || !TEST_ptr(ctx))
        goto end;

    if (!TEST_int_gt(EVP_SKEY_get0_raw_key(key, &raw_key, &raw_key_len), 0)
        || !TEST_mem_eq(raw_key, raw_key_len, expected_key, KEY_LEN))
        goto end;

    if (!TEST_int_gt(EVP_CipherInit_SKEY(ctx, cipher, key, iv, IV_LEN, 0,
                         NULL),
            0)
        || !TEST_int_gt(EVP_CipherUpdate(ctx, recovered, &len, ciphertext,
                            (int)ciphertext_len),
            0)
        || !TEST_int_gt(EVP_CipherFinal_ex(ctx, recovered + len, &final_len), 0)
        || !TEST_mem_eq(recovered, len + final_len, plaintext, PLAIN_LEN))
        goto end;

    ret = 1;

end:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    EVP_SKEY_free(key);
    return ret;
}

static int test_failover_basic(void)
{
    FAILOVER_FIXTURE fixture;
    EVP_SKEY *source = NULL;
    OSSL_PARAM params[3];
    unsigned char ciphertext[PLAIN_LEN + EVP_MAX_BLOCK_LENGTH];
    int ciphertext_len = 0, ret = 0;

    if (!fixture_init(&fixture))
        goto end;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SKEY_PARAM_RAW_BYTES,
        (void *)key1, KEY_LEN);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_SKEY_PARAM_ALIAS,
        "service-key", 0);
    params[2] = OSSL_PARAM_construct_end();
    source = EVP_SKEY_import(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
        OSSL_SKEY_TYPE_AES, NULL, OSSL_SKEYMGMT_SELECT_ALL, params);
    if (!TEST_ptr(source)
        || !encrypt_with_raw_key(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
            key1, plaintext, PLAIN_LEN, ciphertext, &ciphertext_len)
        || !TEST_int_gt(EVP_SKEY_FAILOVER_publish(fixture.failover,
                            "service-key", source),
            0)
        || !TEST_int_eq(EVP_SKEY_FAILOVER_get_region(fixture.failover),
            EVP_SKEY_REGION_PRIMARY)
        || !TEST_ptr_eq(EVP_SKEY_FAILOVER_get0_libctx(fixture.failover),
            fixture.libctx[EVP_SKEY_REGION_PRIMARY])
        || !TEST_size_t_eq(EVP_SKEY_FAILOVER_get_key_count(fixture.failover),
            1)
        || !decrypt_from_active_region(fixture.failover, "service-key",
            ciphertext, ciphertext_len, key1))
        goto end;

    if (!TEST_int_gt(EVP_SKEY_FAILOVER_switch(fixture.failover,
                         EVP_SKEY_REGION_STANDBY),
            0)
        || !TEST_int_eq(EVP_SKEY_FAILOVER_get_region(fixture.failover),
            EVP_SKEY_REGION_STANDBY)
        || !TEST_ptr_eq(EVP_SKEY_FAILOVER_get0_libctx(fixture.failover),
            fixture.libctx[EVP_SKEY_REGION_STANDBY])
        || !decrypt_from_active_region(fixture.failover, "service-key",
            ciphertext, ciphertext_len, key1))
        goto end;

    {
        OSSL_LIB_CTX *active_libctx = NULL;
        EVP_SKEY *active_key
            = EVP_SKEY_FAILOVER_get1_ex(fixture.failover, "service-key",
                &active_libctx);

        if (!TEST_ptr(active_libctx)
            || !TEST_ptr(active_key)
            || !TEST_str_eq(EVP_SKEY_get0_key_id(active_key), "service-key")) {
            EVP_SKEY_free(active_key);
            goto end;
        }
        EVP_SKEY_free(active_key);
    }

    if (!TEST_int_gt(EVP_SKEY_FAILOVER_switch(fixture.failover,
                         EVP_SKEY_REGION_PRIMARY),
            0)
        || !decrypt_from_active_region(fixture.failover, "service-key",
            ciphertext, ciphertext_len, key1))
        goto end;

    ret = 1;

end:
    EVP_SKEY_free(source);
    fixture_cleanup(&fixture);
    return ret;
}

static int test_failover_ten_switches_with_update(void)
{
    FAILOVER_FIXTURE fixture;
    EVP_SKEY *source1 = NULL, *source2 = NULL;
    unsigned char ciphertext1[PLAIN_LEN + EVP_MAX_BLOCK_LENGTH];
    unsigned char ciphertext2[PLAIN_LEN + EVP_MAX_BLOCK_LENGTH];
    int ciphertext1_len = 0, ciphertext2_len = 0;
    int i, ret = 0;

    if (!fixture_init(&fixture))
        goto end;

    source1 = EVP_SKEY_import_raw_key(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
        OSSL_SKEY_TYPE_AES, (unsigned char *)key1, KEY_LEN, NULL);
    source2 = EVP_SKEY_import_raw_key(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
        OSSL_SKEY_TYPE_AES, (unsigned char *)key2, KEY_LEN, NULL);
    if (!TEST_ptr(source1) || !TEST_ptr(source2)
        || !encrypt_with_raw_key(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
            key1, plaintext, PLAIN_LEN, ciphertext1, &ciphertext1_len)
        || !encrypt_with_raw_key(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
            key2, plaintext, PLAIN_LEN, ciphertext2, &ciphertext2_len)
        || !TEST_int_gt(EVP_SKEY_FAILOVER_publish(fixture.failover,
                            "service-key", source1),
            0)
        || !TEST_int_gt(EVP_SKEY_FAILOVER_switch(fixture.failover,
                            EVP_SKEY_REGION_STANDBY),
            0)
        || !decrypt_from_active_region(fixture.failover, "service-key",
            ciphertext1, ciphertext1_len, key1))
        goto end;

    /* Rotate the key while the primary is down, then fail back. */
    if (!TEST_int_gt(EVP_SKEY_FAILOVER_publish(fixture.failover,
                         "service-key", source2),
            0)
        || !TEST_int_gt(EVP_SKEY_FAILOVER_switch(fixture.failover,
                            EVP_SKEY_REGION_PRIMARY),
            0)
        || !decrypt_from_active_region(fixture.failover, "service-key",
            ciphertext2, ciphertext2_len, key2))
        goto end;

    for (i = 0; i < 10; i++) {
        int region = (i % 2 == 0)
            ? EVP_SKEY_REGION_STANDBY
            : EVP_SKEY_REGION_PRIMARY;

        if (!TEST_int_gt(EVP_SKEY_FAILOVER_switch(fixture.failover, region), 0)
            || !TEST_int_eq(EVP_SKEY_FAILOVER_get_region(fixture.failover),
                region)
            || !TEST_size_t_eq(
                EVP_SKEY_FAILOVER_get_key_count(fixture.failover), 1)
            || !decrypt_from_active_region(fixture.failover, "service-key",
                ciphertext2, ciphertext2_len, key2))
            goto end;
    }

    if (!TEST_ptr_eq(EVP_SKEY_FAILOVER_get0_libctx(fixture.failover),
            fixture.libctx[EVP_SKEY_REGION_PRIMARY])
        || !decrypt_from_active_region(fixture.failover, "service-key",
            ciphertext2, ciphertext2_len, key2))
        goto end;

    ret = 1;

end:
    EVP_SKEY_free(source1);
    EVP_SKEY_free(source2);
    fixture_cleanup(&fixture);
    return ret;
}

static int compare_uint64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;

    return va < vb ? -1 : va > vb;
}

static int test_failover_switch_p99(void)
{
    FAILOVER_FIXTURE fixture;
    EVP_SKEY *source = NULL;
    uint64_t *samples = NULL;
    OSSL_TIME start, end;
    int i, ret = 0;
    size_t p99_index;
    uint64_t p99;

    if (!fixture_init(&fixture))
        goto end;

    source = EVP_SKEY_import_raw_key(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
        OSSL_SKEY_TYPE_AES, (unsigned char *)key1, KEY_LEN, NULL);
    samples = OPENSSL_malloc(SWITCH_SAMPLES * sizeof(*samples));
    if (!TEST_ptr(source) || !TEST_ptr(samples)
        || !TEST_int_gt(EVP_SKEY_FAILOVER_publish(fixture.failover,
                            "service-key", source),
            0))
        goto end;

    for (i = 0; i < 10; i++)
        if (!TEST_int_gt(EVP_SKEY_FAILOVER_switch(fixture.failover,
                            (i % 2 == 0)
                                ? EVP_SKEY_REGION_STANDBY
                                : EVP_SKEY_REGION_PRIMARY),
                0))
            goto end;

    for (i = 0; i < SWITCH_SAMPLES; i++) {
        int region = (i % 2 == 0)
            ? EVP_SKEY_REGION_STANDBY
            : EVP_SKEY_REGION_PRIMARY;

        start = ossl_time_now();
        if (!TEST_int_gt(EVP_SKEY_FAILOVER_switch(fixture.failover, region), 0))
            goto end;
        end = ossl_time_now();
        samples[i] = ossl_time2ticks(ossl_time_subtract(end, start));
    }

    qsort(samples, SWITCH_SAMPLES, sizeof(*samples), compare_uint64);
    p99_index = (SWITCH_SAMPLES * 99) / 100;
    if (p99_index >= SWITCH_SAMPLES)
        p99_index = SWITCH_SAMPLES - 1;
    p99 = samples[p99_index];

    TEST_info("switch P99: %.3f ms over %d samples",
        (double)p99 / OSSL_TIME_MS, SWITCH_SAMPLES);
    if (!TEST_uint64_t_lt(p99,
            (uint64_t)SWITCH_P99_LIMIT_MS * OSSL_TIME_MS))
        goto end;

    ret = 1;

end:
    OPENSSL_free(samples);
    EVP_SKEY_free(source);
    fixture_cleanup(&fixture);
    return ret;
}

static EVP_SKEY_FAILOVER *concurrent_failover;
static EVP_SKEY *concurrent_source;
static unsigned char concurrent_ciphertext[PLAIN_LEN + EVP_MAX_BLOCK_LENGTH];
static int concurrent_ciphertext_len;
static int concurrent_reader_failed;
static int concurrent_switcher_failed;
static int concurrent_publisher_failed;

static void concurrent_reader(void)
{
    int i;

    for (i = 0; i < 2000; i++) {
        if (!decrypt_from_active_region(concurrent_failover, "service-key",
                concurrent_ciphertext, concurrent_ciphertext_len, key1)) {
            concurrent_reader_failed = 1;
            return;
        }
    }
}

static void concurrent_switcher(void)
{
    int i;

    for (i = 0; i < 20000; i++) {
        int region = (i % 2 == 0)
            ? EVP_SKEY_REGION_STANDBY
            : EVP_SKEY_REGION_PRIMARY;

        if (EVP_SKEY_FAILOVER_switch(concurrent_failover, region) <= 0) {
            concurrent_switcher_failed = 1;
            return;
        }
    }
}

static void concurrent_publisher(void)
{
    int i;

    for (i = 0; i < 200; i++) {
        if (EVP_SKEY_FAILOVER_publish(concurrent_failover, "service-key",
                concurrent_source)
            <= 0) {
            concurrent_publisher_failed = 1;
            return;
        }
    }
}

static int test_failover_concurrent(void)
{
    FAILOVER_FIXTURE fixture;
    thread_t reader, switcher, publisher;
    int ret = 0;

    if (!fixture_init(&fixture))
        goto end;

    concurrent_source = EVP_SKEY_import_raw_key(
        fixture.libctx[EVP_SKEY_REGION_PRIMARY], OSSL_SKEY_TYPE_AES,
        (unsigned char *)key1, KEY_LEN, NULL);
    if (!TEST_ptr(concurrent_source)
        || !encrypt_with_raw_key(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
            key1, plaintext, PLAIN_LEN, concurrent_ciphertext,
            &concurrent_ciphertext_len)
        || !TEST_int_gt(EVP_SKEY_FAILOVER_publish(fixture.failover,
                            "service-key", concurrent_source),
            0))
        goto end;

    concurrent_failover = fixture.failover;
    concurrent_reader_failed = 0;
    concurrent_switcher_failed = 0;
    concurrent_publisher_failed = 0;

    if (!TEST_true(run_thread(&reader, concurrent_reader))
        || !TEST_true(run_thread(&switcher, concurrent_switcher))
        || !TEST_true(run_thread(&publisher, concurrent_publisher))
        || !TEST_true(wait_for_thread(reader))
        || !TEST_true(wait_for_thread(switcher))
        || !TEST_true(wait_for_thread(publisher))
        || !TEST_int_eq(concurrent_reader_failed, 0)
        || !TEST_int_eq(concurrent_switcher_failed, 0)
        || !TEST_int_eq(concurrent_publisher_failed, 0)
        || !TEST_size_t_eq(EVP_SKEY_FAILOVER_get_key_count(fixture.failover),
            1)
        || !decrypt_from_active_region(fixture.failover, "service-key",
            concurrent_ciphertext, concurrent_ciphertext_len, key1))
        goto end;

    ret = 1;

end:
    concurrent_failover = NULL;
    EVP_SKEY_free(concurrent_source);
    concurrent_source = NULL;
    fixture_cleanup(&fixture);
    return ret;
}

static int test_failover_errors(void)
{
    FAILOVER_FIXTURE fixture;
    EVP_SKEY *source = NULL;
    int ret = 0;

    if (!fixture_init(&fixture))
        goto end;

    if (!TEST_ptr_null(EVP_SKEY_FAILOVER_new(fixture.libctx[0],
                          fixture.libctx[0], NULL))
        || !TEST_ptr_null(EVP_SKEY_FAILOVER_get1(fixture.failover, "missing"))
        || !TEST_int_eq(EVP_SKEY_FAILOVER_switch(fixture.failover, 99), 0)
        || !TEST_int_eq(EVP_SKEY_FAILOVER_publish(fixture.failover, NULL,
                            NULL),
            0)
        || !TEST_int_eq(EVP_SKEY_FAILOVER_remove(fixture.failover, "missing"),
            0))
        goto end;

    source = EVP_SKEY_import_raw_key(fixture.libctx[EVP_SKEY_REGION_PRIMARY],
        OSSL_SKEY_TYPE_AES, (unsigned char *)key1, KEY_LEN, NULL);
    if (!TEST_ptr(source)
        || !TEST_int_gt(EVP_SKEY_FAILOVER_publish(fixture.failover,
                            "service-key", source),
            0)
        || !TEST_int_gt(EVP_SKEY_FAILOVER_remove(fixture.failover,
                            "service-key"),
            0)
        || !TEST_size_t_eq(EVP_SKEY_FAILOVER_get_key_count(fixture.failover),
            0))
        goto end;

    ERR_clear_error();
    ret = 1;

end:
    EVP_SKEY_free(source);
    fixture_cleanup(&fixture);
    return ret;
}

int setup_tests(void)
{
    ADD_TEST(test_failover_basic);
    ADD_TEST(test_failover_ten_switches_with_update);
    ADD_TEST(test_failover_switch_p99);
    ADD_TEST(test_failover_concurrent);
    ADD_TEST(test_failover_errors);
    return 1;
}
