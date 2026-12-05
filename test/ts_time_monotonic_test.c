/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "testutil.h"
#include <openssl/opensslconf.h>

#ifndef OPENSSL_NO_TS

#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/ts.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "threadstest.h"

#define TS_TEST_BASE_SEC 1700000000L
#define TS_TEST_ONE_SECOND_US 1000000LL
#define TS_TEST_ONE_DAY_US 86400000000LL
#define TS_TEST_PERFORMANCE_COUNT 100000
#define TS_TEST_PERFORMANCE_LIMIT_MS 200
#define TS_CONCURRENT_THREADS 8
#define TS_CONCURRENT_CHECKS 1000

static uint64_t test_monotonic_ns(void)
{
#if defined(_WIN32)
    LARGE_INTEGER frequency;
    LARGE_INTEGER counter;

    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&counter);
    return (uint64_t)((counter.QuadPart * 1000000000ULL)
        / frequency.QuadPart);
#else
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL
        + (uint64_t)now.tv_nsec;
#endif
}

typedef struct {
    CRYPTO_RWLOCK *lock;
    int events;
    int failures;
    TS_TIME_ROLLBACK_EVENT last;
} audit_recorder;

typedef struct {
    long seconds[4];
    long useconds[4];
    int count;
    int next;
} scripted_time;

static void audit_recorder_cb(const TS_TIME_ROLLBACK_EVENT *event, void *arg)
{
    audit_recorder *recorder = arg;

    if (!CRYPTO_THREAD_write_lock(recorder->lock))
        return;
    recorder->events++;
    recorder->last = *event;
    CRYPTO_THREAD_unlock(recorder->lock);
}

static int audit_recorder_init(audit_recorder *recorder)
{
    memset(recorder, 0, sizeof(*recorder));
    recorder->lock = CRYPTO_THREAD_lock_new();
    return recorder->lock != NULL;
}

static void audit_recorder_free(audit_recorder *recorder)
{
    CRYPTO_THREAD_lock_free(recorder->lock);
    recorder->lock = NULL;
}

static int audit_recorder_count(const audit_recorder *recorder)
{
    int count;

    CRYPTO_THREAD_read_lock(recorder->lock);
    count = recorder->events;
    CRYPTO_THREAD_unlock(recorder->lock);
    return count;
}

static int scripted_time_cb(TS_RESP_CTX *ctx, void *data, long *sec,
    long *usec)
{
    scripted_time *script = data;

    (void)ctx;
    if (script->next >= script->count)
        return 0;
    *sec = script->seconds[script->next];
    *usec = script->useconds[script->next];
    script->next++;
    return 1;
}

static int test_rollback_one_second(void)
{
    TS_TIME_GUARD *guard = TS_TIME_GUARD_new(TS_TIME_MONOTONIC_REJECT);
    audit_recorder recorder;
    TS_TIME_ROLLBACK_EVENT event;
    TS_TIME_STATE state;
    long out_sec = 0, out_usec = 0;
    int ok = 0;

    if (!TEST_ptr(guard) || !TEST_true(audit_recorder_init(&recorder)))
        return 0;

    if (!TEST_true(TS_TIME_GUARD_set_audit_cb(guard, audit_recorder_cb,
            &recorder)))
        goto end;
    if (!TEST_true(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC, 0,
            &out_sec, &out_usec, NULL)))
        goto end;
    if (!TEST_long_eq(out_sec, TS_TEST_BASE_SEC)
        || !TEST_long_eq(out_usec, 0))
        goto end;

    if (!TEST_false(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC - 1, 0,
            &out_sec, &out_usec, &event)))
        goto end;
    if (!TEST_int_eq(event.action, TS_TIME_ACTION_REJECT)
        || !TEST_uint64_t_eq(event.rollback_count, 1)
        || !TEST_true(event.rollback_delta_us == TS_TEST_ONE_SECOND_US)
        || !TEST_int_eq(audit_recorder_count(&recorder), 1))
        goto end;

    if (!TEST_true(TS_TIME_GUARD_get_state(guard, &state))
        || !TEST_uint64_t_eq(state.sequence, 1)
        || !TEST_uint64_t_eq(state.rollback_count, 1)
        || !TEST_int64_t_eq(state.last_sec, TS_TEST_BASE_SEC)
        || !TEST_int64_t_eq(state.last_usec, 0))
        goto end;

    if (!TEST_true(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC + 1, 0,
            &out_sec, &out_usec, NULL))
        || !TEST_long_eq(out_sec, TS_TEST_BASE_SEC + 1))
        goto end;
    if (!TEST_true(TS_TIME_GUARD_get_state(guard, &state))
        || !TEST_uint64_t_eq(state.sequence, 2)
        || !TEST_uint64_t_eq(state.rollback_count, 1))
        goto end;

    ok = 1;
end:
    audit_recorder_free(&recorder);
    TS_TIME_GUARD_free(guard);
    return ok;
}

static int test_rollback_one_day_annotate(void)
{
    TS_TIME_GUARD *guard = TS_TIME_GUARD_new(TS_TIME_MONOTONIC_ANNOTATE);
    audit_recorder recorder;
    TS_TIME_ROLLBACK_EVENT event;
    TS_TIME_STATE state;
    long out_sec = 0, out_usec = 0;
    int ok = 0;

    if (!TEST_ptr(guard) || !TEST_true(audit_recorder_init(&recorder)))
        return 0;
    if (!TEST_true(TS_TIME_GUARD_set_audit_cb(guard, audit_recorder_cb,
            &recorder)))
        goto end;

    if (!TEST_true(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC, 0,
            &out_sec, &out_usec, NULL))
        || !TEST_long_eq(out_sec, TS_TEST_BASE_SEC)
        || !TEST_long_eq(out_usec, 0))
        goto end;

    if (!TEST_true(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC - 86400, 0,
            &out_sec, &out_usec, &event)))
        goto end;
    if (!TEST_long_eq(out_sec, TS_TEST_BASE_SEC)
        || !TEST_long_eq(out_usec, 1)
        || !TEST_int_eq(event.action, TS_TIME_ACTION_ANNOTATE)
        || !TEST_uint64_t_eq(event.rollback_count, 1)
        || !TEST_true(event.rollback_delta_us == TS_TEST_ONE_DAY_US)
        || !TEST_int64_t_eq(event.effective_sec, TS_TEST_BASE_SEC)
        || !TEST_int64_t_eq(event.effective_usec, 1)
        || !TEST_int_eq(audit_recorder_count(&recorder), 1))
        goto end;

    if (!TEST_true(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC - 86400, 0,
            &out_sec, &out_usec, &event)))
        goto end;
    if (!TEST_long_eq(out_sec, TS_TEST_BASE_SEC)
        || !TEST_long_eq(out_usec, 2)
        || !TEST_uint64_t_eq(event.rollback_count, 2)
        || !TEST_int_eq(audit_recorder_count(&recorder), 2))
        goto end;

    if (!TEST_true(TS_TIME_GUARD_get_state(guard, &state))
        || !TEST_uint64_t_eq(state.sequence, 3)
        || !TEST_uint64_t_eq(state.rollback_count, 2)
        || !TEST_uint64_t_eq(state.annotation_count, 2)
        || !TEST_int64_t_eq(state.last_sec, TS_TEST_BASE_SEC)
        || !TEST_int64_t_eq(state.last_usec, 2))
        goto end;

    ok = 1;
end:
    audit_recorder_free(&recorder);
    TS_TIME_GUARD_free(guard);
    return ok;
}

static int test_clock_forward_jump(void)
{
    TS_TIME_GUARD *guard = TS_TIME_GUARD_new(TS_TIME_MONOTONIC_REJECT);
    audit_recorder recorder;
    TS_TIME_ROLLBACK_EVENT event;
    TS_TIME_STATE state;
    long out_sec = 0, out_usec = 0;
    int ok = 0;

    if (!TEST_ptr(guard) || !TEST_true(audit_recorder_init(&recorder)))
        return 0;
    if (!TEST_true(TS_TIME_GUARD_set_audit_cb(guard, audit_recorder_cb,
            &recorder)))
        goto end;

    if (!TEST_true(TS_TIME_GUARD_check(guard, 1000, 0,
            &out_sec, &out_usec, NULL))
        || !TEST_true(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC, 999999,
            &out_sec, &out_usec, &event)))
        goto end;
    if (!TEST_long_eq(out_sec, TS_TEST_BASE_SEC)
        || !TEST_long_eq(out_usec, 999999)
        || !TEST_int_eq(event.action, TS_TIME_ACTION_ACCEPT)
        || !TEST_int_eq(audit_recorder_count(&recorder), 0))
        goto end;
    if (!TEST_true(TS_TIME_GUARD_get_state(guard, &state))
        || !TEST_uint64_t_eq(state.sequence, 2)
        || !TEST_uint64_t_eq(state.rollback_count, 0)
        || !TEST_int64_t_eq(state.last_sec, TS_TEST_BASE_SEC)
        || !TEST_int64_t_eq(state.last_usec, 999999))
        goto end;

    ok = 1;
end:
    audit_recorder_free(&recorder);
    TS_TIME_GUARD_free(guard);
    return ok;
}

static int test_equal_timestamps_are_ordered(void)
{
    TS_TIME_GUARD *guard = TS_TIME_GUARD_new(TS_TIME_MONOTONIC_REJECT);
    TS_TIME_STATE state;
    long out_sec = 0, out_usec = 0;
    int ok = 0;

    if (!TEST_ptr(guard))
        return 0;
    if (!TEST_true(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC, 0,
            &out_sec, &out_usec, NULL))
        || !TEST_true(TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC, 0,
            &out_sec, &out_usec, NULL)))
        goto end;
    if (!TEST_long_eq(out_sec, TS_TEST_BASE_SEC)
        || !TEST_long_eq(out_usec, 0)
        || !TEST_true(TS_TIME_GUARD_get_state(guard, &state))
        || !TEST_uint64_t_eq(state.sequence, 2)
        || !TEST_uint64_t_eq(state.rollback_count, 0))
        goto end;

    ok = 1;
end:
    TS_TIME_GUARD_free(guard);
    return ok;
}

static TS_TIME_GUARD *concurrent_guard;
static audit_recorder concurrent_recorder;
static int concurrent_failures;

static void concurrent_worker(void)
{
    int iteration;
    long out_sec, out_usec;
    int atomic_ret = 0;

    for (iteration = 0; iteration < TS_CONCURRENT_CHECKS; iteration++) {
        long candidate_sec = 1000000L + iteration;

        if (!TS_TIME_GUARD_check(concurrent_guard, candidate_sec, 0,
                &out_sec, &out_usec, NULL)) {
            CRYPTO_atomic_add(&concurrent_failures, 1, &atomic_ret, NULL);
            return;
        }
    }
}

static int test_concurrent_issuance(void)
{
    thread_t threads[TS_CONCURRENT_THREADS];
    TS_TIME_STATE state;
    int thread;
    int recorder_events;
    int ok = 0;

    memset(threads, 0, sizeof(threads));
    concurrent_failures = 0;
    concurrent_guard = TS_TIME_GUARD_new(TS_TIME_MONOTONIC_ANNOTATE);
    if (!TEST_ptr(concurrent_guard)
        || !TEST_true(audit_recorder_init(&concurrent_recorder)))
        return 0;
    if (!TEST_true(TS_TIME_GUARD_set_audit_cb(concurrent_guard,
            audit_recorder_cb, &concurrent_recorder)))
        goto end;

    for (thread = 0; thread < TS_CONCURRENT_THREADS; thread++) {
        if (!TEST_true(run_thread(&threads[thread], concurrent_worker)))
            goto end;
    }
    for (thread = 0; thread < TS_CONCURRENT_THREADS; thread++)
        if (!TEST_true(wait_for_thread(threads[thread])))
            goto end;

    if (!TEST_int_eq(concurrent_failures, 0)
        || !TEST_true(TS_TIME_GUARD_get_state(concurrent_guard, &state)))
        goto end;
    if (!TEST_uint64_t_eq(state.sequence,
            (uint64_t)TS_CONCURRENT_THREADS * TS_CONCURRENT_CHECKS)
        || !TEST_uint64_t_eq(state.rollback_count,
            state.annotation_count))
        goto end;

    recorder_events = audit_recorder_count(&concurrent_recorder);
    if (!TEST_uint64_t_eq((uint64_t)recorder_events,
            state.rollback_count))
        goto end;

    ok = 1;
end:
    audit_recorder_free(&concurrent_recorder);
    TS_TIME_GUARD_free(concurrent_guard);
    concurrent_guard = NULL;
    return ok;
}

static int test_performance_100000_checks(void)
{
    TS_TIME_GUARD *guard = TS_TIME_GUARD_new(TS_TIME_MONOTONIC_REJECT);
    TS_TIME_STATE state;
    uint64_t start_ns, finish_ns, elapsed_ns;
    int iteration;
    long out_sec = 0, out_usec = 0;
    int ok = 0;

    if (!TEST_ptr(guard))
        return 0;

    start_ns = test_monotonic_ns();
    for (iteration = 0; iteration < TS_TEST_PERFORMANCE_COUNT;
        iteration++) {
        if (!TS_TIME_GUARD_check(guard, TS_TEST_BASE_SEC + iteration, 0,
                &out_sec, &out_usec, NULL))
            goto end;
    }
    finish_ns = test_monotonic_ns();
    elapsed_ns = finish_ns - start_ns;

    TEST_info("TS monotonic check: %d calls in %llu ns (%llu ms; limit %d ms)",
        TS_TEST_PERFORMANCE_COUNT, (unsigned long long)elapsed_ns,
        (unsigned long long)(elapsed_ns / 1000000ULL),
        TS_TEST_PERFORMANCE_LIMIT_MS);
    if (!TEST_uint64_t_le(elapsed_ns,
            (uint64_t)TS_TEST_PERFORMANCE_LIMIT_MS * 1000000ULL))
        goto end;
    if (!TEST_true(TS_TIME_GUARD_get_state(guard, &state))
        || !TEST_uint64_t_eq(state.sequence,
            TS_TEST_PERFORMANCE_COUNT)
        || !TEST_uint64_t_eq(state.rollback_count, 0))
        goto end;

    ok = 1;
end:
    TS_TIME_GUARD_free(guard);
    return ok;
}

static EVP_PKEY *make_test_tsa_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY *key = NULL;

    if (!TEST_ptr(ctx)
        || !TEST_true(EVP_PKEY_keygen_init(ctx))
        || !TEST_true(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048))
        || !TEST_true(EVP_PKEY_keygen(ctx, &key)))
        goto end;

end:
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static X509 *make_test_tsa_cert(EVP_PKEY *key)
{
    X509 *cert = X509_new();
    X509_NAME *name = NULL;
    X509V3_CTX v3ctx;
    X509_EXTENSION *eku = NULL;
    X509_EXTENSION *key_usage = NULL;

    if (!TEST_ptr(cert))
        return NULL;

    if (!TEST_true(X509_set_version(cert, 2))
        || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(cert), 68152))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(cert), -3600))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(cert),
            365 * 24 * 3600L)))
        goto err;

    name = X509_NAME_new();
    if (!TEST_ptr(name)
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "CN",
            MBSTRING_ASC, (const unsigned char *)"ts-monotonic-test",
            -1, -1, 0))
        || !TEST_true(X509_set_subject_name(cert, name))
        || !TEST_true(X509_set_issuer_name(cert, name))
        || !TEST_true(X509_set_pubkey(cert, key)))
        goto err;

    X509V3_set_ctx(&v3ctx, cert, cert, NULL, NULL, 0);
    eku = X509V3_EXT_conf(NULL, &v3ctx, "extendedKeyUsage",
        "critical,timeStamping");
    key_usage = X509V3_EXT_conf(NULL, &v3ctx, "keyUsage",
        "critical,digitalSignature,nonRepudiation");
    if (!TEST_ptr(eku) || !TEST_ptr(key_usage)
        || !TEST_true(X509_add_ext(cert, eku, -1))
        || !TEST_true(X509_add_ext(cert, key_usage, -1))
        || !TEST_true(X509_sign(cert, key, EVP_sha256())))
        goto err;

    X509_EXTENSION_free(eku);
    X509_EXTENSION_free(key_usage);
    X509_NAME_free(name);
    return cert;

err:
    X509_EXTENSION_free(eku);
    X509_EXTENSION_free(key_usage);
    X509_NAME_free(name);
    X509_free(cert);
    return NULL;
}

static BIO *make_test_request_bio(void)
{
    TS_REQ *request = TS_REQ_new();
    TS_MSG_IMPRINT *imprint = TS_MSG_IMPRINT_new();
    X509_ALGOR *algorithm = X509_ALGOR_new();
    unsigned char digest[32];
    BIO *bio = NULL;
    int index;

    for (index = 0; index < (int)sizeof(digest); index++)
        digest[index] = (unsigned char)index;

    if (!TEST_ptr(request) || !TEST_ptr(imprint) || !TEST_ptr(algorithm))
        goto err;

    if (!TEST_true(TS_REQ_set_version(request, 1)))
        goto err;
    X509_ALGOR_set0(algorithm, OBJ_nid2obj(NID_sha256), V_ASN1_NULL, NULL);
    if (!TEST_true(TS_MSG_IMPRINT_set_algo(imprint, algorithm))
        || !TEST_true(TS_MSG_IMPRINT_set_msg(imprint, digest,
            (int)sizeof(digest)))
        || !TEST_true(TS_REQ_set_msg_imprint(request, imprint))
        || !TEST_true(TS_REQ_set_cert_req(request, 1)))
        goto err;

    bio = BIO_new(BIO_s_mem());
    if (!TEST_ptr(bio) || !TEST_true(i2d_TS_REQ_bio(bio, request))) {
        BIO_free(bio);
        bio = NULL;
    }

err:
    X509_ALGOR_free(algorithm);
    TS_MSG_IMPRINT_free(imprint);
    TS_REQ_free(request);
    return bio;
}

static int response_status(TS_RESP *response)
{
    TS_STATUS_INFO *status = TS_RESP_get_status_info(response);

    return (int)ASN1_INTEGER_get(TS_STATUS_INFO_get0_status(status));
}

static int response_has_failure(TS_RESP *response, int failure)
{
    const ASN1_BIT_STRING *info =
        TS_STATUS_INFO_get0_failure_info(TS_RESP_get_status_info(response));

    return info != NULL && ASN1_BIT_STRING_get_bit(info, failure) == 1;
}

static const char *response_time_string(TS_RESP *response)
{
    TS_TST_INFO *tst_info = TS_RESP_get_tst_info(response);
    const ASN1_GENERALIZEDTIME *time = TS_TST_INFO_get_time(tst_info);

    return (const char *)ASN1_STRING_get0_data(time);
}

static int response_has_rollback_text(TS_RESP *response)
{
    const STACK_OF(ASN1_UTF8STRING) *text =
        TS_STATUS_INFO_get0_text(TS_RESP_get_status_info(response));
    const ASN1_UTF8STRING *entry;

    if (text == NULL || sk_ASN1_UTF8STRING_num(text) == 0)
        return 0;
    entry = sk_ASN1_UTF8STRING_value(text, 0);
    return strstr((const char *)ASN1_STRING_get0_data(entry),
        "rollback") != NULL;
}

#define RESP_CONCURRENT_THREADS 4
#define RESP_CONCURRENT_ITERATIONS 4

static TS_TIME_GUARD *response_concurrent_guard;
static TS_RESP_CTX *response_concurrent_ctx[RESP_CONCURRENT_THREADS];
static scripted_time response_concurrent_scripts[RESP_CONCURRENT_THREADS];
static CRYPTO_RWLOCK *response_concurrent_claim_lock;
static int response_concurrent_next_thread;
static int response_concurrent_failures;

static void response_concurrent_worker(void)
{
    int thread_id;
    int iteration;

    CRYPTO_THREAD_write_lock(response_concurrent_claim_lock);
    thread_id = response_concurrent_next_thread++;
    CRYPTO_THREAD_unlock(response_concurrent_claim_lock);

    if (thread_id < 0 || thread_id >= RESP_CONCURRENT_THREADS) {
        response_concurrent_failures++;
        return;
    }

    for (iteration = 0; iteration < RESP_CONCURRENT_ITERATIONS;
        iteration++) {
        BIO *request_bio = make_test_request_bio();
        TS_RESP *response;

        if (request_bio == NULL) {
            response_concurrent_failures++;
            break;
        }
        response = TS_RESP_create_response(
            response_concurrent_ctx[thread_id], request_bio);
        BIO_free(request_bio);

        if (response == NULL
            || response_status(response) != TS_STATUS_GRANTED) {
            response_concurrent_failures++;
            TS_RESP_free(response);
            break;
        }
        TS_RESP_free(response);
    }
}

static int test_concurrent_response_issuance(void)
{
    EVP_PKEY *key = make_test_tsa_key();
    X509 *cert = make_test_tsa_cert(key);
    TS_TIME_GUARD *guard = TS_TIME_GUARD_new(TS_TIME_MONOTONIC_ANNOTATE);
    CRYPTO_RWLOCK *claim_lock = CRYPTO_THREAD_lock_new();
    thread_t threads[RESP_CONCURRENT_THREADS];
    TS_TIME_STATE state;
    ASN1_OBJECT *policy = OBJ_txt2obj("1.2.3.4.1", 1);
    int thread;
    int iteration;
    int ok = 0;

    memset(threads, 0, sizeof(threads));
    memset(response_concurrent_ctx, 0, sizeof(response_concurrent_ctx));
    response_concurrent_guard = guard;
    response_concurrent_claim_lock = claim_lock;
    response_concurrent_next_thread = 0;
    response_concurrent_failures = 0;

    if (!TEST_ptr(key) || !TEST_ptr(cert) || !TEST_ptr(guard)
        || !TEST_ptr(claim_lock) || !TEST_ptr(policy))
        goto end;

    for (thread = 0; thread < RESP_CONCURRENT_THREADS; thread++) {
        response_concurrent_scripts[thread].count =
            RESP_CONCURRENT_ITERATIONS;
        response_concurrent_scripts[thread].next = 0;
        for (iteration = 0;
            iteration < RESP_CONCURRENT_ITERATIONS; iteration++) {
            response_concurrent_scripts[thread].seconds[iteration] =
                TS_TEST_BASE_SEC
                + (RESP_CONCURRENT_ITERATIONS - 1 - iteration);
            response_concurrent_scripts[thread].useconds[iteration] = 0;
        }

        response_concurrent_ctx[thread] = TS_RESP_CTX_new();
        if (!TEST_ptr(response_concurrent_ctx[thread])
            || !TEST_true(TS_RESP_CTX_set_signer_cert(
                response_concurrent_ctx[thread], cert))
            || !TEST_true(TS_RESP_CTX_set_signer_key(
                response_concurrent_ctx[thread], key))
            || !TEST_true(TS_RESP_CTX_set_def_policy(
                response_concurrent_ctx[thread], policy))
            || !TEST_true(TS_RESP_CTX_add_md(
                response_concurrent_ctx[thread], EVP_sha256()))
            || !TEST_true(TS_RESP_CTX_set_clock_precision_digits(
                response_concurrent_ctx[thread], 6))
            || !TEST_true(TS_RESP_CTX_set_time_guard(
                response_concurrent_ctx[thread], guard)))
            goto end;
        TS_RESP_CTX_set_time_cb(response_concurrent_ctx[thread],
            scripted_time_cb, &response_concurrent_scripts[thread]);
    }

    for (thread = 0; thread < RESP_CONCURRENT_THREADS; thread++) {
        if (!TEST_true(run_thread(&threads[thread],
                response_concurrent_worker)))
            goto end;
    }
    for (thread = 0; thread < RESP_CONCURRENT_THREADS; thread++) {
        if (!TEST_true(wait_for_thread(threads[thread])))
            goto end;
    }

    if (!TEST_int_eq(response_concurrent_failures, 0)
        || !TEST_true(TS_TIME_GUARD_get_state(guard, &state)))
        goto end;
    if (!TEST_uint64_t_eq(state.sequence,
            (uint64_t)RESP_CONCURRENT_THREADS
                * RESP_CONCURRENT_ITERATIONS)
        || !TEST_uint64_t_eq(state.rollback_count,
            state.annotation_count))
        goto end;

    ok = 1;
end:
    for (thread = 0; thread < RESP_CONCURRENT_THREADS; thread++)
        TS_RESP_CTX_free(response_concurrent_ctx[thread]);
    CRYPTO_THREAD_lock_free(claim_lock);
    TS_TIME_GUARD_free(guard);
    ASN1_OBJECT_free(policy);
    X509_free(cert);
    EVP_PKEY_free(key);
    response_concurrent_guard = NULL;
    response_concurrent_claim_lock = NULL;
    return ok;
}

static int test_response_rollback_modes(void)
{
    EVP_PKEY *key = make_test_tsa_key();
    X509 *cert = make_test_tsa_cert(key);
    TS_RESP_CTX *ctx = TS_RESP_CTX_new();
    ASN1_OBJECT *policy = OBJ_txt2obj("1.2.3.4.1", 1);
    scripted_time script = {
        .seconds = { TS_TEST_BASE_SEC, TS_TEST_BASE_SEC - 1,
            TS_TEST_BASE_SEC, TS_TEST_BASE_SEC - 86400 },
        .useconds = { 0, 0, 0, 0 },
        .count = 2,
        .next = 0
    };
    audit_recorder reject_recorder;
    audit_recorder annotate_recorder;
    TS_RESP *reject_first = NULL;
    TS_RESP *reject_second = NULL;
    TS_RESP *annotate_first = NULL;
    TS_RESP *annotate_second = NULL;
    TS_TIME_STATE state;
    BIO *request_bio = NULL;
    int ok = 0;

    if (!TEST_ptr(key) || !TEST_ptr(cert) || !TEST_ptr(ctx)
        || !TEST_ptr(policy)
        || !TEST_true(audit_recorder_init(&reject_recorder))
        || !TEST_true(audit_recorder_init(&annotate_recorder)))
        goto end;

    if (!TEST_true(TS_RESP_CTX_set_signer_cert(ctx, cert))
        || !TEST_true(TS_RESP_CTX_set_signer_key(ctx, key))
        || !TEST_true(TS_RESP_CTX_set_def_policy(ctx, policy))
        || !TEST_true(TS_RESP_CTX_add_md(ctx, EVP_sha256()))
        || !TEST_true(TS_RESP_CTX_set_clock_precision_digits(ctx, 6))
        || !TEST_true(TS_RESP_CTX_set_time_audit_cb(ctx,
            audit_recorder_cb, &reject_recorder)))
        goto end;
    TS_RESP_CTX_set_time_cb(ctx, scripted_time_cb, &script);
    if (!TEST_true(TS_RESP_CTX_get_time_state(ctx, &state))
        || !TEST_int_eq(state.mode, TS_TIME_MONOTONIC_REJECT))
        goto end;

    request_bio = make_test_request_bio();
    if (!TEST_ptr(request_bio))
        goto end;
    reject_first = TS_RESP_create_response(ctx, request_bio);
    BIO_free(request_bio);
    request_bio = NULL;
    if (!TEST_ptr(reject_first)
        || !TEST_int_eq(response_status(reject_first),
            TS_STATUS_GRANTED)
        || !TEST_str_eq(response_time_string(reject_first),
            "20231114221320Z"))
        goto end;

    request_bio = make_test_request_bio();
    if (!TEST_ptr(request_bio))
        goto end;
    reject_second = TS_RESP_create_response(ctx, request_bio);
    BIO_free(request_bio);
    request_bio = NULL;
    if (!TEST_ptr(reject_second)
        || !TEST_int_eq(response_status(reject_second),
            TS_STATUS_REJECTION)
        || !TEST_true(response_has_failure(reject_second,
            TS_INFO_TIME_NOT_AVAILABLE))
        || !TEST_uint64_t_eq(TS_RESP_CTX_get_time_rollback_count(ctx), 1)
        || !TEST_int_eq(audit_recorder_count(&reject_recorder), 1)
        || !TEST_int_eq(reject_recorder.last.action,
            TS_TIME_ACTION_REJECT)
        || !TEST_true(reject_recorder.last.rollback_delta_us
            == TS_TEST_ONE_SECOND_US))
        goto end;

    TS_RESP_CTX_reset_time_state(ctx);
    script.next = 0;
    script.count = 2;
    if (!TEST_true(TS_RESP_CTX_set_time_monotonicity(ctx,
            TS_TIME_MONOTONIC_ANNOTATE))
        || !TEST_true(TS_RESP_CTX_set_time_audit_cb(ctx,
            audit_recorder_cb, &annotate_recorder)))
        goto end;

    request_bio = make_test_request_bio();
    if (!TEST_ptr(request_bio))
        goto end;
    annotate_first = TS_RESP_create_response(ctx, request_bio);
    BIO_free(request_bio);
    request_bio = NULL;
    if (!TEST_ptr(annotate_first)
        || !TEST_int_eq(response_status(annotate_first),
            TS_STATUS_GRANTED)
        || !TEST_str_eq(response_time_string(annotate_first),
            "20231114221320Z"))
        goto end;

    request_bio = make_test_request_bio();
    if (!TEST_ptr(request_bio))
        goto end;
    annotate_second = TS_RESP_create_response(ctx, request_bio);
    BIO_free(request_bio);
    request_bio = NULL;
    if (!TEST_ptr(annotate_second)
        || !TEST_int_eq(response_status(annotate_second),
            TS_STATUS_GRANTED)
        || !TEST_str_eq(response_time_string(annotate_second),
            "20231114221320.000001Z")
        || !TEST_true(response_has_rollback_text(annotate_second))
        || !TEST_true(TS_RESP_CTX_get_time_state(ctx, &state))
        || !TEST_uint64_t_eq(state.sequence, 2)
        || !TEST_uint64_t_eq(state.rollback_count, 1)
        || !TEST_uint64_t_eq(state.annotation_count, 1)
        || !TEST_int64_t_eq(state.last_sec, TS_TEST_BASE_SEC)
        || !TEST_int64_t_eq(state.last_usec, 1)
        || !TEST_int_eq(audit_recorder_count(&annotate_recorder), 1)
        || !TEST_int_eq(annotate_recorder.last.action,
            TS_TIME_ACTION_ANNOTATE)
        || !TEST_true(annotate_recorder.last.rollback_delta_us
            == TS_TEST_ONE_SECOND_US))
        goto end;

    ok = 1;
end:
    BIO_free(request_bio);
    TS_RESP_free(reject_first);
    TS_RESP_free(reject_second);
    TS_RESP_free(annotate_first);
    TS_RESP_free(annotate_second);
    TS_RESP_CTX_free(ctx);
    X509_free(cert);
    EVP_PKEY_free(key);
    ASN1_OBJECT_free(policy);
    audit_recorder_free(&reject_recorder);
    audit_recorder_free(&annotate_recorder);
    return ok;
}

int setup_tests(void)
{
    ADD_TEST(test_rollback_one_second);
    ADD_TEST(test_rollback_one_day_annotate);
    ADD_TEST(test_clock_forward_jump);
    ADD_TEST(test_equal_timestamps_are_ordered);
    ADD_TEST(test_concurrent_issuance);
    ADD_TEST(test_concurrent_response_issuance);
    ADD_TEST(test_performance_100000_checks);
    ADD_TEST(test_response_rollback_modes);
    return 1;
}

#else

int setup_tests(void)
{
    return 1;
}

#endif
