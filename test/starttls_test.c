/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "testutil.h"
#include <openssl/ssl.h>
#if defined(_WIN32)
# include <windows.h>
#else
# include <time.h>
#endif

#define STARTTLS_TEST_PERFORMANCE_COUNT 10000
#define STARTTLS_TEST_PERFORMANCE_LIMIT_MS 200

static uint64_t test_now_ns(void)
{
#if defined(_WIN32)
    LARGE_INTEGER frequency, counter;

    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&counter);
    return (uint64_t)((counter.QuadPart * 1000000000ULL)
        / frequency.QuadPart);
#else
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
#endif
}

static SSL *new_starttls_client(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *s = NULL;

    if (ctx == NULL)
        return NULL;
    s = SSL_new(ctx);
    SSL_CTX_free(ctx);
    return s;
}

static int test_complete_upgrade(void)
{
    SSL *s = new_starttls_client();
    SSL_STARTTLS_STATE state;
    int ok = 0;

    if (!TEST_ptr(s))
        goto end;
    if (!TEST_true(SSL_starttls_set_declared_capabilities(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_true(SSL_starttls_upgrade_begin(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_true(SSL_starttls_upgrade_complete(s,
            SSL_STARTTLS_CAPABILITY_TLS)))
        goto end;
    if (!TEST_true(SSL_starttls_get_state(s, &state))
        || !TEST_true(state.session == s)
        || !TEST_uint64_t_eq(state.declared_capabilities,
            SSL_STARTTLS_CAPABILITY_TLS)
        || !TEST_uint64_t_eq(state.negotiated_capabilities,
            SSL_STARTTLS_CAPABILITY_TLS)
        || !TEST_uint64_t_eq(state.required_capabilities,
            SSL_STARTTLS_CAPABILITY_TLS)
        || !TEST_uint_eq(state.upgrade_attempts, 1)
        || !TEST_false(state.upgrade_failed)
        || !TEST_false(state.downgraded)
        || !TEST_true(state.upgrade_complete)
        || !TEST_false(SSL_starttls_is_downgraded(s))
        || !TEST_false(SSL_starttls_must_abort(s)))
        goto end;
    ok = 1;
end:
    SSL_free(s);
    return ok;
}

static int test_server_did_not_declare(void)
{
    SSL *s = new_starttls_client();
    SSL_STARTTLS_STATE state;
    int ok = 0;

    if (!TEST_ptr(s))
        goto end;
    if (!TEST_true(SSL_starttls_set_declared_capabilities(s, 0))
        || !TEST_true(SSL_starttls_upgrade_begin(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_false(SSL_starttls_upgrade_complete(s, 0)))
        goto end;
    if (!TEST_true(SSL_starttls_get_state(s, &state))
        || !TEST_uint64_t_eq(state.declared_capabilities, 0)
        || !TEST_uint64_t_eq(state.negotiated_capabilities, 0)
        || !TEST_true(state.upgrade_failed)
        || !TEST_false(state.downgraded)
        || !TEST_false(state.upgrade_complete)
        || !TEST_false(SSL_starttls_is_downgraded(s))
        || !TEST_true(SSL_starttls_must_abort(s))
        || !TEST_false(SSL_starttls_check_downgrade(0, 0,
            SSL_STARTTLS_CAPABILITY_TLS)))
        goto end;
    ok = 1;
end:
    SSL_free(s);
    return ok;
}

static int test_declared_but_not_supported(void)
{
    SSL *s = new_starttls_client();
    SSL_STARTTLS_STATE state;
    int ok = 0;

    if (!TEST_ptr(s))
        goto end;
    if (!TEST_true(SSL_starttls_set_declared_capabilities(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_true(SSL_starttls_upgrade_begin(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_false(SSL_starttls_upgrade_complete(s, 0)))
        goto end;
    if (!TEST_true(SSL_starttls_get_state(s, &state))
        || !TEST_uint64_t_eq(state.declared_capabilities,
            SSL_STARTTLS_CAPABILITY_TLS)
        || !TEST_uint64_t_eq(state.negotiated_capabilities, 0)
        || !TEST_true(state.upgrade_failed)
        || !TEST_true(state.downgraded)
        || !TEST_false(state.upgrade_complete)
        || !TEST_true(SSL_starttls_is_downgraded(s))
        || !TEST_true(SSL_starttls_must_abort(s))
        || !TEST_true(SSL_starttls_check_downgrade(
            SSL_STARTTLS_CAPABILITY_TLS, 0,
            SSL_STARTTLS_CAPABILITY_TLS)))
        goto end;
    ok = 1;
end:
    SSL_free(s);
    return ok;
}

static int test_disconnect_during_upgrade(void)
{
    SSL *s = new_starttls_client();
    SSL_STARTTLS_STATE state;
    int ok = 0;

    if (!TEST_ptr(s))
        goto end;
    if (!TEST_true(SSL_starttls_set_declared_capabilities(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_true(SSL_starttls_upgrade_begin(s,
            SSL_STARTTLS_CAPABILITY_TLS)))
        goto end;
    SSL_starttls_upgrade_fail(s);
    if (!TEST_true(SSL_starttls_get_state(s, &state))
        || !TEST_true(state.upgrade_failed)
        || !TEST_true(state.downgraded)
        || !TEST_false(state.upgrade_complete)
        || !TEST_true(SSL_starttls_must_abort(s)))
        goto end;
    ok = 1;
end:
    SSL_free(s);
    return ok;
}

static int test_repeated_upgrade(void)
{
    SSL *s = new_starttls_client();
    SSL_STARTTLS_STATE state;
    int ok = 0;

    if (!TEST_ptr(s))
        goto end;
    if (!TEST_true(SSL_starttls_set_declared_capabilities(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_true(SSL_starttls_upgrade_begin(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_true(SSL_starttls_upgrade_complete(s,
            SSL_STARTTLS_CAPABILITY_TLS)))
        goto end;

    /*
     * A second upgrade attempt must be rejected without clearing the
     * successful record.  Repeating completion is idempotent.
     */
    if (!TEST_false(SSL_starttls_upgrade_begin(s,
            SSL_STARTTLS_CAPABILITY_TLS)))
        goto end;
    if (!TEST_true(SSL_starttls_upgrade_complete(s,
            SSL_STARTTLS_CAPABILITY_TLS)))
        goto end;
    if (!TEST_true(SSL_starttls_get_state(s, &state))
        || !TEST_uint_eq(state.upgrade_attempts, 2)
        || !TEST_true(state.upgrade_complete)
        || !TEST_false(state.upgrade_failed)
        || !TEST_false(state.downgraded)
        || !TEST_false(SSL_starttls_must_abort(s)))
        goto end;

    /*
     * A repeated attempt after a downgraded result must not make that result
     * disappear either.
     */
    SSL_free(s);
    s = new_starttls_client();
    if (!TEST_ptr(s))
        goto end;
    if (!TEST_true(SSL_starttls_set_declared_capabilities(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_true(SSL_starttls_upgrade_begin(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_false(SSL_starttls_upgrade_complete(s, 0))
        || !TEST_false(SSL_starttls_upgrade_begin(s,
            SSL_STARTTLS_CAPABILITY_TLS))
        || !TEST_true(SSL_starttls_get_state(s, &state))
        || !TEST_uint_eq(state.upgrade_attempts, 2)
        || !TEST_true(state.downgraded)
        || !TEST_true(SSL_starttls_must_abort(s)))
        goto end;
    ok = 1;
end:
    SSL_free(s);
    return ok;
}

static int test_downgrade_comparison_performance(void)
{
    uint64_t start, end;
    uint64_t elapsed_ms;
    uint64_t checks = 0;
    int i;

    start = test_now_ns();
    for (i = 0; i < STARTTLS_TEST_PERFORMANCE_COUNT; i++)
        checks += (uint64_t)SSL_starttls_check_downgrade(
            SSL_STARTTLS_CAPABILITY_TLS,
            (i & 1) == 0 ? 0 : SSL_STARTTLS_CAPABILITY_TLS,
            SSL_STARTTLS_CAPABILITY_TLS);
    end = test_now_ns();
    elapsed_ms = (end - start) / 1000000ULL;

    return TEST_uint64_t_eq(checks, STARTTLS_TEST_PERFORMANCE_COUNT / 2)
        && TEST_uint64_t_le(elapsed_ms,
            STARTTLS_TEST_PERFORMANCE_LIMIT_MS);
}

int setup_tests(void)
{
    ADD_TEST(test_complete_upgrade);
    ADD_TEST(test_server_did_not_declare);
    ADD_TEST(test_declared_but_not_supported);
    ADD_TEST(test_disconnect_during_upgrade);
    ADD_TEST(test_repeated_upgrade);
    ADD_TEST(test_downgrade_comparison_performance);
    return 1;
}
