/*
 * Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/crypto.h>

#include "testutil.h"
#include "internal/e_os.h"

#if defined(OPENSSL_SYS_LINUX)
#include <sys/resource.h>
#include <sys/mman.h>
#include <time.h>
#endif

static int check_audit_record(const CRYPTO_SECMEM_AUDIT_RECORD *record,
                              int event, int security_level, int lock_status,
                              const void *buffer)
{
    return TEST_int_eq(record->event, event)
           && TEST_int_eq(record->security_level, security_level)
           && TEST_int_eq(record->lock_status, lock_status)
           && TEST_ptr_eq(record->buffer, buffer);
}

static int test_sec_mem(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    int testresult = 0;
    char *p = NULL, *q = NULL, *r = NULL, *s = NULL;

    TEST_info("Secure memory is implemented.");

    s = OPENSSL_secure_malloc(20);
    /* s = non-secure 20 */
    if (!TEST_ptr(s)
        || !TEST_false(CRYPTO_secure_allocated(s)))
        goto end;
    r = OPENSSL_secure_malloc(20);
    /* r = non-secure 20, s = non-secure 20 */
    if (!TEST_ptr(r)
        || !TEST_true(CRYPTO_secure_malloc_init(4096, 32))
        || !TEST_false(CRYPTO_secure_allocated(r)))
        goto end;
    p = OPENSSL_secure_malloc(20);
    if (!TEST_ptr(p)
        /* r = non-secure 20, p = secure 20, s = non-secure 20 */
        || !TEST_true(CRYPTO_secure_allocated(p))
        /* 20 secure -> 32-byte minimum allocation unit */
        || !TEST_size_t_eq(CRYPTO_secure_used(), 32))
        goto end;
    q = OPENSSL_malloc(20);
    if (!TEST_ptr(q))
        goto end;
    /* r = non-secure 20, p = secure 20, q = non-secure 20, s = non-secure 20 */
    if (!TEST_false(CRYPTO_secure_allocated(q)))
        goto end;
    OPENSSL_secure_clear_free(s, 20);
    s = OPENSSL_secure_malloc(20);
    if (!TEST_ptr(s)
        /* r = non-secure 20, p = secure 20, q = non-secure 20, s = secure 20 */
        || !TEST_true(CRYPTO_secure_allocated(s))
        /* 2 * 20 secure -> 64 bytes allocated */
        || !TEST_size_t_eq(CRYPTO_secure_used(), 64))
        goto end;
    OPENSSL_secure_clear_free(p, 20);
    p = NULL;
    /* 20 secure -> 32 bytes allocated */
    if (!TEST_size_t_eq(CRYPTO_secure_used(), 32))
        goto end;
    OPENSSL_free(q);
    q = NULL;
    /* should not complete, as secure memory is still allocated */
    if (!TEST_false(CRYPTO_secure_malloc_done())
        || !TEST_true(CRYPTO_secure_malloc_initialized()))
        goto end;
    OPENSSL_secure_free(s);
    s = NULL;
    /* secure memory should now be 0, so done should complete */
    if (!TEST_size_t_eq(CRYPTO_secure_used(), 0)
        || !TEST_true(CRYPTO_secure_malloc_done())
        || !TEST_false(CRYPTO_secure_malloc_initialized()))
        goto end;

    TEST_info("Possible infinite loop: allocate more than available");
    if (!TEST_true(CRYPTO_secure_malloc_init(32768, 16)))
        goto end;
    TEST_ptr_null(OPENSSL_secure_malloc((size_t)-1));
    TEST_true(CRYPTO_secure_malloc_done());

    /*
     * If init fails, then initialized should be false, if not, this
     * could cause an infinite loop secure_malloc, but we don't test it
     */
    if (!TEST_true(CRYPTO_secure_malloc_init(16, 16)) && !TEST_false(CRYPTO_secure_malloc_initialized())) {
        TEST_true(CRYPTO_secure_malloc_done());
        goto end;
    }

    /*-
     * There was also a possible infinite loop when the number of
     * elements was 1<<31, as |int i| was set to that, which is a
     * negative number. However, it requires minimum input values:
     *
     * CRYPTO_secure_malloc_init((size_t)1<<34, 1<<4);
     *
     * Which really only works on 64-bit systems, since it took 16 GB
     * secure memory arena to trigger the problem. It naturally takes
     * corresponding amount of available virtual and physical memory
     * for test to be feasible/representative. Since we can't assume
     * that every system is equipped with that much memory, the test
     * remains disabled. If the reader of this comment really wants
     * to make sure that infinite loop is fixed, they can enable the
     * code below.
     */
#if 0
    /*-
     * On Linux and BSD this test has a chance to complete in minimal
     * time and with minimum side effects, because mlock is likely to
     * fail because of RLIMIT_MEMLOCK, which is customarily [much]
     * smaller than 16GB. In other words Linux and BSD users can be
     * limited by virtual space alone...
     */
    if (sizeof(size_t) > 4) {
        TEST_info("Possible infinite loop: 1<<31 limit");
        if (TEST_true(CRYPTO_secure_malloc_init((size_t)1<<34, 1<<4) != 0))
            TEST_true(CRYPTO_secure_malloc_done());
    }
#endif

    /* this can complete - it was not really secure */
    testresult = 1;
end:
    OPENSSL_secure_free(p);
    OPENSSL_free(q);
    OPENSSL_secure_free(r);
    OPENSSL_secure_free(s);
    return testresult;
#else
    TEST_info("Secure memory is *not* implemented.");
    /* Should fail. */
    return TEST_false(CRYPTO_secure_malloc_init(4096, 32));
#endif
}

static int test_sec_mem_secure_allocation(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    unsigned char *p = NULL;
    CRYPTO_SECMEM_AUDIT_RECORD record;
    int res = 0;

    if (!TEST_int_eq(CRYPTO_secure_malloc_init(4096, 32), 1)
        || !TEST_int_eq(CRYPTO_secure_malloc_security_level(),
                        CRYPTO_SECMEM_SECURITY_SECURE)
        || !TEST_int_eq(CRYPTO_secure_malloc_lock_status(),
                        CRYPTO_SECMEM_LOCK_FULL)
        || !TEST_int_eq(CRYPTO_secure_malloc_policy(),
                        CRYPTO_SECMEM_POLICY_REJECT)
        || !TEST_true(CRYPTO_secure_malloc_audit_last(&record))
        || !check_audit_record(&record, CRYPTO_SECMEM_EVENT_LOCK,
                               CRYPTO_SECMEM_SECURITY_SECURE,
                               CRYPTO_SECMEM_LOCK_FULL, record.buffer)
        || !TEST_size_t_eq(record.lock_request, 4096)
        || !TEST_size_t_eq(record.lock_result, 4096))
        goto err;

    p = OPENSSL_secure_malloc(32);
    if (!TEST_ptr(p)
        || !TEST_true(CRYPTO_secure_allocated(p))
        || !TEST_true(CRYPTO_secure_malloc_audit_last(&record))
        || !check_audit_record(&record, CRYPTO_SECMEM_EVENT_ALLOC,
                               CRYPTO_SECMEM_SECURITY_SECURE,
                               CRYPTO_SECMEM_LOCK_FULL, p)
        || !TEST_size_t_eq(record.lock_request, 4096)
        || !TEST_size_t_eq(record.lock_result, 4096))
        goto err;

    memset(p, 0xa5, 32);
    if (!TEST_uchar_eq(p[0], 0xa5) || !TEST_uchar_eq(p[31], 0xa5))
        goto err;

    res = 1;
err:
    OPENSSL_secure_free(p);
    CRYPTO_secure_malloc_done();
    return res;
#else
    return TEST_skip("secure memory is not implemented");
#endif
}

#if defined(OPENSSL_SYS_LINUX) && defined(RLIMIT_MEMLOCK)
static int set_memlock_limit(const struct rlimit *limit)
{
    return setrlimit(RLIMIT_MEMLOCK, limit) == 0;
}

static int test_sec_mem_lock_rejected(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    struct rlimit old_limit, low_limit;
    unsigned char *p = NULL;
    CRYPTO_SECMEM_AUDIT_RECORD record;
    int init_ret;
    int ret = 0;

    if (getrlimit(RLIMIT_MEMLOCK, &old_limit) != 0)
        return TEST_skip("cannot read RLIMIT_MEMLOCK");

    low_limit = old_limit;
    low_limit.rlim_cur = 0;
    if (!set_memlock_limit(&low_limit))
        return TEST_skip("cannot lower RLIMIT_MEMLOCK");

    init_ret = CRYPTO_secure_malloc_init(4096, 32);
    if (init_ret == 1
            && CRYPTO_secure_malloc_lock_status()
               == CRYPTO_SECMEM_LOCK_FULL) {
        ret = TEST_skip("RLIMIT_MEMLOCK is bypassed by this process");
        goto end;
    }

    if (!TEST_int_ne(init_ret, 1)
        || !TEST_false(CRYPTO_secure_malloc_initialized())
        || !TEST_int_eq(CRYPTO_secure_malloc_security_level(),
                        CRYPTO_SECMEM_SECURITY_REJECTED)
        || !TEST_int_eq(CRYPTO_secure_malloc_lock_status(),
                        CRYPTO_SECMEM_LOCK_FAILED)
        || !TEST_int_eq(CRYPTO_secure_malloc_policy(),
                        CRYPTO_SECMEM_POLICY_REJECT)
        || !TEST_true(CRYPTO_secure_malloc_audit_last(&record))
        || !check_audit_record(&record, CRYPTO_SECMEM_EVENT_LOCK,
                               CRYPTO_SECMEM_SECURITY_UNSAFE,
                               CRYPTO_SECMEM_LOCK_FAILED, record.buffer)
        || !TEST_size_t_eq(record.lock_request, 4096)
        || !TEST_size_t_eq(record.lock_result, 0))
        goto end;

    p = OPENSSL_secure_malloc(32);
    if (!TEST_ptr_null(p)
        || !TEST_true(CRYPTO_secure_malloc_audit_last(&record))
        || !check_audit_record(&record, CRYPTO_SECMEM_EVENT_REJECT,
                               CRYPTO_SECMEM_SECURITY_REJECTED,
                               CRYPTO_SECMEM_LOCK_FAILED, NULL)
        || !TEST_size_t_eq(record.lock_request, 4096)
        || !TEST_size_t_eq(record.lock_result, 0))
        goto end;

    ret = 1;
end:
    OPENSSL_secure_free(p);
    CRYPTO_secure_malloc_done();
    if (old_limit.rlim_cur <= old_limit.rlim_max)
        (void)set_memlock_limit(&old_limit);
    return ret;
#else
    return TEST_skip("secure memory is not implemented");
#endif
}

static int test_sec_mem_lock_partial(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    struct rlimit old_limit, partial_limit;
    unsigned char *p = NULL;
    CRYPTO_SECMEM_AUDIT_RECORD record;
    long pgsize = sysconf(_SC_PAGESIZE);
    size_t arena_size;
    int init_ret;
    int ret = 0;

    if (pgsize < 1
            || getrlimit(RLIMIT_MEMLOCK, &old_limit) != 0)
        return TEST_skip("cannot read memory-lock limits");
    arena_size = (size_t)pgsize * 4;

    partial_limit = old_limit;
    partial_limit.rlim_cur = (rlim_t)pgsize;
    if (!set_memlock_limit(&partial_limit))
        return TEST_skip("cannot set RLIMIT_MEMLOCK to one page");

    init_ret = CRYPTO_secure_malloc_init_ex(arena_size, 32,
                                            CRYPTO_SECMEM_POLICY_ALLOW_UNSAFE);
    if (init_ret == 1
            && CRYPTO_secure_malloc_lock_status()
               == CRYPTO_SECMEM_LOCK_FULL) {
        ret = TEST_skip("RLIMIT_MEMLOCK is bypassed by this process");
        goto end;
    }

    if (!TEST_int_ne(init_ret, 0)
        || !TEST_true(CRYPTO_secure_malloc_initialized())
        || !TEST_int_eq(CRYPTO_secure_malloc_security_level(),
                        CRYPTO_SECMEM_SECURITY_UNSAFE)
        || !TEST_int_eq(CRYPTO_secure_malloc_lock_status(),
                        CRYPTO_SECMEM_LOCK_PARTIAL)
        || !TEST_int_eq(CRYPTO_secure_malloc_policy(),
                        CRYPTO_SECMEM_POLICY_ALLOW_UNSAFE)
        || !TEST_true(CRYPTO_secure_malloc_audit_last(&record))
        || !check_audit_record(&record, CRYPTO_SECMEM_EVENT_LOCK,
                               CRYPTO_SECMEM_SECURITY_UNSAFE,
                               CRYPTO_SECMEM_LOCK_PARTIAL, record.buffer)
        || !TEST_size_t_eq(record.lock_request, arena_size)
        || !TEST_size_t_lt(record.lock_result, record.lock_request)
        || !TEST_size_t_gt(record.lock_result, 0))
        goto end;

    p = OPENSSL_secure_malloc(32);
    if (!TEST_ptr(p)
        || !TEST_true(CRYPTO_secure_allocated(p))
        || !TEST_true(CRYPTO_secure_malloc_audit_last(&record))
        || !check_audit_record(&record, CRYPTO_SECMEM_EVENT_ALLOC,
                               CRYPTO_SECMEM_SECURITY_UNSAFE,
                               CRYPTO_SECMEM_LOCK_PARTIAL, p)
        || !TEST_size_t_eq(record.lock_request, arena_size)
        || !TEST_size_t_lt(record.lock_result, record.lock_request)
        || !TEST_size_t_gt(record.lock_result, 0))
        goto end;

    /* Continue using the degraded heap after the lock failure was recorded. */
    memset(p, 0x5a, 32);
    if (!TEST_uchar_eq(p[0], 0x5a) || !TEST_uchar_eq(p[31], 0x5a))
        goto end;

    ret = 1;
end:
    OPENSSL_secure_free(p);
    CRYPTO_secure_malloc_done();
    if (old_limit.rlim_cur <= old_limit.rlim_max)
        (void)set_memlock_limit(&old_limit);
    return ret;
#else
    return TEST_skip("secure memory is not implemented");
#endif
}
#else
static int test_sec_mem_lock_rejected(void)
{
    return TEST_skip("RLIMIT_MEMLOCK is not available");
}

static int test_sec_mem_lock_partial(void)
{
    return TEST_skip("RLIMIT_MEMLOCK is not available");
}
#endif

static int test_sec_mem_lock_decision_speed(void)
{
#if defined(OPENSSL_NO_SECURE_MEMORY)
    return TEST_skip("secure memory is not implemented");
#elif defined(CLOCK_MONOTONIC)
    struct timespec start, end;
    uint64_t elapsed_ns;
    int i, level;
    int res = 0;

    if (!TEST_int_eq(CRYPTO_secure_malloc_init(4096, 32), 1)
        || clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        goto err;

    for (i = 0; i < 10000; i++)
        level = CRYPTO_secure_malloc_security_level();

    if (clock_gettime(CLOCK_MONOTONIC, &end) != 0)
        goto err;
    elapsed_ns = (uint64_t)(end.tv_sec - start.tv_sec) * 1000000000
                 + (uint64_t)(end.tv_nsec - start.tv_nsec);
    TEST_info("10k lock decisions took %llu ns",
              (unsigned long long)elapsed_ns);
    if (!TEST_int_eq(level, CRYPTO_SECMEM_SECURITY_SECURE)
        || !TEST_uint64_t_lt(elapsed_ns, 100000000))
        goto err;

    res = 1;
err:
    CRYPTO_secure_malloc_done();
    return res;
#else
    return TEST_skip("CLOCK_MONOTONIC is not available");
#endif
}

static int test_sec_mem_clear(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    const int size = 64;
    unsigned char *p = NULL;
    int i, res = 0;

    if (!TEST_true(CRYPTO_secure_malloc_init(4096, 32))
        || !TEST_ptr(p = OPENSSL_secure_malloc(size)))
        goto err;

    for (i = 0; i < size; i++)
        if (!TEST_uchar_eq(p[i], 0))
            goto err;

    for (i = 0; i < size; i++)
        p[i] = (unsigned char)(i + ' ' + 1);

    OPENSSL_secure_free(p);

    /*
     * A deliberate use after free here to verify that the memory has been
     * cleared properly.  Since secure free doesn't return the memory to
     * libc's memory pool, it technically isn't freed.  However, the header
     * bytes have to be skipped and these consist of two pointers in the
     * current implementation.
     */
    for (i = sizeof(void *) * 2; i < size; i++)
        if (!TEST_uchar_eq(p[i], 0))
            return 0;

    res = 1;
    p = NULL;
err:
    OPENSSL_secure_free(p);
    CRYPTO_secure_malloc_done();
    return res;
#else
    return 1;
#endif
}

int setup_tests(void)
{
    ADD_TEST(test_sec_mem);
    ADD_TEST(test_sec_mem_secure_allocation);
    ADD_TEST(test_sec_mem_lock_rejected);
    ADD_TEST(test_sec_mem_lock_partial);
    ADD_TEST(test_sec_mem_lock_decision_speed);
    ADD_TEST(test_sec_mem_clear);
    return 1;
}
