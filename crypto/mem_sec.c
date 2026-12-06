/*
 * Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright 2004-2014, Akamai Technologies. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * This file is in two halves. The first half implements the public API
 * to be used by external consumers, and to be used by OpenSSL to store
 * data in a "secure arena." The second half implements the secure arena.
 * For details on that implementation, see below (look for uppercase
 * "SECURE HEAP IMPLEMENTATION").
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE /* make sure MAP_ANON is declared */
#endif

#include "internal/e_os.h"
#include <openssl/crypto.h>
#include <openssl/err.h>

#include <string.h>

#ifndef OPENSSL_NO_SECURE_MEMORY
#if defined(_WIN32)
#if defined(WINAPI_FAMILY_PARTITION)
#if !defined(WINAPI_PARTITION_SYSTEM)
#define WINAPI_PARTITION_SYSTEM 0
#endif
#if !WINAPI_FAMILY_PARTITION(WINAPI_PARTITION_DESKTOP | WINAPI_PARTITION_SYSTEM)
/*
 * While VirtualLock is available under the app partition (e.g. UWP),
 * the headers do not define the API. Define it ourselves instead.
 */
WINBASEAPI
BOOL
    WINAPI
    VirtualLock(
        _In_ LPVOID lpAddress,
        _In_ SIZE_T dwSize);
#endif
#endif
#endif
#include <stdlib.h>
#include <assert.h>
#if defined(OPENSSL_SYS_UNIX)
#include <unistd.h>
#include <errno.h>
#endif
#include <sys/types.h>
#if defined(OPENSSL_SYS_UNIX)
#include <sys/mman.h>
#if defined(__FreeBSD__)
#define MADV_DONTDUMP MADV_NOCORE
#endif
#if !defined(MAP_CONCEAL)
#define MAP_CONCEAL 0
#endif
#endif
#if defined(OPENSSL_SYS_LINUX)
#include <sys/syscall.h>
#if defined(SYS_mlock2)
#include <linux/mman.h>
#endif
#include <sys/param.h>
#endif
#include <sys/stat.h>
#include <fcntl.h>
#endif
#ifndef HAVE_MADVISE
#if defined(MADV_DONTDUMP)
#define HAVE_MADVISE 1
#else
#define HAVE_MADVISE 0
#endif
#endif
#if HAVE_MADVISE
#undef NO_MADVISE
#else
#define NO_MADVISE
#endif

#define CLEAR(p, s) OPENSSL_cleanse(p, s)
#ifndef PAGE_SIZE
#define PAGE_SIZE 4096
#endif
#if !defined(MAP_ANON) && defined(MAP_ANONYMOUS)
#define MAP_ANON MAP_ANONYMOUS
#endif

#ifndef OPENSSL_NO_SECURE_MEMORY
static size_t secure_mem_used;

static int secure_mem_initialized;
static int secure_mem_init_rejected;
static int secure_mem_policy = CRYPTO_SECMEM_POLICY_REJECT;
static int secure_mem_security_level = CRYPTO_SECMEM_SECURITY_UNKNOWN;
static int secure_mem_lock_status = CRYPTO_SECMEM_LOCK_NONE;
static size_t secure_mem_lock_requested;
static size_t secure_mem_lock_locked;
static int secure_mem_lock_error;

static CRYPTO_RWLOCK *sec_malloc_lock = NULL;

typedef struct secmem_lock_info_st {
    const void *buffer;
    size_t requested;
    size_t locked;
    int status;
    int error_code;
} SECMEM_LOCK_INFO;

static CRYPTO_SECMEM_AUDIT_RECORD secmem_audit[CRYPTO_SECMEM_AUDIT_CAPACITY];
static size_t secmem_audit_pos;
static size_t secmem_audit_count;
static uint64_t secmem_audit_sequence;

static void secmem_audit_add(int event, const void *buffer, size_t buffer_size,
                             size_t lock_request, size_t lock_result,
                             int lock_status, int security_level,
                             int error_code, const char *file, int line)
{
    CRYPTO_SECMEM_AUDIT_RECORD *record =
        &secmem_audit[secmem_audit_pos];

    record->buffer = buffer;
    record->buffer_size = buffer_size;
    record->lock_request = lock_request;
    record->lock_result = lock_result;
    record->lock_status = lock_status;
    record->security_level = security_level;
    record->event = event;
    record->error_code = error_code;
    record->sequence = ++secmem_audit_sequence;
    record->file = file;
    record->line = line;

    secmem_audit_pos = (secmem_audit_pos + 1)
                       % CRYPTO_SECMEM_AUDIT_CAPACITY;
    if (secmem_audit_count < CRYPTO_SECMEM_AUDIT_CAPACITY)
        secmem_audit_count++;
}

static void secmem_report_lock_failure(const SECMEM_LOCK_INFO *lock_info,
                                       int security_level, int policy)
{
    ERR_raise_data(ERR_LIB_CRYPTO, CRYPTO_R_SECURE_MEMORY_LOCK_FAILURE,
        "buffer=%p lock_request=%zu lock_result=%zu lock_status=%d "
        "security_level=%d policy=%d error_code=%d",
        lock_info->buffer, lock_info->requested, lock_info->locked,
        lock_info->status, security_level, policy, lock_info->error_code);
}

static void secmem_record_lock(const SECMEM_LOCK_INFO *lock_info,
                               int security_level, int policy,
                               const char *file, int line)
{
    secmem_audit_add(CRYPTO_SECMEM_EVENT_LOCK, lock_info->buffer,
                     lock_info->requested, lock_info->requested,
                     lock_info->locked, lock_info->status, security_level,
                     lock_info->error_code, file, line);
    if (lock_info->status == CRYPTO_SECMEM_LOCK_PARTIAL
            || lock_info->status == CRYPTO_SECMEM_LOCK_FAILED)
        secmem_report_lock_failure(lock_info, security_level, policy);
}

/*
 * These are the functions that must be implemented by a secure heap (sh).
 */
static int sh_init(size_t size, size_t minsize, SECMEM_LOCK_INFO *lock_info);
static void *sh_malloc(size_t size);
static void sh_free(void *ptr);
static void sh_done(void);
static size_t sh_actual_size(char *ptr);
static int sh_allocated(const char *ptr);
#endif

int CRYPTO_secure_malloc_init_ex(size_t size, size_t minsize, int policy)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    SECMEM_LOCK_INFO lock_info;
    int ret;
    int security_level;
    const char *file = OPENSSL_FILE;
    int line = OPENSSL_LINE;

    memset(&lock_info, 0, sizeof(lock_info));
    lock_info.status = CRYPTO_SECMEM_LOCK_NONE;

    if (policy != CRYPTO_SECMEM_POLICY_REJECT
            && policy != CRYPTO_SECMEM_POLICY_ALLOW_UNSAFE)
        return 0;

    if (secure_mem_initialized)
        return secure_mem_security_level == CRYPTO_SECMEM_SECURITY_SECURE
               ? 1 : 2;

    secure_mem_init_rejected = 0;
    secure_mem_policy = policy;
    secure_mem_security_level = CRYPTO_SECMEM_SECURITY_UNKNOWN;
    secure_mem_lock_status = CRYPTO_SECMEM_LOCK_NONE;
    secure_mem_lock_requested = 0;
    secure_mem_lock_locked = 0;
    secure_mem_lock_error = 0;

    if (sec_malloc_lock == NULL)
        sec_malloc_lock = CRYPTO_THREAD_lock_new();
    if (sec_malloc_lock == NULL) {
        secure_mem_init_rejected = 1;
        secure_mem_security_level = CRYPTO_SECMEM_SECURITY_REJECTED;
        secmem_audit_add(CRYPTO_SECMEM_EVENT_REJECT, NULL, size, size, 0,
                         CRYPTO_SECMEM_LOCK_FAILED,
                         CRYPTO_SECMEM_SECURITY_REJECTED, 0, file, line);
        return 0;
    }

    ret = sh_init(size, minsize, &lock_info);
    if (ret == 0)
        lock_info.requested = size;

    secure_mem_lock_status = lock_info.status;
    secure_mem_lock_requested = lock_info.requested;
    secure_mem_lock_locked = lock_info.locked;
    secure_mem_lock_error = lock_info.error_code;
    if (lock_info.status == CRYPTO_SECMEM_LOCK_FULL)
        security_level = CRYPTO_SECMEM_SECURITY_SECURE;
    else if (lock_info.status == CRYPTO_SECMEM_LOCK_NONE)
        security_level = CRYPTO_SECMEM_SECURITY_REJECTED;
    else
        security_level = CRYPTO_SECMEM_SECURITY_UNSAFE;

    secmem_record_lock(&lock_info, security_level, policy, file, line);

    if (ret == 0) {
        secure_mem_init_rejected = 1;
        secure_mem_security_level = CRYPTO_SECMEM_SECURITY_REJECTED;
        return 0;
    }
    if (lock_info.status != CRYPTO_SECMEM_LOCK_FULL
            && policy == CRYPTO_SECMEM_POLICY_REJECT) {
        sh_done();
        secure_mem_init_rejected = 1;
        secure_mem_security_level = CRYPTO_SECMEM_SECURITY_REJECTED;
        return 0;
    }

    secure_mem_security_level = security_level;
    secure_mem_initialized = 1;
    return ret;
#else
    (void)size;
    (void)minsize;
    (void)policy;
    return 0;
#endif /* OPENSSL_NO_SECURE_MEMORY */
}

int CRYPTO_secure_malloc_init(size_t size, size_t minsize)
{
    return CRYPTO_secure_malloc_init_ex(size, minsize,
                                        CRYPTO_SECMEM_POLICY_REJECT);
}

int CRYPTO_secure_malloc_init_with_policy(size_t size, size_t minsize,
                                          int policy)
{
    return CRYPTO_secure_malloc_init_ex(size, minsize, policy);
}

int CRYPTO_secure_malloc_done(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    if (secure_mem_used == 0) {
        sh_done();
        secure_mem_initialized = 0;
        secure_mem_init_rejected = 0;
        secure_mem_policy = CRYPTO_SECMEM_POLICY_REJECT;
        secure_mem_security_level = CRYPTO_SECMEM_SECURITY_UNKNOWN;
        secure_mem_lock_status = CRYPTO_SECMEM_LOCK_NONE;
        secure_mem_lock_requested = 0;
        secure_mem_lock_locked = 0;
        secure_mem_lock_error = 0;
        CRYPTO_THREAD_lock_free(sec_malloc_lock);
        sec_malloc_lock = NULL;
        return 1;
    }
#endif /* OPENSSL_NO_SECURE_MEMORY */
    return 0;
}

int CRYPTO_secure_malloc_initialized(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    return secure_mem_initialized;
#else
    return 0;
#endif /* OPENSSL_NO_SECURE_MEMORY */
}

void *CRYPTO_secure_malloc(size_t num, const char *file, int line)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    void *ret = NULL;
    size_t actual_size;
    int reason = CRYPTO_R_SECURE_MALLOC_FAILURE;
    int security_level;

    if (!secure_mem_initialized) {
        if (secure_mem_init_rejected) {
            size_t lock_request = 0;
            size_t lock_result = 0;
            int lock_error = 0;

            if (sec_malloc_lock != NULL
                    && CRYPTO_THREAD_write_lock(sec_malloc_lock)) {
                lock_request = secure_mem_lock_requested;
                lock_result = secure_mem_lock_locked;
                lock_error = secure_mem_lock_error;
                secmem_audit_add(CRYPTO_SECMEM_EVENT_REJECT, NULL, num,
                                 lock_request, lock_result,
                                 secure_mem_lock_status,
                                 CRYPTO_SECMEM_SECURITY_REJECTED, lock_error,
                                 file, line);
                CRYPTO_THREAD_unlock(sec_malloc_lock);
            } else {
                lock_request = secure_mem_lock_requested;
                lock_result = secure_mem_lock_locked;
            }
            if (file != NULL || line != 0) {
                ERR_new();
                ERR_set_debug(file, line, NULL);
                ERR_set_error(ERR_LIB_CRYPTO,
                              CRYPTO_R_SECURE_MEMORY_UNSAFE,
                              "secure memory is unavailable: "
                              "lock request %zu, lock result %zu",
                              lock_request, lock_result);
            }
            return NULL;
        }
        return CRYPTO_malloc(num, file, line);
    }
    if (!CRYPTO_THREAD_write_lock(sec_malloc_lock)) {
        reason = ERR_R_CRYPTO_LIB;
        goto err;
    }
    ret = sh_malloc(num);
    actual_size = ret ? sh_actual_size(ret) : 0;
    secure_mem_used += actual_size;
    if (ret != NULL) {
        security_level = secure_mem_security_level;
        secmem_audit_add(CRYPTO_SECMEM_EVENT_ALLOC, ret, actual_size,
                         secure_mem_lock_requested,
                         secure_mem_lock_locked, secure_mem_lock_status,
                         security_level, secure_mem_lock_error, file, line);
    }
    CRYPTO_THREAD_unlock(sec_malloc_lock);
err:
    if (ret == NULL && (file != NULL || line != 0)) {
        ERR_new();
        ERR_set_debug(file, line, NULL);
        ERR_set_error(ERR_LIB_CRYPTO, reason, NULL);
    }
    return ret;
#else
    return CRYPTO_malloc(num, file, line);
#endif /* OPENSSL_NO_SECURE_MEMORY */
}

void *CRYPTO_secure_zalloc(size_t num, const char *file, int line)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    if (secure_mem_initialized || secure_mem_init_rejected)
        /* CRYPTO_secure_malloc() zeroes allocations when it is implemented */
        return CRYPTO_secure_malloc(num, file, line);
#endif
    return CRYPTO_zalloc(num, file, line);
}

void CRYPTO_secure_free(void *ptr, const char *file, int line)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    size_t actual_size;

    if (ptr == NULL)
        return;
    if (!CRYPTO_secure_allocated(ptr)) {
        CRYPTO_free(ptr, file, line);
        return;
    }
    if (!CRYPTO_THREAD_write_lock(sec_malloc_lock))
        return;
    actual_size = sh_actual_size(ptr);
    CLEAR(ptr, actual_size);
    secure_mem_used -= actual_size;
    sh_free(ptr);
    CRYPTO_THREAD_unlock(sec_malloc_lock);
#else
    CRYPTO_free(ptr, file, line);
#endif /* OPENSSL_NO_SECURE_MEMORY */
}

void CRYPTO_secure_clear_free(void *ptr, size_t num,
    const char *file, int line)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    size_t actual_size;

    if (ptr == NULL)
        return;
    if (!CRYPTO_secure_allocated(ptr)) {
        OPENSSL_cleanse(ptr, num);
        CRYPTO_free(ptr, file, line);
        return;
    }
    if (!CRYPTO_THREAD_write_lock(sec_malloc_lock))
        return;
    actual_size = sh_actual_size(ptr);
    CLEAR(ptr, actual_size);
    secure_mem_used -= actual_size;
    sh_free(ptr);
    CRYPTO_THREAD_unlock(sec_malloc_lock);
#else
    if (ptr == NULL)
        return;
    OPENSSL_cleanse(ptr, num);
    CRYPTO_free(ptr, file, line);
#endif /* OPENSSL_NO_SECURE_MEMORY */
}

int CRYPTO_secure_allocated(const void *ptr)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    if (!secure_mem_initialized)
        return 0;
    /*
     * Only read accesses to the arena take place in sh_allocated() and this
     * is only changed by the sh_init() and sh_done() calls which are not
     * locked.  Hence, it is safe to make this check without a lock too.
     */
    return sh_allocated(ptr);
#else
    return 0;
#endif /* OPENSSL_NO_SECURE_MEMORY */
}

size_t CRYPTO_secure_used(void)
{
    size_t ret = 0;

#ifndef OPENSSL_NO_SECURE_MEMORY
    if (!secure_mem_initialized)
        return 0;
    if (!CRYPTO_THREAD_read_lock(sec_malloc_lock))
        return 0;

    ret = secure_mem_used;

    CRYPTO_THREAD_unlock(sec_malloc_lock);
#endif /* OPENSSL_NO_SECURE_MEMORY */
    return ret;
}

size_t CRYPTO_secure_actual_size(void *ptr)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    size_t actual_size;

    if (!secure_mem_initialized)
        return 0;
    if (!CRYPTO_THREAD_read_lock(sec_malloc_lock))
        return 0;
    actual_size = sh_actual_size(ptr);
    CRYPTO_THREAD_unlock(sec_malloc_lock);
    return actual_size;
#else
    return 0;
#endif
}

int CRYPTO_secure_malloc_security_level(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    int ret = secure_mem_security_level;

    if (sec_malloc_lock != NULL && CRYPTO_THREAD_read_lock(sec_malloc_lock)) {
        ret = secure_mem_security_level;
        CRYPTO_THREAD_unlock(sec_malloc_lock);
    }
    return ret;
#else
    return CRYPTO_SECMEM_SECURITY_UNKNOWN;
#endif
}

int CRYPTO_secure_malloc_lock_status(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    int ret = secure_mem_lock_status;

    if (sec_malloc_lock != NULL && CRYPTO_THREAD_read_lock(sec_malloc_lock)) {
        ret = secure_mem_lock_status;
        CRYPTO_THREAD_unlock(sec_malloc_lock);
    }
    return ret;
#else
    return CRYPTO_SECMEM_LOCK_NOT_SUPPORTED;
#endif
}

int CRYPTO_secure_malloc_policy(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    int ret = secure_mem_policy;

    if (sec_malloc_lock != NULL && CRYPTO_THREAD_read_lock(sec_malloc_lock)) {
        ret = secure_mem_policy;
        CRYPTO_THREAD_unlock(sec_malloc_lock);
    }
    return ret;
#else
    return CRYPTO_SECMEM_POLICY_REJECT;
#endif
}

size_t CRYPTO_secure_malloc_audit_count(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    size_t ret = 0;
    int locked = 0;

    if (sec_malloc_lock != NULL) {
        if (!CRYPTO_THREAD_read_lock(sec_malloc_lock))
            return 0;
        locked = 1;
    }
    ret = secmem_audit_count;
    if (locked)
        CRYPTO_THREAD_unlock(sec_malloc_lock);
    return ret;
#else
    return 0;
#endif
}

size_t CRYPTO_secure_malloc_audit_capacity(void)
{
    return CRYPTO_SECMEM_AUDIT_CAPACITY;
}

int CRYPTO_secure_malloc_audit_get(size_t index,
                                   CRYPTO_SECMEM_AUDIT_RECORD *record)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    size_t pos;
    int locked = 0;

    if (record == NULL)
        return 0;
    if (sec_malloc_lock != NULL) {
        if (!CRYPTO_THREAD_read_lock(sec_malloc_lock))
            return 0;
        locked = 1;
    }
    if (index >= secmem_audit_count) {
        if (locked)
            CRYPTO_THREAD_unlock(sec_malloc_lock);
        return 0;
    }
    pos = (secmem_audit_pos + CRYPTO_SECMEM_AUDIT_CAPACITY
           - secmem_audit_count + index) % CRYPTO_SECMEM_AUDIT_CAPACITY;
    *record = secmem_audit[pos];
    if (locked)
        CRYPTO_THREAD_unlock(sec_malloc_lock);
    return 1;
#else
    (void)index;
    (void)record;
    return 0;
#endif
}

int CRYPTO_secure_malloc_audit_last(CRYPTO_SECMEM_AUDIT_RECORD *record)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    size_t count = CRYPTO_secure_malloc_audit_count();

    if (count == 0)
        return 0;
    return CRYPTO_secure_malloc_audit_get(count - 1, record);
#else
    (void)record;
    return 0;
#endif
}

void CRYPTO_secure_malloc_audit_clear(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    int locked = 0;

    if (sec_malloc_lock != NULL) {
        if (!CRYPTO_THREAD_write_lock(sec_malloc_lock))
            return;
        locked = 1;
    }
    memset(secmem_audit, 0, sizeof(secmem_audit));
    secmem_audit_pos = 0;
    secmem_audit_count = 0;
    secmem_audit_sequence = 0;
    if (locked)
        CRYPTO_THREAD_unlock(sec_malloc_lock);
#endif
}

/*
 * SECURE HEAP IMPLEMENTATION
 */
#ifndef OPENSSL_NO_SECURE_MEMORY

/*
 * The implementation provided here uses a fixed-sized mmap() heap,
 * which is locked into memory, not written to core files, and protected
 * on either side by an unmapped page, which will catch pointer overruns
 * (or underruns) and an attempt to read data out of the secure heap.
 * Free'd memory is zero'd or otherwise cleansed.
 *
 * This is a pretty standard buddy allocator.  We keep areas in a multiple
 * of "sh.minsize" units.  The freelist and bitmaps are kept separately,
 * so all (and only) data is kept in the mmap'd heap.
 *
 * This code assumes eight-bit bytes.  The numbers 3 and 7 are all over the
 * place.
 */

#define ONE ((size_t)1)

#define TESTBIT(t, b) (t[(b) >> 3] & (ONE << ((b) & 7)))
#define SETBIT(t, b) (t[(b) >> 3] |= (ONE << ((b) & 7)))
#define CLEARBIT(t, b) (t[(b) >> 3] &= (0xFF & ~(ONE << ((b) & 7))))

#define WITHIN_ARENA(p) \
    ((char *)(p) >= sh.arena && (char *)(p) < &sh.arena[sh.arena_size])
#define WITHIN_FREELIST(p) \
    ((char *)(p) >= (char *)sh.freelist && (char *)(p) < (char *)&sh.freelist[sh.freelist_size])

typedef struct sh_list_st {
    struct sh_list_st *next;
    struct sh_list_st **p_next;
} SH_LIST;

typedef struct sh_st {
    char *map_result;
    size_t map_size;
    char *arena;
    size_t arena_size;
    char **freelist;
    ossl_ssize_t freelist_size;
    size_t minsize;
    unsigned char *bittable;
    unsigned char *bitmalloc;
    size_t bittable_size; /* size in bits */
} SH;

static SH sh;

static size_t sh_getlist(char *ptr)
{
    ossl_ssize_t list = sh.freelist_size - 1;
    size_t bit = (sh.arena_size + ptr - sh.arena) / sh.minsize;

    for (; bit; bit >>= 1, list--) {
        if (TESTBIT(sh.bittable, bit))
            break;
        OPENSSL_assert((bit & 1) == 0);
    }

    return list;
}

static int sh_testbit(char *ptr, int list, unsigned char *table)
{
    size_t bit;

    OPENSSL_assert(list >= 0 && list < sh.freelist_size);
    OPENSSL_assert(((ptr - sh.arena) & ((sh.arena_size >> list) - 1)) == 0);
    bit = (ONE << list) + ((ptr - sh.arena) / (sh.arena_size >> list));
    OPENSSL_assert(bit > 0 && bit < sh.bittable_size);
    return TESTBIT(table, bit);
}

static void sh_clearbit(char *ptr, int list, unsigned char *table)
{
    size_t bit;

    OPENSSL_assert(list >= 0 && list < sh.freelist_size);
    OPENSSL_assert(((ptr - sh.arena) & ((sh.arena_size >> list) - 1)) == 0);
    bit = (ONE << list) + ((ptr - sh.arena) / (sh.arena_size >> list));
    OPENSSL_assert(bit > 0 && bit < sh.bittable_size);
    OPENSSL_assert(TESTBIT(table, bit));
    CLEARBIT(table, bit);
}

static void sh_setbit(char *ptr, int list, unsigned char *table)
{
    size_t bit;

    OPENSSL_assert(list >= 0 && list < sh.freelist_size);
    OPENSSL_assert(((ptr - sh.arena) & ((sh.arena_size >> list) - 1)) == 0);
    bit = (ONE << list) + ((ptr - sh.arena) / (sh.arena_size >> list));
    OPENSSL_assert(bit > 0 && bit < sh.bittable_size);
    OPENSSL_assert(!TESTBIT(table, bit));
    SETBIT(table, bit);
}

static void sh_add_to_list(char **list, char *ptr)
{
    SH_LIST *temp;

    OPENSSL_assert(WITHIN_FREELIST(list));
    OPENSSL_assert(WITHIN_ARENA(ptr));

    temp = (SH_LIST *)ptr;
    temp->next = *(SH_LIST **)list;
    OPENSSL_assert(temp->next == NULL || WITHIN_ARENA(temp->next));
    temp->p_next = (SH_LIST **)list;

    if (temp->next != NULL) {
        OPENSSL_assert((char **)temp->next->p_next == list);
        temp->next->p_next = &(temp->next);
    }

    *list = ptr;
}

static void sh_remove_from_list(char *ptr)
{
    SH_LIST *temp, *temp2;

    temp = (SH_LIST *)ptr;
    if (temp->next != NULL)
        temp->next->p_next = temp->p_next;
    *temp->p_next = temp->next;
    if (temp->next == NULL)
        return;

    temp2 = temp->next;
    OPENSSL_assert(WITHIN_FREELIST(temp2->p_next) || WITHIN_ARENA(temp2->p_next));
}

static size_t sh_page_size(void)
{
    size_t pgsize = PAGE_SIZE;

#if defined(_SC_PAGE_SIZE) || defined(_SC_PAGESIZE)
    {
#if defined(_SC_PAGE_SIZE)
        long tmppgsize = sysconf(_SC_PAGE_SIZE);
#else
        long tmppgsize = sysconf(_SC_PAGESIZE);
#endif
        if (tmppgsize > 0)
            pgsize = (size_t)tmppgsize;
    }
#elif defined(_WIN32)
    {
        SYSTEM_INFO systemInfo;

        GetSystemInfo(&systemInfo);
        pgsize = (size_t)systemInfo.dwPageSize;
    }
#endif

    return pgsize == 0 ? PAGE_SIZE : pgsize;
}

static int sh_lock_errno(void)
{
#if defined(_WIN32)
    return (int)GetLastError();
#else
    return errno;
#endif
}

static int sh_lock_range(char *addr, size_t size)
{
#if defined(OPENSSL_SYS_LINUX) && defined(MLOCK_ONFAULT) && defined(SYS_mlock2)
    if (syscall(SYS_mlock2, addr, size, MLOCK_ONFAULT) == 0)
        return 0;
    if (errno != ENOSYS)
        return -1;
#endif
#if defined(_WIN32)
    return VirtualLock(addr, size) == FALSE ? -1 : 0;
#else
    return mlock(addr, size) < 0 ? -1 : 0;
#endif
}

static void sh_lock_memory(char *addr, size_t size, size_t pgsize,
                           SECMEM_LOCK_INFO *lock_info)
{
    size_t off = 0;
    size_t chunk;

    lock_info->buffer = addr;
    lock_info->requested = size;
    lock_info->locked = 0;
    lock_info->error_code = 0;
    lock_info->status = CRYPTO_SECMEM_LOCK_FAILED;

    if (sh_lock_range(addr, size) == 0) {
        lock_info->locked = size;
        lock_info->status = CRYPTO_SECMEM_LOCK_FULL;
        return;
    }
    lock_info->error_code = sh_lock_errno();

    /*
     * A whole-range request can fail because of RLIMIT_MEMLOCK or a similar
     * resource cap while a prefix of the range can still be locked.  Probe
     * page by page so that partial success is distinguished from a complete
     * failure and can be audited.
     */
    while (off < size) {
        chunk = size - off;
        if (chunk > pgsize)
            chunk = pgsize;
        if (sh_lock_range(addr + off, chunk) != 0) {
            lock_info->error_code = sh_lock_errno();
            break;
        }
        lock_info->locked += chunk;
        off += chunk;
    }

    if (lock_info->locked == size)
        lock_info->status = CRYPTO_SECMEM_LOCK_FULL;
    else if (lock_info->locked != 0)
        lock_info->status = CRYPTO_SECMEM_LOCK_PARTIAL;
}

static int sh_init(size_t size, size_t minsize, SECMEM_LOCK_INFO *lock_info)
{
    int ret;
    size_t i;
    size_t pgsize;
    size_t aligned;
#if defined(_WIN32)
    DWORD flOldProtect;
#endif

    memset(&sh, 0, sizeof(sh));
    lock_info->buffer = NULL;
    lock_info->requested = 0;
    lock_info->locked = 0;
    lock_info->status = CRYPTO_SECMEM_LOCK_NONE;
    lock_info->error_code = 0;

    /* make sure size is a powers of 2 */
    OPENSSL_assert(size > 0);
    OPENSSL_assert((size & (size - 1)) == 0);
    if (size == 0 || (size & (size - 1)) != 0)
        goto err;

    if (minsize <= sizeof(SH_LIST)) {
        OPENSSL_assert(sizeof(SH_LIST) <= 65536);
        /*
         * Compute the minimum possible allocation size.
         * This must be a power of 2 and at least as large as the SH_LIST
         * structure.
         */
        minsize = sizeof(SH_LIST) - 1;
        minsize |= minsize >> 1;
        minsize |= minsize >> 2;
        if (sizeof(SH_LIST) > 16)
            minsize |= minsize >> 4;
        if (sizeof(SH_LIST) > 256)
            minsize |= minsize >> 8;
        minsize++;
    } else {
        /* make sure minsize is a powers of 2 */
        OPENSSL_assert((minsize & (minsize - 1)) == 0);
        if ((minsize & (minsize - 1)) != 0)
            goto err;
    }

    sh.arena_size = size;
    sh.minsize = minsize;
    sh.bittable_size = (sh.arena_size / sh.minsize) * 2;

    /* Prevent allocations of size 0 later on */
    if (sh.bittable_size >> 3 == 0)
        goto err;

    sh.freelist_size = -1;
    for (i = sh.bittable_size; i; i >>= 1)
        sh.freelist_size++;

    sh.freelist = OPENSSL_calloc(sh.freelist_size, sizeof(char *));
    OPENSSL_assert(sh.freelist != NULL);
    if (sh.freelist == NULL)
        goto err;

    sh.bittable = OPENSSL_zalloc(sh.bittable_size >> 3);
    OPENSSL_assert(sh.bittable != NULL);
    if (sh.bittable == NULL)
        goto err;

    sh.bitmalloc = OPENSSL_zalloc(sh.bittable_size >> 3);
    OPENSSL_assert(sh.bitmalloc != NULL);
    if (sh.bitmalloc == NULL)
        goto err;

    /* Allocate space for heap, and two extra pages as guards */
    pgsize = sh_page_size();
    sh.map_size = pgsize + sh.arena_size + pgsize;

#if !defined(_WIN32)
#ifdef MAP_ANON
    sh.map_result = mmap(NULL, sh.map_size,
        PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_CONCEAL, -1, 0);
#else
    {
        int fd;

        sh.map_result = MAP_FAILED;
        if ((fd = open("/dev/zero", O_RDWR)) >= 0) {
            sh.map_result = mmap(NULL, sh.map_size,
                PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
            close(fd);
        }
    }
#endif
    if (sh.map_result == MAP_FAILED)
        goto err;
#else
    sh.map_result = VirtualAlloc(NULL, sh.map_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (sh.map_result == NULL)
        goto err;
#endif

    sh.arena = (char *)(sh.map_result + pgsize);
    sh_setbit(sh.arena, 0, sh.bittable);
    sh_add_to_list(&sh.freelist[0], sh.arena);

    /* Now try to add guard pages and lock into memory. */
    ret = 1;

#if !defined(_WIN32)
    /* Starting guard is already aligned from mmap. */
    if (mprotect(sh.map_result, pgsize, PROT_NONE) < 0)
        ret = 2;
#else
    if (VirtualProtect(sh.map_result, pgsize, PAGE_NOACCESS, &flOldProtect) == FALSE)
        ret = 2;
#endif

    /* Ending guard page - need to round up to page boundary */
    aligned = (pgsize + sh.arena_size + (pgsize - 1)) & ~(pgsize - 1);
#if !defined(_WIN32)
    if (mprotect(sh.map_result + aligned, pgsize, PROT_NONE) < 0)
        ret = 2;
#else
    if (VirtualProtect(sh.map_result + aligned, pgsize, PAGE_NOACCESS, &flOldProtect) == FALSE)
        ret = 2;
#endif

    sh_lock_memory(sh.arena, sh.arena_size, pgsize, lock_info);
    if (lock_info->status != CRYPTO_SECMEM_LOCK_FULL)
        ret = 2;
#ifndef NO_MADVISE
    if (madvise(sh.arena, sh.arena_size, MADV_DONTDUMP) < 0)
        ret = 2;
#endif

    return ret;

err:
    sh_done();
    return 0;
}

static void sh_done(void)
{
    OPENSSL_free(sh.freelist);
    OPENSSL_free(sh.bittable);
    OPENSSL_free(sh.bitmalloc);
#if !defined(_WIN32)
    if (sh.map_result != MAP_FAILED && sh.map_size)
        munmap(sh.map_result, sh.map_size);
#else
    if (sh.map_result != NULL && sh.map_size)
        VirtualFree(sh.map_result, 0, MEM_RELEASE);
#endif
    memset(&sh, 0, sizeof(sh));
}

static int sh_allocated(const char *ptr)
{
    return WITHIN_ARENA(ptr) ? 1 : 0;
}

static char *sh_find_my_buddy(char *ptr, int list)
{
    size_t bit;
    char *chunk = NULL;

    bit = (ONE << list) + (ptr - sh.arena) / (sh.arena_size >> list);
    bit ^= 1;

    if (TESTBIT(sh.bittable, bit) && !TESTBIT(sh.bitmalloc, bit))
        chunk = sh.arena + ((bit & ((ONE << list) - 1)) * (sh.arena_size >> list));

    return chunk;
}

static void *sh_malloc(size_t size)
{
    ossl_ssize_t list, slist;
    size_t i;
    char *chunk;

    if (size > sh.arena_size)
        return NULL;

    list = sh.freelist_size - 1;
    for (i = sh.minsize; i < size; i <<= 1)
        list--;
    if (list < 0)
        return NULL;

    /* try to find a larger entry to split */
    for (slist = list; slist >= 0; slist--)
        if (sh.freelist[slist] != NULL)
            break;
    if (slist < 0)
        return NULL;

    /* split larger entry */
    while (slist != list) {
        char *temp = sh.freelist[slist];

        /* remove from bigger list */
        OPENSSL_assert(!sh_testbit(temp, (int)slist, sh.bitmalloc));
        sh_clearbit(temp, (int)slist, sh.bittable);
        sh_remove_from_list(temp);
        OPENSSL_assert(temp != sh.freelist[slist]);

        /* done with bigger list */
        slist++;

        /* add to smaller list */
        OPENSSL_assert(!sh_testbit(temp, (int)slist, sh.bitmalloc));
        sh_setbit(temp, (int)slist, sh.bittable);
        sh_add_to_list(&sh.freelist[slist], temp);
        OPENSSL_assert(sh.freelist[slist] == temp);

        /* split in 2 */
        temp += sh.arena_size >> slist;
        OPENSSL_assert(!sh_testbit(temp, (int)slist, sh.bitmalloc));
        sh_setbit(temp, (int)slist, sh.bittable);
        sh_add_to_list(&sh.freelist[slist], temp);
        OPENSSL_assert(sh.freelist[slist] == temp);

        OPENSSL_assert(temp - (sh.arena_size >> slist) == sh_find_my_buddy(temp, (int)slist));
    }

    /* peel off memory to hand back */
    chunk = sh.freelist[list];
    OPENSSL_assert(sh_testbit(chunk, (int)list, sh.bittable));
    sh_setbit(chunk, (int)list, sh.bitmalloc);
    sh_remove_from_list(chunk);

    OPENSSL_assert(WITHIN_ARENA(chunk));

    /* zero the free list header as a precaution against information leakage */
    memset(chunk, 0, sizeof(SH_LIST));

    return chunk;
}

static void sh_free(void *ptr)
{
    size_t list;
    void *buddy;

    if (ptr == NULL)
        return;
    OPENSSL_assert(WITHIN_ARENA(ptr));
    if (!WITHIN_ARENA(ptr))
        return;

    list = sh_getlist(ptr);
    OPENSSL_assert(sh_testbit(ptr, (int)list, sh.bittable));
    sh_clearbit(ptr, (int)list, sh.bitmalloc);
    sh_add_to_list(&sh.freelist[list], ptr);

    /* Try to coalesce two adjacent free areas. */
    while ((buddy = sh_find_my_buddy(ptr, (int)list)) != NULL) {
        OPENSSL_assert(ptr == sh_find_my_buddy(buddy, (int)list));
        OPENSSL_assert(ptr != NULL);
        OPENSSL_assert(!sh_testbit(ptr, (int)list, sh.bitmalloc));
        sh_clearbit(ptr, (int)list, sh.bittable);
        sh_remove_from_list(ptr);
        OPENSSL_assert(!sh_testbit(ptr, (int)list, sh.bitmalloc));
        sh_clearbit(buddy, (int)list, sh.bittable);
        sh_remove_from_list(buddy);

        list--;

        /* Zero the higher addressed block's free list pointers */
        memset(ptr > buddy ? ptr : buddy, 0, sizeof(SH_LIST));
        if (ptr > buddy)
            ptr = buddy;

        OPENSSL_assert(!sh_testbit(ptr, (int)list, sh.bitmalloc));
        sh_setbit(ptr, (int)list, sh.bittable);
        sh_add_to_list(&sh.freelist[list], ptr);
        OPENSSL_assert(sh.freelist[list] == ptr);
    }
}

static size_t sh_actual_size(char *ptr)
{
    int list;

    OPENSSL_assert(WITHIN_ARENA(ptr));
    if (!WITHIN_ARENA(ptr))
        return 0;
    list = (int)sh_getlist(ptr);
    OPENSSL_assert(sh_testbit(ptr, list, sh.bittable));
    return sh.arena_size / (ONE << list);
}
#endif /* OPENSSL_NO_SECURE_MEMORY */
