/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdint.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ts.h>

#include "internal/cryptlib.h"
#include "ts_local.h"

#define TS_TIME_MICROSECONDS_PER_SECOND ((int64_t)1000000)

struct TS_TIME_GUARD_st {
    CRYPTO_RWLOCK *lock;
    int references;
    int mode;
    uint64_t sequence;
    uint64_t rollback_count;
    uint64_t annotation_count;
    int64_t last_time_us;
    int has_last_time;
    TS_TIME_ROLLBACK_EVENT last_event;
    TS_TIME_AUDIT_CB audit_cb;
    void *audit_arg;
};

static int ts_time_valid_mode(int mode)
{
    return mode == TS_TIME_MONOTONIC_OFF
        || mode == TS_TIME_MONOTONIC_REJECT
        || mode == TS_TIME_MONOTONIC_ANNOTATE;
}

static int ts_time_to_microseconds(long sec, long usec, int64_t *time_us)
{
    uint64_t value;

    if (sec < 0 || usec < 0 || usec >= 1000000)
        return 0;

    value = (uint64_t)sec * (uint64_t)TS_TIME_MICROSECONDS_PER_SECOND
        + (uint64_t)usec;
    if (value > (uint64_t)INT64_MAX)
        return 0;

    *time_us = (int64_t)value;
    return 1;
}

static void ts_time_from_microseconds(int64_t time_us, long *sec, long *usec)
{
    *sec = (long)(time_us / TS_TIME_MICROSECONDS_PER_SECOND);
    *usec = (long)(time_us % TS_TIME_MICROSECONDS_PER_SECOND);
}

static void ts_time_fill_boundaries(TS_TIME_ROLLBACK_EVENT *event,
    int64_t previous_us, int64_t observed_us, int64_t effective_us)
{
    ts_time_from_microseconds(previous_us, &event->previous_sec,
        &event->previous_usec);
    ts_time_from_microseconds(observed_us, &event->observed_sec,
        &event->observed_usec);
    ts_time_from_microseconds(effective_us, &event->effective_sec,
        &event->effective_usec);
    event->rollback_delta_us = previous_us - observed_us;
}

TS_TIME_GUARD *TS_TIME_GUARD_new(int mode)
{
    TS_TIME_GUARD *guard;

    if (!ts_time_valid_mode(mode)) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return NULL;
    }

    guard = OPENSSL_zalloc(sizeof(*guard));
    if (guard == NULL)
        return NULL;

    guard->lock = CRYPTO_THREAD_lock_new();
    if (guard->lock == NULL) {
        OPENSSL_free(guard);
        return NULL;
    }

    guard->references = 1;
    guard->mode = mode;
    return guard;
}

int TS_TIME_GUARD_up_ref(TS_TIME_GUARD *guard)
{
    int references = 0;

    if (guard == NULL
        || !CRYPTO_atomic_add(&guard->references, 1, &references,
            guard->lock))
        return 0;

    return 1;
}

void TS_TIME_GUARD_free(TS_TIME_GUARD *guard)
{
    int references = 0;

    if (guard == NULL)
        return;

    if (!CRYPTO_atomic_add(&guard->references, -1, &references,
            guard->lock)
        || references > 0)
        return;

    CRYPTO_THREAD_lock_free(guard->lock);
    OPENSSL_free(guard);
}

int TS_TIME_GUARD_set_mode(TS_TIME_GUARD *guard, int mode)
{
    if (guard == NULL || !ts_time_valid_mode(mode)) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return 0;
    }

    if (!CRYPTO_THREAD_write_lock(guard->lock))
        return 0;
    guard->mode = mode;
    CRYPTO_THREAD_unlock(guard->lock);
    return 1;
}

int TS_TIME_GUARD_set_audit_cb(TS_TIME_GUARD *guard,
    TS_TIME_AUDIT_CB cb, void *arg)
{
    if (guard == NULL) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return 0;
    }

    if (!CRYPTO_THREAD_write_lock(guard->lock))
        return 0;
    guard->audit_cb = cb;
    guard->audit_arg = arg;
    CRYPTO_THREAD_unlock(guard->lock);
    return 1;
}

int TS_TIME_GUARD_check(TS_TIME_GUARD *guard, long sec, long usec,
    long *out_sec, long *out_usec, TS_TIME_ROLLBACK_EVENT *event)
{
    int64_t observed_us = 0;
    int64_t effective_us = 0;
    int64_t previous_us = 0;
    TS_TIME_ROLLBACK_EVENT local_event;
    TS_TIME_AUDIT_CB audit_cb = NULL;
    void *audit_arg = NULL;
    int result = 0;

    if (event != NULL)
        memset(event, 0, sizeof(*event));
    memset(&local_event, 0, sizeof(local_event));

    if (guard == NULL || out_sec == NULL || out_usec == NULL
        || !ts_time_to_microseconds(sec, usec, &observed_us)) {
        ERR_raise(ERR_LIB_TS, TS_R_COULD_NOT_SET_TIME);
        return 0;
    }

    if (!CRYPTO_THREAD_write_lock(guard->lock))
        return 0;

    local_event.mode = guard->mode;

    if (guard->mode == TS_TIME_MONOTONIC_OFF
        || !guard->has_last_time || observed_us >= guard->last_time_us) {
        guard->sequence++;
        guard->last_time_us = observed_us;
        guard->has_last_time = 1;
        effective_us = observed_us;

        local_event.action = TS_TIME_ACTION_ACCEPT;
        local_event.sequence = guard->sequence;
        ts_time_fill_boundaries(&local_event, observed_us, observed_us,
            observed_us);
        result = 1;
    } else if (guard->mode == TS_TIME_MONOTONIC_REJECT) {
        guard->rollback_count++;
        effective_us = guard->last_time_us;

        local_event.action = TS_TIME_ACTION_REJECT;
        local_event.sequence = guard->sequence;
        local_event.rollback_count = guard->rollback_count;
        ts_time_fill_boundaries(&local_event, guard->last_time_us,
            observed_us, guard->last_time_us);
        guard->last_event = local_event;
        result = 0;
    } else {
        if (guard->last_time_us >= INT64_MAX) {
            CRYPTO_THREAD_unlock(guard->lock);
            ERR_raise(ERR_LIB_TS, TS_R_COULD_NOT_SET_TIME);
            return 0;
        }

        guard->rollback_count++;
        guard->annotation_count++;
        guard->sequence++;
        previous_us = guard->last_time_us;
        effective_us = guard->last_time_us + 1;
        guard->last_time_us = effective_us;

        local_event.action = TS_TIME_ACTION_ANNOTATE;
        local_event.sequence = guard->sequence;
        local_event.rollback_count = guard->rollback_count;
        ts_time_fill_boundaries(&local_event, previous_us, observed_us,
            effective_us);
        guard->last_event = local_event;
        result = 1;
    }

    ts_time_from_microseconds(effective_us, out_sec, out_usec);
    audit_cb = guard->audit_cb;
    audit_arg = guard->audit_arg;
    if (event != NULL)
        *event = local_event;

    CRYPTO_THREAD_unlock(guard->lock);

    if (audit_cb != NULL && local_event.action != TS_TIME_ACTION_ACCEPT)
        audit_cb(&local_event, audit_arg);

    return result;
}

int TS_TIME_GUARD_get_state(const TS_TIME_GUARD *guard, TS_TIME_STATE *state)
{
    if (guard == NULL || state == NULL) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return 0;
    }

    memset(state, 0, sizeof(*state));
    if (!CRYPTO_THREAD_read_lock(guard->lock))
        return 0;

    state->sequence = guard->sequence;
    state->rollback_count = guard->rollback_count;
    state->annotation_count = guard->annotation_count;
    state->mode = guard->mode;
    if (guard->has_last_time)
        ts_time_from_microseconds(guard->last_time_us, &state->last_sec,
            &state->last_usec);

    CRYPTO_THREAD_unlock(guard->lock);
    return 1;
}

int TS_TIME_GUARD_get_last_event(const TS_TIME_GUARD *guard,
    TS_TIME_ROLLBACK_EVENT *event)
{
    if (guard == NULL || event == NULL) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return 0;
    }

    memset(event, 0, sizeof(*event));
    if (!CRYPTO_THREAD_read_lock(guard->lock))
        return 0;

    *event = guard->last_event;
    CRYPTO_THREAD_unlock(guard->lock);
    return 1;
}

void TS_TIME_GUARD_reset(TS_TIME_GUARD *guard)
{
    if (guard == NULL)
        return;

    if (!CRYPTO_THREAD_write_lock(guard->lock))
        return;

    guard->sequence = 0;
    guard->rollback_count = 0;
    guard->annotation_count = 0;
    guard->last_time_us = 0;
    guard->has_last_time = 0;
    memset(&guard->last_event, 0, sizeof(guard->last_event));

    CRYPTO_THREAD_unlock(guard->lock);
}

int TS_RESP_CTX_set_time_monotonicity(TS_RESP_CTX *ctx, int mode)
{
    if (ctx == NULL || ctx->time_guard == NULL) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return 0;
    }

    return TS_TIME_GUARD_set_mode(ctx->time_guard, mode);
}

int TS_RESP_CTX_set_time_audit_cb(TS_RESP_CTX *ctx,
    TS_TIME_AUDIT_CB cb, void *arg)
{
    if (ctx == NULL || ctx->time_guard == NULL) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return 0;
    }

    return TS_TIME_GUARD_set_audit_cb(ctx->time_guard, cb, arg);
}

int TS_RESP_CTX_set_time_guard(TS_RESP_CTX *ctx, TS_TIME_GUARD *guard)
{
    if (ctx == NULL || guard == NULL) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return 0;
    }

    if (!TS_TIME_GUARD_up_ref(guard))
        return 0;

    TS_TIME_GUARD_free(ctx->time_guard);
    ctx->time_guard = guard;
    return 1;
}

TS_TIME_GUARD *TS_RESP_CTX_get_time_guard(const TS_RESP_CTX *ctx)
{
    return ctx == NULL ? NULL : ctx->time_guard;
}

int TS_RESP_CTX_get_time_state(const TS_RESP_CTX *ctx, TS_TIME_STATE *state)
{
    if (ctx == NULL || ctx->time_guard == NULL) {
        ERR_raise(ERR_LIB_TS, TS_R_INVALID_NULL_POINTER);
        return 0;
    }

    return TS_TIME_GUARD_get_state(ctx->time_guard, state);
}

uint64_t TS_RESP_CTX_get_time_sequence(const TS_RESP_CTX *ctx)
{
    TS_TIME_STATE state;

    if (!TS_RESP_CTX_get_time_state(ctx, &state))
        return 0;
    return state.sequence;
}

uint64_t TS_RESP_CTX_get_time_rollback_count(const TS_RESP_CTX *ctx)
{
    TS_TIME_STATE state;

    if (!TS_RESP_CTX_get_time_state(ctx, &state))
        return 0;
    return state.rollback_count;
}

void TS_RESP_CTX_reset_time_state(TS_RESP_CTX *ctx)
{
    if (ctx != NULL && ctx->time_guard != NULL)
        TS_TIME_GUARD_reset(ctx->time_guard);
}
