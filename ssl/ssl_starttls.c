/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/ssl_unwrap.h"
#include "ssl_local.h"

static SSL_CONNECTION *starttls_get_connection(SSL *s)
{
    return SSL_CONNECTION_FROM_SSL(s);
}

static const SSL_CONNECTION *starttls_get_const_connection(const SSL *s)
{
    return SSL_CONNECTION_FROM_CONST_SSL(s);
}

/*
 * Evaluate a terminal upgrade outcome.  This is called only after an explicit
 * completion or failure, never while an upgrade is still in progress.
 */
static void starttls_evaluate(SSL_CONNECTION *sc)
{
    const SSL_STARTTLS_RECORD *r = &sc->starttls;

    if (SSL_starttls_check_downgrade(r->declared_capabilities,
            r->negotiated_capabilities, r->required_capabilities))
        sc->starttls.downgraded = 1;
    if ((r->negotiated_capabilities & r->required_capabilities)
        != r->required_capabilities)
        sc->starttls.upgrade_failed = 1;
}

int SSL_starttls_check_downgrade(uint64_t declared_capabilities,
    uint64_t negotiated_capabilities,
    uint64_t required_capabilities)
{
    /*
     * A downgrade is specifically a server reneging on a capability it
     * advertised.  Missing advertisements are recorded as an upgrade failure
     * by the stateful API below, but they are not a declaration/negotiation
     * mismatch.
     */
    return required_capabilities != 0
        && (declared_capabilities & required_capabilities
               & ~negotiated_capabilities) != 0;
}

int SSL_starttls_set_declared_capabilities(SSL *s, uint64_t capabilities)
{
    SSL_CONNECTION *sc = starttls_get_connection(s);

    if (sc == NULL)
        return 0;
    /*
     * Do not allow an already finished record to be rewritten.  While an
     * upgrade is in progress the declaration may arrive after the attempt has
     * started, but it can never erase a previously detected downgrade.
     */
    if (sc->starttls.upgrade_complete)
        return 0;
    sc->starttls.declared_capabilities = capabilities;
    if (sc->starttls.upgrade_failed)
        starttls_evaluate(sc);
    return 1;
}

int SSL_starttls_upgrade_begin(SSL *s, uint64_t required_capabilities)
{
    SSL_CONNECTION *sc = starttls_get_connection(s);

    if (sc == NULL || required_capabilities == 0)
        return 0;
    /*
     * A STARTTLS upgrade is a one-shot transition for a connection.  A
     * repeated attempt is rejected and the existing record is left intact so
     * that a second attempt cannot clear a failure or downgrade marker.
     */
    if (sc->starttls.upgrade_attempts != 0) {
        if (sc->starttls.upgrade_attempts != UINT_MAX)
            sc->starttls.upgrade_attempts++;
        return 0;
    }
    sc->starttls.required_capabilities = required_capabilities;
    sc->starttls.negotiated_capabilities = 0;
    sc->starttls.upgrade_failed = 0;
    sc->starttls.downgraded = 0;
    sc->starttls.upgrade_complete = 0;
    sc->starttls.upgrade_attempts = 1;
    return 1;
}

int SSL_starttls_upgrade_complete(SSL *s, uint64_t negotiated_capabilities)
{
    SSL_CONNECTION *sc = starttls_get_connection(s);

    if (sc == NULL || sc->starttls.upgrade_attempts == 0)
        return 0;
    if (sc->starttls.upgrade_complete)
        return 1;
    if (sc->starttls.upgrade_failed || sc->starttls.downgraded)
        return 0;

    sc->starttls.negotiated_capabilities = negotiated_capabilities;
    starttls_evaluate(sc);
    if (sc->starttls.upgrade_failed || sc->starttls.downgraded)
        return 0;

    sc->starttls.upgrade_complete = 1;
    return 1;
}

void SSL_starttls_upgrade_fail(SSL *s)
{
    SSL_CONNECTION *sc = starttls_get_connection(s);

    if (sc == NULL || sc->starttls.upgrade_attempts == 0
        || sc->starttls.upgrade_complete)
        return;
    sc->starttls.upgrade_failed = 1;
    starttls_evaluate(sc);
}

int SSL_starttls_get_state(const SSL *s, SSL_STARTTLS_STATE *state)
{
    const SSL_CONNECTION *sc = starttls_get_const_connection(s);

    if (sc == NULL || state == NULL)
        return 0;
    state->session = s;
    state->declared_capabilities = sc->starttls.declared_capabilities;
    state->negotiated_capabilities = sc->starttls.negotiated_capabilities;
    state->required_capabilities = sc->starttls.required_capabilities;
    state->upgrade_attempts = sc->starttls.upgrade_attempts;
    state->upgrade_failed = sc->starttls.upgrade_failed;
    state->downgraded = sc->starttls.downgraded;
    state->upgrade_complete = sc->starttls.upgrade_complete;
    return 1;
}

int SSL_starttls_is_downgraded(const SSL *s)
{
    const SSL_CONNECTION *sc = starttls_get_const_connection(s);

    return sc != NULL && sc->starttls.downgraded != 0;
}

int SSL_starttls_must_abort(const SSL *s)
{
    const SSL_CONNECTION *sc = starttls_get_const_connection(s);

    if (sc == NULL || sc->starttls.upgrade_attempts == 0)
        return 0;
    return sc->starttls.upgrade_complete == 0;
}
