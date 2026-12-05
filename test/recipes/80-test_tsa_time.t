#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw/:DEFAULT/;
use OpenSSL::Test::Utils;

setup("test_tsa_time");

plan skip_all => "TS is not supported by this OpenSSL build"
    if disabled("ts");

plan tests => 1;

ok(run(test(["ts_time_monotonic_test"])),
    "running ts_time_monotonic_test");
