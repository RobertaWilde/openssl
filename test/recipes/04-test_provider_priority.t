#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw(:DEFAULT bldtop_dir result_file);
use OpenSSL::Test::Utils;

setup("test_provider_priority");

plan skip_all => "Test requires loadable provider modules"
    if disabled("module");

$ENV{OPENSSL_MODULES} = bldtop_dir("test");

sub write_config {
    my ($file, @sections) = @_;

    open(my $fh, '>', $file) or die "Cannot write $file: $!";
    print $fh <<'EOF';
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
priprov1 = priprov1_sect
priprov2 = priprov2_sect

EOF
    print $fh @sections;
    close($fh);
}

my $config_distinct = result_file("priprov-distinct.cnf");
my $config_conflict = result_file("priprov-conflict.cnf");
my $config_deferred = result_file("priprov-deferred.cnf");

write_config($config_distinct,
    "[priprov1_sect]\nactivate = 1\npriority = 10\n\n",
    "[priprov2_sect]\nactivate = 1\npriority = 20\n");

write_config($config_conflict,
    "[priprov1_sect]\nactivate = 1\npriority = 42\n\n",
    "[priprov2_sect]\nactivate = 1\npriority = 42\n");

write_config($config_deferred,
    "[priprov1_sect]\npriority = 10\n\n",
    "[priprov2_sect]\npriority = 20\n");

plan tests => 1;

ok(run(test([ "provider_priority_test",
              "-config-distinct", $config_distinct,
              "-config-conflict", $config_conflict,
              "-config-deferred", $config_deferred ])),
   "running provider_priority_test");
