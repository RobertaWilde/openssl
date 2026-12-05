#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use IO::Socket::INET;
use OpenSSL::Test qw/:DEFAULT result_file with/;
use OpenSSL::Test::Utils;

setup("test_starttls_downgrade");

plan skip_all => "test_starttls_downgrade needs sock enabled"
    if disabled("sock");
plan skip_all => "test_starttls_downgrade needs IPv4"
    unless have_IPv4();
plan skip_all => "test_starttls_downgrade needs fork"
    if $^O =~ /^(VMS|MSWin32|msys)$/;

plan tests => 15;

my $timeout = 30;
local $SIG{ALRM} = sub { BAIL_OUT("s_client STARTTLS test timed out") };
alarm($timeout);

run_starttls_case(
    "no-declaration",
    "\"AUTH\"\r\nOK\r\n",
    0,
    undef,
    qr/server did not declare STARTTLS/,
    qr/trying anyway/,
    "s_client refuses a server that does not advertise STARTTLS",
);

run_starttls_case(
    "command-rejected",
    "\"STARTTLS\"\r\nOK\r\n",
    1,
    "NO\r\n",
    qr/STARTTLS downgrade detected/,
    qr/trying anyway/,
    "s_client refuses a server that advertises but rejects STARTTLS",
);

run_starttls_case(
    "disconnect-during-handshake",
    "\"STARTTLS\"\r\nOK\r\n",
    1,
    "ok\r\n",
    qr/STARTTLS downgrade detected/,
    qr/trying anyway/,
    "s_client refuses a connection dropped during the TLS upgrade",
);

alarm(0);

sub run_starttls_case
{
    my ($name, $greeting, $expect_command, $reply, $expect_err,
        $forbid_err, $description) = @_;
    my $listener = IO::Socket::INET->new(
        LocalAddr => "127.0.0.1",
        LocalPort => 0,
        Listen => 1,
        Proto => "tcp",
        ReuseAddr => 1,
    ) or BAIL_OUT("failed to create $name listener: $!");

    my $port = $listener->sockport();
    my $command_file = result_file("$name-command.txt");
    my $stdout_file = result_file("$name-stdout.txt");
    my $stderr_file = result_file("$name-stderr.txt");
    my $server_pid = fork();

    BAIL_OUT("failed to fork $name listener: $!") unless defined $server_pid;

    if ($server_pid == 0) {
        eval {
            local $SIG{ALRM} = sub { die "$name listener timed out\n" };
            alarm($timeout);

            my $server = $listener->accept()
                or die "failed to accept s_client connection: $!";

            $server->autoflush(1);
            print $server $greeting;

            if ($expect_command) {
                my $command = <$server>;
                open my $fh, ">", $command_file
                    or die "failed to open command capture file: $!";
                print $fh $command if defined $command;
                close $fh;
                print $server $reply if defined $reply;
            }
            close $server;
            alarm(0);
        };
        warn $@ if $@;
        exit($@ ? 1 : 0);
    }

    close $listener;

    with({ exit_checker => sub { return shift() < 128; } },
         sub {
             ok(run(app(["openssl", "s_client", "-brief", "-starttls", "sieve",
                         "-connect", "127.0.0.1:$port"],
                        stdin => undef, stdout => $stdout_file,
                        stderr => $stderr_file)),
                $description);
         });

    waitpid($server_pid, 0);
    is($?, 0, "$name listener completed");

    my $stderr = slurp_file($stderr_file);
    like($stderr, $expect_err, "$name failure is reported");
    unlike($stderr, $forbid_err, "$name does not fall back to plaintext");

    if ($expect_command) {
        my $command = slurp_file($command_file);
        is($command, "STARTTLS\r\n", "$name sends exactly one upgrade command");
    } else {
        pass("$name sends no upgrade command");
    }
}

sub slurp_file
{
    my ($file) = @_;
    my $data = "";

    if (open my $fh, "<", $file) {
        local $/;
        $data = <$fh>;
        close $fh;
    }
    return $data;
}
