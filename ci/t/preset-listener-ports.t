# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause

use strict;
use warnings;

use File::Spec ();
use File::Temp qw(tempdir);
use IO::Socket::INET;
use Test::More;

my $fixture_root = tempdir(CLEANUP => 1);

sub listen_on {
    my ($addr) = @_;
    return IO::Socket::INET->new(
        LocalAddr => $addr, LocalPort => 0, Proto => 'tcp', Listen => 1,
    );
}

sub requested_binds {
    my ($base, @offsets) = @_;
    return map { ($_ ? '127.0.0.1' : '0.0.0.0') . ':' . ($base + $_) } @offsets;
}

sub preset_selection {
    my ($preset, $initial, $options) = @_;
    open my $source, '<', "ci/t/presets/$preset.t" or BAIL_OUT("$preset: $!");
    my @lines = <$source>;
    close $source or BAIL_OUT("$preset: $!");
    my ($import) = grep { /^use CacheTurbo / } @lines;
    defined $import or BAIL_OUT("$preset does not declare a CacheTurbo import");
    my ($aux) = grep { /^our \$\w+OriginPort\s*=/ } @lines;
    my ($aux_var) = $aux ? $aux =~ /^our (\$\w+)/ : ('q()');

    # Execute the real preset's import and auxiliary-port declaration. Check
    # every requested address and logical port, but let the kernel choose a
    # real port for each free bind. For collisions, bind against the still-held
    # real socket at the mapped port. No probe needs to release a reservation.
    # Arithmetic boundaries only record requests without binding real ports.
    my $program = <<'PERL';
use strict;
use warnings;
no warnings 'once';
use IO::Socket::INET ();
BEGIN {
    chdir $ENV{CT_PRESET_TEST_ROOT} or die "cannot enter preset test root: $!";
}
use Test::Nginx::Util ();
sub PresetTestSocket::close { return 1; }
BEGIN {
    *CORE::GLOBAL::rand = sub {
        my ($limit) = @_;
        my $draw = shift @ARGV // die "unexpected preset port redraw\n";
        return $draw eq 'max' ? $limit - 0.5 : $draw - 1988;
    };
    my %held_ports = split /,/, $ENV{CT_PRESET_TEST_HELD_PORTS};
    my $real_new = IO::Socket::INET->can('new');
    no warnings 'redefine';
    *IO::Socket::INET::new = sub {
        my ($class, %args) = @_;
        my $port = $args{LocalPort};
        print "$args{LocalAddr}:$port\n";
        if ($ENV{CT_PRESET_TEST_RECORD_ONLY}) {
            return if $port > 65535;
            return bless {}, 'PresetTestSocket';
        }
        $args{LocalPort} = $held_ports{$port} // 0;
        return $real_new->($class, %args);
    };
}
PERL
    $program .= $import . ($aux // '') . "print $aux_var, \"\\n\";\n" . <<'PERL';
print join("\n", Test::Nginx::Util::server_port(),
    Test::Nginx::Util::server_port_for_client(), CacheTurbo::ct_origin_port(),
    $ENV{TEST_NGINX_SERVER_ROOT}, $Test::Nginx::Util::ServRoot,
    $Test::Nginx::Util::LogDir, $Test::Nginx::Util::ErrLogFile,
    $Test::Nginx::Util::AccLogFile, $Test::Nginx::Util::HtmlDir,
    $Test::Nginx::Util::ConfDir, $Test::Nginx::Util::ConfFile,
    $Test::Nginx::Util::PidFile, $Test::Nginx::Util::CacheDir), "\n";
PERL
    local $ENV{TEST_NGINX_RANDOMIZE} = '';
    local $ENV{TEST_NGINX_SERVER_PORT} = $initial;
    local $ENV{TEST_NGINX_CLIENT_PORT} = $initial;
    local $ENV{TEST_NGINX_SERVROOT} = File::Spec->catdir($fixture_root, 't', "servroot_$initial");
    local $ENV{CT_PRESET_TEST_ROOT} = $fixture_root;
    local $ENV{CT_PRESET_TEST_RECORD_ONLY} = $options->{record_only} // '';
    my $held_ports = $options->{held_ports} // {};
    local $ENV{CT_PRESET_TEST_HELD_PORTS}
        = join ',', map { ($_ => $held_ports->{$_}->sockport()) } sort keys %{$held_ports};
    my $lib = File::Spec->rel2abs('ci/t/lib');
    open my $child, '-|', $^X, "-I$lib", '-e', $program, '--', @{$options->{draws} // []}
        or BAIL_OUT("cannot start preset port selector: $!");
    my @selected = <$child>;
    close $child or BAIL_OUT("$preset port selector exited with status $?");
    chomp @selected;
    return \@selected;
}

sub selection_is {
    my ($label, $preset, $initial, $expected, $options) = @_;
    my $root = File::Spec->catdir($fixture_root, 't', "servroot_$expected");
    my $aux = $preset eq 'wordpress' ? '' : $expected + 5;
    return is_deeply(preset_selection($preset, $initial, $options), [
        @{$options->{binds}},
        $aux, $expected, $expected, $expected + 1, $root, $root,
        map { File::Spec->catfile($root, split m{/}) }
            qw(logs logs/error.log logs/access.log html conf conf/nginx.conf logs/nginx.pid cache),
    ], $label);
}

# These bases are selector inputs, not reservations on the runner.
my ($base, $fallback, $last) = (22000, 22016, 22032);
my @standard = (0, 1);
my @dedicated = (@standard, 5);

selection_is('free dedicated footprint keeps the selected base', 'shopware6', $base, $base,
    { binds => [requested_binds($base, @dedicated)] });

{
    my $held = listen_on('127.0.0.1') or BAIL_OUT('cannot hold dedicated +5');
    my $held_ports = { $base + 5 => $held };
    for my $preset (qw(shopware6 magento nextjs)) {
        selection_is("$preset redraws and repoints for occupied +5", $preset, $base, $fallback, {
            held_ports => $held_ports, draws => [$fallback],
            binds => [requested_binds($base, @dedicated), requested_binds($fallback, @dedicated)],
        });
    }
    selection_is('a standard preset does not claim +5', 'wordpress', $base, $base,
        { held_ports => $held_ports, binds => [requested_binds($base, @standard)] });
}

{
    my $held = listen_on('127.0.0.1') or BAIL_OUT('cannot hold unused +4');
    selection_is('unused +4 does not cause a redraw', 'shopware6', $base, $base,
        { held_ports => { $base + 4 => $held }, binds => [requested_binds($base, @dedicated)] });
}

{
    my $held = listen_on('127.0.0.2') or BAIL_OUT('cannot hold main port off 127.0.0.1');
    my $fence = listen_on('0.0.0.0') or BAIL_OUT('cannot hold wildcard fence at redraw +5');
    my $held_ports = { $base => $held, $fallback + 5 => $fence };
    selection_is('wildcard main and fenced redraw +5 are both rejected', 'shopware6', $base, $last, {
        held_ports => $held_ports, draws => [$fallback, $last],
        binds => [requested_binds($base, 0), requested_binds($fallback, @dedicated), requested_binds($last, @dedicated)],
    });
    selection_is('standard preset still rejects a wildcard main collision', 'wordpress', $base, $fallback, {
        held_ports => $held_ports, draws => [$fallback],
        binds => [requested_binds($base, 0), requested_binds($fallback, @standard)],
    });
}

{
    my $held = listen_on('127.0.0.1') or BAIL_OUT('cannot hold shared origin +1');
    my $held_ports = { $base + 1 => $held };
    selection_is('standard preset still rejects an occupied +1', 'wordpress', $base, $fallback, {
        held_ports => $held_ports, draws => [$fallback],
        binds => [requested_binds($base, @standard), requested_binds($fallback, @standard)],
    });
    selection_is('dedicated preset still rejects an occupied +1', 'shopware6', $base, $fallback, {
        held_ports => $held_ports, draws => [$fallback],
        binds => [requested_binds($base, @standard), requested_binds($fallback, @dedicated)],
    });
}

my $aux_max_binds = [qw(0.0.0.0:65530 127.0.0.1:65531 127.0.0.1:65535)];
selection_is('dedicated +5 fits exactly at port 65535',
    'shopware6', 65530, 65530, { record_only => 1, binds => $aux_max_binds });
selection_is('overflowing +5 redraws at the correct maximum base',
    'shopware6', 65531, 65530, { record_only => 1, binds => $aux_max_binds, draws => ['max'] });
selection_is('standard +1 still fits exactly at port 65535',
    'wordpress', 65534, 65534, { record_only => 1, binds => [qw(0.0.0.0:65534 127.0.0.1:65535)] });

done_testing();
