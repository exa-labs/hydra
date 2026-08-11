package Hydra::Helper::HeaderAuth;

use strict;
use warnings;
use Exporter 'import';

our @EXPORT_OK = qw(authenticateHeaderAuth);

# Trust identity headers injected by an authenticating reverse proxy
# (e.g. oauth2-proxy or Envoy Gateway's OIDC filter), similar to
# Grafana's auth-proxy mode.  The proxy is expected to authenticate the
# user and set the configured headers on every request (overwriting any
# client-supplied values); Hydra then auto-creates/logs in the user per
# request, so no in-app login or durable server-side session state is
# needed.
#
# Only enable this if Hydra is exclusively reachable through such a
# proxy: anyone who can talk to Hydra directly can impersonate any user
# by setting the headers themselves.

sub checkAllowedDomains {
    my ($c, $email) = @_;

    my $allowed_domains = $c->config->{allowed_domains} // "";
    return if $allowed_domains eq "";

    my @domains = split /,/, $allowed_domains;
    map { $_ =~ s/^\s*(.*?)\s*$/$1/ } @domains;

    my $domain = (split /@/, $email)[1] // "";
    die "Email address does not belong to a domain that is allowed to log in.\n"
        unless grep { $_ eq $domain } @domains;
}

sub doLogin {
    my ($c, $email, $fullName) = @_;

    die "Illegal email address.\n" unless $email =~ /^[a-zA-Z0-9\.\-\_]+@[a-zA-Z0-9\.\-\_]+$/;

    checkAllowedDomains($c, $email);

    my $user = $c->find_user({ username => $email });

    if ($user) {
        # Upgrade accounts created via the previous in-app Google/Persona login.
        if ($user->type eq "google" || $user->type eq "persona") {
            $user->update({ type => "header-auth" });
        }
        die "User '$email' has login type '" . $user->type . "', refusing to log in via proxy headers.\n"
            if $user->type ne "header-auth";
    } else {
        $c->model('DB::Users')->create(
            { username => $email
            , fullname => $fullName // ""
            , password => "!"
            , emailaddress => $email
            , type => "header-auth"
            });
        $user = $c->find_user({ username => $email }) or die;
    }

    $c->set_authenticated($user);
}

sub authenticateHeaderAuth {
    my ($c) = @_;

    my $emailHeader = $c->config->{header_auth_email_header} // "X-Auth-Request-Email";
    my $nameHeader = $c->config->{header_auth_name_header} // "X-Auth-Request-Name";

    my $email = $c->request->headers->header($emailHeader) or return 0;

    eval {
        doLogin($c, $email, $c->request->headers->header($nameHeader));
        1;
    } or do {
        my $err = $@ // "unknown error";
        chomp $err;
        $c->log->warn("Proxy header authentication failed: $err");
        return 0;
    };

    return 1;
}

1;
