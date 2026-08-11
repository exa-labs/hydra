use strict;
use warnings;
use Setup;
use Test2::V0;
use HTTP::Request::Common;
use JSON::MaybeXS;

my $ctx = test_context(
    hydra_config => <<CFG
enable_header_auth = 1
allowed_domains = exa.ai
CFG
);

setup_catalyst_test($ctx);

sub currentUser {
    my (%headers) = @_;
    return request(GET '/current-user',
        Accept => 'application/json',
        %headers);
}

subtest "a valid header logs the user in and auto-creates the account" => sub {
    my $res = currentUser(
        'X-Auth-Request-Email' => 'alice@exa.ai',
        'X-Auth-Request-Name' => 'Alice Example',
    );
    is($res->code, 200, "request is authenticated");
    my $data = decode_json($res->content);
    is($data->{username}, 'alice@exa.ai', "username matches the email header");
    is($data->{fullname}, 'Alice Example', "full name comes from the name header");

    my $user = $ctx->db->resultset('Users')->find('alice@exa.ai');
    is($user->type, "header-auth", "user is created with the header-auth type");
};

subtest "invalid headers are rejected" => sub {
    is(currentUser()->code, 403, "no header");
    is(currentUser('X-Auth-Request-Email' => 'mallory@evil.example')->code, 403, "email outside allowed_domains");
    is(currentUser('X-Auth-Request-Email' => 'not-an-email')->code, 403, "not an email address");
    is(currentUser('X-Auth-Request-Email' => 'x@exa.ai@evil.example')->code, 403, "malformed email address");
};

subtest "accounts created via the old in-app Google login are upgraded" => sub {
    $ctx->db->resultset('Users')->create(
        { username => 'bob@exa.ai'
        , fullname => "Bob"
        , emailaddress => 'bob@exa.ai'
        , password => "!"
        , type => "google"
        });

    my $res = currentUser('X-Auth-Request-Email' => 'bob@exa.ai');
    is($res->code, 200, "google-type user can log in via the header");
    is($ctx->db->resultset('Users')->find('bob@exa.ai')->type, "header-auth", "user is upgraded to the header-auth type");
};

subtest "accounts with other login types cannot be hijacked via the header" => sub {
    $ctx->db->resultset('Users')->create(
        { username => 'carol@exa.ai'
        , fullname => "Carol"
        , emailaddress => 'carol@exa.ai'
        , password => "!"
        , type => "hydra"
        });

    is(currentUser('X-Auth-Request-Email' => 'carol@exa.ai')->code, 403, "hydra-type account is not logged in");
};

done_testing;
