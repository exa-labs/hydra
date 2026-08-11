# End-to-end test for trusted proxy header authentication: Hydra trusts
# identity headers injected by an authenticating reverse proxy (e.g.
# oauth2-proxy or Envoy Gateway's OIDC filter), auto-creating/logging in
# users per request instead of requiring an in-app login.
{
  system,
  nixpkgs,
  common,
}:

(import (nixpkgs + "/nixos/lib/testing-python.nix") { inherit system; }).makeTest {
  name = "hydra-header-auth";
  nodes.server = {
    imports = [ common.serverConfig ];
    services.hydra-dev.extraConfig = ''
      private = 1
      enable_header_auth = 1
      header_auth_email_header = X-Custom-Email
      header_auth_name_header = X-Custom-Name
      allowed_domains = exa.ai
    '';
  };
  testScript = ''
    server.wait_for_unit("hydra-init.service")
    server.wait_for_unit("hydra-server.service")
    server.wait_for_open_port(3000)

    def current_user(*headers):
        header_args = " ".join(f"-H '{h}'" for h in headers)
        return server.execute(
            "curl -s -o /tmp/out -w '%{http_code}' -H 'Accept: application/json' "
            + f"{header_args} http://localhost:3000/current-user"
        )[1].strip()

    # A valid header logs the user in and auto-creates the account.
    status = current_user("X-Custom-Email: alice@exa.ai", "X-Custom-Name: Alice Example")
    assert status == "200", f"valid header should be accepted, got {status}"
    out = server.succeed("cat /tmp/out")
    assert '"alice@exa.ai"' in out, f"unexpected /current-user response: {out}"
    server.succeed(
        "su -l hydra -c 'psql hydra -tAc \"select type from users where username = '\"'\"'alice@exa.ai'\"'\"'\"' | grep -qx header-auth"
    )

    # Without the header, the private Hydra requires a login.
    assert current_user() == "403", "expected 403 without header"

    # The default header names are not trusted when custom ones are configured.
    assert current_user("X-Auth-Request-Email: alice@exa.ai") == "403", \
        "default header should not be trusted with custom header configured"

    # Emails outside allowed_domains are rejected.
    assert current_user("X-Custom-Email: mallory@evil.example") == "403", \
        "disallowed domain should be rejected"

    # Existing accounts created via the old in-app Google login are
    # upgraded to the header-auth type and can log in via the header.
    server.succeed(
        "su -l hydra -c 'psql hydra -c \"insert into users (username, fullname, emailaddress, password, type) "
        + "values ('\"'\"'bob@exa.ai'\"'\"', '\"'\"'Bob'\"'\"', '\"'\"'bob@exa.ai'\"'\"', '\"'\"'!'\"'\"', '\"'\"'google'\"'\"')\"'"
    )
    assert current_user("X-Custom-Email: bob@exa.ai") == "200", \
        "google-type user should be upgraded and logged in"
    server.succeed(
        "su -l hydra -c 'psql hydra -tAc \"select type from users where username = '\"'\"'bob@exa.ai'\"'\"'\"' | grep -qx header-auth"
    )

    # Accounts with other login types (e.g. password accounts) must not
    # be hijackable via the header.
    server.succeed(
        "su -l hydra -c 'hydra-create-user carol@exa.ai --password foobarbaz --role admin'"
    )
    assert current_user("X-Custom-Email: carol@exa.ai") == "403", \
        "hydra-type account must not be logged in via header"
  '';
}
