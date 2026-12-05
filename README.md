<div align="center">

![NAF](assets/naf-logo-small-square.png)

[![NAF Auth Plugin](https://github.com/nafphp/auth/actions/workflows/php.yml/badge.svg)](https://github.com/nafphp/auth/actions/workflows/php.yml)

</div>

[← Back to NAF](https://github.com/nafphp/framework)

---

# naf/auth

> **Log people in, and check what they may do — with your own user model.**

```php
auth()->authenticate(new PasswordCredentials($username, $password));   // sign in
auth()->user();                                                   // your own User object
auth()->can('posts.edit');                                        // bool, guests included
auth()->requireRole('admin');                                     // or a 403 leaves the controller
```

> 🧩 Part of the official NAF plugin collection.
> Install it when you need logins, and nothing else.

## Documentation

**[Authentication and permissions →](https://nafphp.github.io/docs/auth/)**

Everything about this package — what it does, how it is configured and what it needs — lives
in the [NAF documentation](https://nafphp.github.io/docs/). Not sure which packages you need?
[Start here](https://nafphp.github.io/docs/choosing-packages/).

## Install

```bash
composer require naf/auth
```

## Remember a browser

For an optional persistent login over HTTPS, implement `RememberableIdentity`.
Increment its security version when credentials or account status change. Install
`RememberStore` in a host migration and pass it and your auth service to
`RememberLogin`. Call `issue()` after a successful opt-in login, `resume()` for a
guest on a safe request and `forget()` before logout. Initialize any host session
checks from the returned identity. Schedule `RememberStore::prune()` for expired
tokens. The default cookie lifetime is 90 days. Use a distinct cookie name for
each application sharing a host.

## Preview another account

`Auth::runAs($identifier, $authorize, $work)` loads a target
through the signed-in provider. The authorization callback receives the original
identity and the target and must explicitly return true. Inside the work callback,
`user()`, roles, permissions and resource policies use the target. Use
`authenticatedUser()` for attribution. The original login survives exceptions.
Nested previews and remembered credentials for a preview are rejected.

For a preview across requests, use the optional session integration.

```php
use Naf\Auth\Session\SessionImpersonation;
use function Naf\Auth\auth;
use function Naf\Session\session;

$preview = new SessionImpersonation(
    auth(),
    session(),
    static fn ($owner, $target) => auth()->hasRole('admin'),
);
```

Adapt the example policy to your identity model. Wrap every protected request in
`$preview->run($dispatch)`, including authorization and rendering. Call
`$preview->start($identifier)` and `$preview->stop()` from CSRF-protected POST
handlers and redirect. A switch clears the NAF form token. Provider, identity,
authorization and available security versions are checked on each request.
Revocation rejects that request. The default session store clears previews on
login and logout. Custom stores must call `stop()` when the login changes.

The host controls what a preview may do. Show the effective identity and an exit
action, log the original actor and target, and block writes on the server for a
read-only preview. All tabs sharing the session share the preview.

## License

MIT. Part of [NAF](https://github.com/nafphp/framework).
