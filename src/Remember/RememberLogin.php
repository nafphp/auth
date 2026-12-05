<?php

declare(strict_types=1);

namespace Naf\Auth\Remember;

use InvalidArgumentException;
use LogicException;
use Naf\Auth\Auth;
use SensitiveParameter;

final readonly class RememberLogin
{
    public function __construct(
        private Auth $auth,
        private RememberStore $store,
        private string $cookieName = '__Host-naf_remember',
        private int $days = 90,
    ) {
        if ($days < 1 || !preg_match('/^[a-zA-Z0-9_-]+$/D', $cookieName)) {
            throw new InvalidArgumentException('A cookie name and a positive remember lifetime are required.');
        }
    }

    /** Call immediately after credential authentication, only when the user opts in. */
    public function issue(): void
    {
        if ($this->auth->isImpersonating()) {
            throw new LogicException('An impersonated identity cannot be remembered.');
        }

        $identity = $this->auth->user();
        $provider = $this->auth->providerName();
        if (!$identity instanceof RememberableIdentity || $provider === null) {
            throw new LogicException('Remembering requires a provider-backed, versioned identity.');
        }
        $this->forget();
        $token   = RememberToken::issue();
        $expires = time() + $this->days * 86400;
        $this->store->remember($token, $provider, $identity, $expires);
        $this->send($token->cookie(), $expires);
    }

    /** Restore only a guest. The provider reloads the account before a session is established. */
    public function resume(): ?RememberableIdentity
    {
        if ($this->auth->user() !== null || !isset($_COOKIE[$this->cookieName])) {
            return null;
        }
        $token = $this->read();
        $row   = $token === null ? null : $this->store->find($token->selector);
        if ($row === null || $token === null || $row['expires_at'] <= time()) {
            $this->forget();

            return null;
        }
        if (!$token->proves($row['validator_hash'])) {
            $this->store->forgetAll($row['provider'], $row['identifier']);
            $this->send('', 1);

            return null;
        }
        $identity = $this->auth->load($row['provider'], $row['identifier']);
        if (!$identity instanceof RememberableIdentity || $identity->getSecurityVersion() !== $row['security_version']) {
            $this->forget();

            return null;
        }
        $fresh = $token->rotated();
        if (!$this->store->rotate($token, $fresh)) {
            // A concurrent resume, logout, or expiry won the race.
            $this->forget();

            return null;
        }
        $this->auth->setIdentity($identity, $row['provider']);
        $this->send($fresh->cookie(), $row['expires_at']);

        return $identity;
    }

    /** Revoke the current device before logging out. */
    public function forget(): void
    {
        if (!isset($_COOKIE[$this->cookieName])) {
            return;
        }
        $token = $this->read();
        if ($token !== null) {
            $this->store->forget($token->selector);
        }
        $this->send('', 1);
    }

    private function read(): ?RememberToken
    {
        $value = $_COOKIE[$this->cookieName] ?? null;

        return is_string($value) ? RememberToken::parse($value) : null;
    }

    private function send(#[SensitiveParameter] string $value, int $expires): void
    {
        setcookie($this->cookieName, $value, [
            'expires' => $expires, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
        ]);
        if ($value === '') {
            unset($_COOKIE[$this->cookieName]);
        } else {
            $_COOKIE[$this->cookieName] = $value;
        }
    }
}
