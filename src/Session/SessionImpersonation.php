<?php

declare(strict_types=1);

namespace Naf\Auth\Session;

use Closure;
use Naf\Auth\Auth;
use Naf\Auth\Exceptions\ForbiddenException;
use Naf\Auth\Identity\IdentityInterface;
use Naf\Auth\Remember\RememberableIdentity;
use Naf\Session\Core\Session;

/** Optional browser persistence for Auth::runAs(). The original login stays in its own store. */
final readonly class SessionImpersonation
{
    public const KEY = '_naf_auth_impersonation';

    /** @param Closure(IdentityInterface, IdentityInterface): bool $authorize */
    public function __construct(
        private Auth $auth,
        private Session $session,
        private Closure $authorize,
    ) {
    }

    public function start(string $identifier): void
    {
        $this->session->start();
        if ($this->session->get(self::KEY) !== null) {
            throw new ForbiddenException();
        }

        $this->auth->runAs($identifier, $this->authorize, function (): void {
            $owner  = $this->auth->authenticatedUser();
            $target = $this->auth->user();
            if (!$owner || !$target) {
                throw new ForbiddenException();
            }

            $this->session->forget('_csrf');
            $this->session->set(self::KEY, $this->record($owner, $target));
        });
    }

    public function stop(): void
    {
        $this->session->start();
        $this->session->forget(self::KEY);
        $this->session->forget('_csrf');
    }

    /**
     * Wrap dispatch on every request. If access lapses, reject this request so
     * a pending action can never silently run with the original login's rights.
     *
     * @template T
     * @param callable(): T $work
     * @return T
     */
    public function run(callable $work): mixed
    {
        $this->session->start();
        if ($this->auth->isImpersonating()) {
            throw new ForbiddenException();
        }
        $record = $this->session->get(self::KEY);
        if ($record === null) {
            return $work();
        }
        if (!is_array($record) || !is_string($record['target'] ?? null)) {
            $this->stop();

            throw new ForbiddenException();
        }

        $entered = false;

        try {
            return $this->auth->runAs(
                $record['target'],
                fn(IdentityInterface $owner, IdentityInterface $target): bool
                    => $record === $this->record($owner, $target) && ($this->authorize)($owner, $target) === true,
                static function () use (&$entered, $work): mixed {
                    $entered = true;

                    return $work();
                },
            );
        } finally {
            if (!$entered) {
                $this->stop();
            }
        }
    }

    /** @return array<string, int|string|null> */
    private function record(IdentityInterface $owner, IdentityInterface $target): array
    {
        return [
            'provider'      => $this->auth->providerName(),
            'owner'         => $owner->getIdentifier(),
            'ownerVersion'  => $owner instanceof RememberableIdentity ? $owner->getSecurityVersion() : null,
            'target'        => $target->getIdentifier(),
            'targetVersion' => $target instanceof RememberableIdentity ? $target->getSecurityVersion() : null,
        ];
    }
}
