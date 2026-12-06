<?php

declare(strict_types=1);

namespace Naf\Auth\Session;

use Naf\Auth\Identity\IdentityInterface;
use Naf\Auth\Remember\RememberableIdentity;

/** @internal Bind a switch to both accounts and their current credentials. */
final class ImpersonationRecord
{
    /** @return array<string, int|string|null> */
    public static function for(?string $provider, IdentityInterface $owner, IdentityInterface $target): array
    {
        return [
            'provider'      => $provider,
            'owner'         => $owner->getIdentifier(),
            'ownerVersion'  => $owner instanceof RememberableIdentity ? $owner->getSecurityVersion() : null,
            'target'        => $target->getIdentifier(),
            'targetVersion' => $target instanceof RememberableIdentity ? $target->getSecurityVersion() : null,
        ];
    }
}
