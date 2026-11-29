<?php

declare(strict_types=1);

namespace Naf\Auth\Remember;

use Naf\Auth\Identity\IdentityInterface;

interface RememberableIdentity extends IdentityInterface
{
    /** Increment when a password, sign-in address or account status changes. */
    public function getSecurityVersion(): int;
}
