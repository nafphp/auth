<?php

declare(strict_types=1);

namespace Naf\Auth\Remember;

use PDO;

final readonly class RememberStore
{
    public function __construct(private PDO $pdo)
    {
    }

    /** Called explicitly by the host's migration. */
    public function install(): void
    {
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS naf_remembered_sign_ins (
            selector CHAR(32) PRIMARY KEY, validator_hash CHAR(64) NOT NULL,
            provider VARCHAR(191) NOT NULL, identifier VARCHAR(191) NOT NULL,
            security_version BIGINT NOT NULL, expires_at BIGINT NOT NULL
        )');
    }

    public function remember(RememberToken $token, string $provider, RememberableIdentity $identity, int $expires): void
    {
        $this->pdo->prepare('INSERT INTO naf_remembered_sign_ins
            (selector,validator_hash,provider,identifier,security_version,expires_at) VALUES (?,?,?,?,?,?)')
            ->execute([$token->selector, $token->hash(), $provider, $identity->getIdentifier(), $identity->getSecurityVersion(), $expires]);
    }

    /** @return array{provider:string,identifier:string,validator_hash:string,security_version:int,expires_at:int}|null */
    public function find(string $selector): ?array
    {
        $query = $this->pdo->prepare('SELECT provider,identifier,validator_hash,security_version,expires_at FROM naf_remembered_sign_ins WHERE selector=?');
        $query->execute([$selector]);
        $row = $query->fetch(PDO::FETCH_ASSOC);
        if ($row === false) {
            return null;
        }

        return [
            'provider'         => $row['provider'], 'identifier' => $row['identifier'], 'validator_hash' => $row['validator_hash'],
            'security_version' => (int) $row['security_version'], 'expires_at' => (int) $row['expires_at'],
        ];
    }

    /** Exactly one request can spend the presented validator, even across workers. */
    public function rotate(RememberToken $previous, RememberToken $fresh): bool
    {
        $query = $this->pdo->prepare('UPDATE naf_remembered_sign_ins SET validator_hash=?
            WHERE selector=? AND validator_hash=? AND expires_at>?');
        $query->execute([$fresh->hash(), $previous->selector, $previous->hash(), time()]);

        return $query->rowCount() === 1;
    }

    public function forget(string $selector): void
    {
        $this->pdo->prepare('DELETE FROM naf_remembered_sign_ins WHERE selector=?')->execute([$selector]);
    }

    public function forgetAll(string $provider, string $identifier): void
    {
        $this->pdo->prepare('DELETE FROM naf_remembered_sign_ins WHERE provider=? AND identifier=?')->execute([$provider, $identifier]);
    }

    public function prune(): int
    {
        $query = $this->pdo->prepare('DELETE FROM naf_remembered_sign_ins WHERE expires_at<=?');
        $query->execute([time()]);

        return $query->rowCount();
    }
}
