<?php

declare(strict_types=1);

namespace Tests\Unit;

use LogicException;
use Naf\Auth\Auth;
use Naf\Auth\Identity\Identity;
use Naf\Auth\Remember\RememberableIdentity;
use Naf\Auth\Remember\RememberLogin;
use Naf\Auth\Remember\RememberStore;
use PDO;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;
use Tests\Fixtures\MemoryStore;
use Tests\Fixtures\ProviderSpy;

#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class RememberLoginTest extends TestCase
{
    private const COOKIE = '__Host-test';
    private RememberLogin $remember;
    private Auth $auth;
    private PDO $pdo;
    private ProviderSpy $provider;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        $store     = new RememberStore($this->pdo);
        $store->install();
        $this->provider = new ProviderSpy($this->identity(3));
        $this->auth     = (new Auth(new MemoryStore()))->addProvider('directory', $this->provider);
        $this->auth->setIdentity($this->provider->identity, 'directory');
        $this->remember = new RememberLogin($this->auth, $store, self::COOKIE);
        $this->remember->issue();
        $this->auth->logout(); // Discard only the session, as after a browser restart.
    }

    public function testRotationAndReplay(): void
    {
        $first = $_COOKIE[self::COOKIE];
        self::assertSame($this->provider->identity, $this->remember->resume());
        self::assertSame('directory', $this->auth->providerName());
        self::assertNotSame($first, $_COOKIE[self::COOKIE]);

        $this->auth->logout();
        $_COOKIE[self::COOKIE] = $first;
        self::assertNull($this->remember->resume());
        self::assertArrayNotHasKey(self::COOKIE, $_COOKIE);
        self::assertSame(0, (int) $this->pdo->query('SELECT COUNT(*) FROM naf_remembered_sign_ins')->fetchColumn());
    }

    public function testChangedSecurityVersion(): void
    {
        $this->provider->identity = $this->identity(4);
        self::assertNull($this->remember->resume());
        self::assertNull($this->auth->id());
    }

    public function testDisabledAccount(): void
    {
        $this->provider->identity = null;
        self::assertNull($this->remember->resume());
    }

    public function testExpiredDevice(): void
    {
        $this->pdo->exec('UPDATE naf_remembered_sign_ins SET expires_at=0');
        self::assertNull($this->remember->resume());
    }

    public function testPreviewCannotIssueRememberedCredentials(): void
    {
        $this->auth->setIdentity(new Identity('owner'), 'directory');
        $this->expectException(LogicException::class);
        $this->auth->runAs('staff-42', static fn() => true, $this->remember->issue(...));
    }

    public function testLogoutRevokesDevice(): void
    {
        $cookie = $_COOKIE[self::COOKIE];
        $this->remember->forget();
        $_COOKIE[self::COOKIE] = $cookie;
        self::assertNull($this->remember->resume());
    }

    private function identity(int $version): RememberableIdentity
    {
        return new readonly class ($version) implements RememberableIdentity {
            public function __construct(private int $version)
            {
            }

            public function getIdentifier(): string
            {
                return 'staff-42';
            }

            public function getSecurityVersion(): int
            {
                return $this->version;
            }

            public function getRoles(): iterable
            {
                return [];
            }

            public function getPermissions(): iterable
            {
                return [];
            }
        };
    }
}
