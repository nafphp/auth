<?php

declare(strict_types=1);

namespace Tests\Unit;

use LogicException;
use Naf\Auth\Auth;
use Naf\Auth\Credentials\PasswordCredentials;
use Naf\Auth\Exceptions\ForbiddenException;
use Naf\Auth\Identity\Identity;
use Naf\Auth\Provider\ProviderInterface;
use Naf\Auth\Session\SessionImpersonation;
use Naf\Auth\Session\SessionStateStore;
use Naf\Form\Support\Csrf;
use Naf\Session\Core\Session;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use stdClass;
use Tests\Fixtures\ProviderSpy;

use function Naf\app;

/** What actually happens to a real PHP session when somebody signs in or out. */
#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class SessionStateStoreTest extends TestCase
{
    private Session $session;
    private SessionStateStore $store;

    protected function setUp(): void
    {
        $path = dirname(__DIR__, 2) . '/.test-sessions';

        if (!is_dir($path)) {
            mkdir($path, 0700, true);
        }

        session_save_path($path);
        $this->session = new Session();
        $this->session->start();
        app()->container()->set(Session::class, $this->session);
        $this->store = new SessionStateStore($this->session);
    }

    protected function tearDown(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    private function accounts(): Auth
    {
        $accounts = [
            'owner' => new Identity('owner', ['admin'], ['manage']),
            '42'    => new Identity('42', ['reader'], ['read']),
        ];
        $provider = $this->createStub(ProviderInterface::class);
        $provider->method('find')->willReturnCallback(static fn(string $id) => $accounts[$id] ?? null);

        return (new Auth($this->store))->addProvider('db', $provider);
    }

    public function testSessionSwitchChangesTheEffectiveIdentityUntilStopped(): void
    {
        $this->store = new SessionStateStore($this->session, resetKeys: ['_csrf', 'login_version']);
        $allow       = static fn($owner, $target) => $owner->getIdentifier() === 'owner' && $target->getIdentifier() === '42';
        $auth        = $this->accounts()->allowImpersonation($allow);
        $this->store->write('db', 'owner');
        $this->session->set('login_version', 7);
        $this->session->set('_csrf', 'before');
        $auth->impersonate(42);
        self::assertNull($this->session->get('_csrf'));
        self::assertSame('owner', $this->store->read()['identifier']);
        self::assertSame('42', $auth->id());

        $auth = $this->accounts()->allowImpersonation($allow);
        self::assertTrue($auth->isImpersonating());
        self::assertSame('owner', $auth->authenticatedUser()->getIdentifier());
        self::assertSame(7, $this->session->get('login_version'));
        self::assertTrue($auth->hasRole('reader'));
        self::assertTrue($auth->can('read'));
        self::assertFalse($auth->can('manage'));
        $auth->policy(stdClass::class, static fn($user) => $user->getIdentifier() === '42');
        self::assertTrue($auth->allows('edit', new stdClass()));
        $auth->reset();
        self::assertSame('42', $auth->id());
        $this->session->set('_csrf', 'during');
        $auth->stopImpersonating();
        self::assertSame(7, $this->session->get('login_version'));
        self::assertNull($this->session->get('_csrf'));
        self::assertFalse($auth->isImpersonating());
        self::assertTrue($auth->can('manage'));
        self::assertSame('owner', $this->accounts()->id());
    }

    public function testSessionSwitchRequiresOptInAndCannotNestOrReplaceTheLogin(): void
    {
        $this->store->write('db', 'owner');
        $allow = static fn() => true;
        $auth  = $this->accounts()->allowImpersonation($allow);
        foreach ([
            fn() => $this->accounts()->impersonate(42),
            fn() => $this->accounts()->allowImpersonation(static fn() => false)->impersonate(42),
            fn() => $auth->impersonate('owner'),
            fn() => $auth->impersonate('missing'),
        ] as $attempt) {
            try {
                $attempt();
                self::fail('Unauthorized switch succeeded.');
            } catch (ForbiddenException) {
                self::assertNull($this->session->get(SessionImpersonation::KEY));
            }
        }
        $auth->impersonate(42);

        try {
            $auth->impersonate(42);
            self::fail('Nested switch succeeded.');
        } catch (ForbiddenException) {
            self::assertSame('42', $auth->id());
        }
        $next = $this->accounts()->allowImpersonation($allow);

        try {
            $next->setIdentity(new Identity('other'), 'db');
            self::fail('Replaced the original login.');
        } catch (LogicException) {
            self::assertSame('42', $next->id());
        }
        $next->logout();
        self::assertNull($this->session->get(SessionImpersonation::KEY));
        self::assertNull($this->accounts()->id());
    }

    public function testRevocationCannotExposeOwnerRightsEvenToErrorHandlers(): void
    {
        $this->store->write('db', 'owner');
        foreach ([true, false] as $configured) {
            $this->accounts()->allowImpersonation(static fn() => true)->impersonate('42');
            $this->session->set('_csrf', 'during');
            $next = $this->accounts();
            if ($configured) {
                $next->allowImpersonation(static fn() => false);
            }

            try {
                $next->user();
                self::fail('Revocation must interrupt dispatch.');
            } catch (ForbiddenException) {
                self::assertNull($next->user());
                self::assertFalse($next->can('manage'));
                self::assertNull($this->session->get('_csrf'));
                self::assertSame('owner', $this->accounts()->id());
            }
        }
    }

    public function testLegacyPreviewCannotBecomeAWritableSessionOnUpgrade(): void
    {
        $this->store->write('db', 'owner');
        $allow = static fn() => true;
        (new SessionImpersonation($this->accounts(), $this->session, $allow))->start('42');
        $this->expectException(ForbiddenException::class);
        $this->accounts()->allowImpersonation($allow)->id();
    }

    public function testPreviewUsesTargetPermissionsAndRestoresTheLoginEvenAfterAnException(): void
    {
        $owner  = new Identity('owner', ['admin'], ['manage']);
        $target = new Identity('target', ['reader'], ['read']);
        $auth   = (new Auth($this->store))->addProvider('db', new ProviderSpy($target));
        $auth->setIdentity($owner, 'db');
        $auth->policy(stdClass::class, static fn($user) => $user === $target);
        $preview = new SessionImpersonation($auth, $this->session, static fn($user) => $user === $owner);
        $this->session->set('_csrf', 'old');
        $preview->start('target');
        self::assertNull($this->session->get('_csrf'));
        self::assertSame('owner', $this->store->read()['identifier']);

        try {
            $preview->run(static function () use ($auth, $owner): void {
                self::assertTrue($auth->isImpersonating());
                self::assertSame($owner, $auth->authenticatedUser());
                self::assertSame('target', $auth->id());
                self::assertTrue($auth->hasRole('reader'));
                self::assertTrue($auth->can('read'));
                self::assertFalse($auth->can('manage'));
                self::assertTrue($auth->allows('read', new stdClass()));

                throw new RuntimeException('controller failed');
            });
        } catch (RuntimeException $error) {
            self::assertSame('controller failed', $error->getMessage());
        }
        self::assertSame($owner, $auth->user());
        self::assertSame('target', $preview->run($auth->id(...)));
        $this->session->set('_csrf', 'preview');
        $preview->stop();
        self::assertNull($this->session->get('_csrf'));
        self::assertSame('owner', $preview->run($auth->id(...)));
    }

    public function testRevocationRejectsTheRequestAndLogoutClearsThePreview(): void
    {
        $provider = new ProviderSpy(new Identity('target'));
        $auth     = (new Auth($this->store))->addProvider('db', $provider);
        $auth->setIdentity(new Identity('owner'), 'db');
        $allowed = true;
        $preview = new SessionImpersonation($auth, $this->session, static function () use (&$allowed) {
            return $allowed;
        });
        $preview->start('target');
        $allowed = false;

        try {
            $preview->run(static fn() => self::fail('Must never fall back to the owner.'));
            self::fail('Expected revoked access.');
        } catch (ForbiddenException) {
            self::assertNull($this->session->get(SessionImpersonation::KEY));
        }
        $allowed = true;
        $preview->start('target');
        $preview->run($auth->logout(...));
        self::assertNull($auth->user());
        self::assertNull($this->session->get(SessionImpersonation::KEY));
    }

    public function testMissingTargetClearsThePreviewWithoutRunningAsTheOwner(): void
    {
        $provider = new ProviderSpy(new Identity('target'));
        $auth     = (new Auth($this->store))->addProvider('db', $provider);
        $auth->setIdentity(new Identity('owner'), 'db');
        $preview = new SessionImpersonation($auth, $this->session, static fn() => true);
        $preview->start('target');
        $provider->identity = null;

        try {
            $preview->run(static fn() => self::fail('Missing target must abort dispatch.'));
            self::fail('Expected denial.');
        } catch (ForbiddenException) {
            self::assertNull($this->session->get(SessionImpersonation::KEY));
            self::assertSame('owner', $auth->id());
        }
    }

    public function testResetCannotRestoreOwnerPrivilegesInsidePreview(): void
    {
        $auth = (new Auth($this->store))->addProvider('db', new ProviderSpy(new Identity('target')));
        $auth->setIdentity(new Identity('owner'), 'db');
        $auth->runAs('target', static fn() => true, static function () use ($auth): void {
            try {
                $auth->reset();
                self::fail('Reset must wait until dispatch ends.');
            } catch (LogicException) {
                self::assertSame('target', $auth->id());
            }
        });
        self::assertSame('owner', $auth->id());
    }

    public function testCannotNestOrStartWithoutAuthorization(): void
    {
        $auth = (new Auth($this->store))->addProvider('db', new ProviderSpy(new Identity('target')));
        $auth->setIdentity(new Identity('owner'), 'db');
        $deny = new SessionImpersonation($auth, $this->session, static fn() => false);

        try {
            $deny->start('target');
            self::fail('Expected denial.');
        } catch (ForbiddenException) {
            self::assertNull($this->session->get(SessionImpersonation::KEY));
        }
        $preview = new SessionImpersonation($auth, $this->session, static fn() => true);
        $preview->start('target');
        $this->expectException(ForbiddenException::class);
        $preview->run(static fn() => $preview->start('target'));
    }

    public function testALoginRotatesTheSessionIdAndStoresTwoValues(): void
    {
        $this->session->regenerate(0);
        $before = session_id();

        $auth = new Auth($this->store);
        $auth->addProvider('ldap', new ProviderSpy(new Identity('42', ['admin'], ['secret.permission'])));

        self::assertTrue($auth->authenticate(new PasswordCredentials('alice', 'valid')));
        self::assertNotSame($before, session_id(), 'A login must never keep the guest session ID.');
        self::assertSame(['provider' => 'ldap', 'identifier' => '42'], $_SESSION['auth']);
        self::assertStringNotContainsString('secret.permission', session_encode());
        self::assertStringNotContainsString('valid', session_encode());
    }

    public function testTheNextRequestReloadsTheAccountRatherThanTrustingTheSession(): void
    {
        $this->store->write('ldap', '42');
        $id = session_id();
        session_write_close();
        $_SESSION = [];
        session_id($id);
        $this->session->start();

        $ldap     = new ProviderSpy(new Identity('42', [], ['fresh.permission']));
        $database = new ProviderSpy(new Identity('42', [], ['wrong.permission']));

        $auth = new Auth(new SessionStateStore($this->session));
        $auth->addProvider('database', $database);
        $auth->addProvider('ldap', $ldap);

        self::assertTrue($auth->can('fresh.permission'));
        self::assertSame(1, $ldap->lookups);
        self::assertSame(0, $database->lookups, 'Identical identifiers must not cross sources.');
        self::assertSame($id, session_id(), 'Restoring is not a login and rotates nothing.');
    }

    public function testLogoutRotatesAndLeavesTheRestOfTheSessionAlone(): void
    {
        $this->store->write('ldap', '42');
        $this->session->set('cart', ['item']);
        $id = session_id();

        (new Auth($this->store))->logout();

        self::assertNull($this->store->read());
        self::assertNotSame($id, session_id());
        self::assertSame(['item'], $this->session->get('cart'));
    }

    public function testAMalformedRecordIsThrownAway(): void
    {
        $records = [
            'bad',
            ['provider' => 'ldap'],
            ['provider' => [], 'identifier' => '42'],
            ['provider' => 'ldap', 'identifier' => new stdClass()],
            ['provider' => '', 'identifier' => '42'],
            ['provider' => 'ldap', 'identifier' => ''],
        ];

        foreach ($records as $record) {
            $this->session->set('auth', $record);

            self::assertNull($this->store->read());
            self::assertNull($this->session->get('auth'));
        }
    }

    public function testLoginAdoptingAnIdentityAndLogoutInvalidatePreviouslyIssuedCsrfTokens(): void
    {
        $csrf = new Csrf();
        $auth = new Auth($this->store);
        $auth->addProvider('ldap', new ProviderSpy(new Identity('42')));
        $this->session->set('cart', ['item']);

        $guestToken = $csrf->token();
        self::assertTrue($auth->authenticate(new PasswordCredentials('alice', 'valid')));
        self::assertFalse($csrf->validate($guestToken));
        $loginToken = $csrf->token();
        self::assertNotSame($guestToken, $loginToken);
        self::assertTrue($csrf->validate($loginToken));

        $auth->setIdentity(new Identity('43'), 'ldap');
        self::assertFalse($csrf->validate($loginToken));
        $identityToken = $csrf->token();
        self::assertTrue($csrf->validate($identityToken));

        $auth->logout();
        self::assertFalse($csrf->validate($identityToken));
        self::assertTrue($csrf->validate($csrf->token()));
        self::assertSame(['item'], $this->session->get('cart'));
    }

    public function testConfiguredTrustSecretsAreClearedAtBothBoundaries(): void
    {
        $store = new SessionStateStore($this->session, resetKeys: ['_csrf', 'step_up']);
        $this->session->set('step_up', 'guest-secret');
        $store->write('ldap', '42');
        self::assertNull($this->session->get('step_up'));

        $this->session->set('step_up', 'authenticated-secret');
        $store->clear();
        self::assertNull($this->session->get('step_up'));
    }

    public function testASessionIdThatRefusesToRotateAbortsTheLogin(): void
    {
        $this->session->set('auth', ['provider' => 'old', 'identifier' => 'old-user']);
        $stubborn = new class extends Session {
            public function regenerate(int $intervalSeconds = 300): void
            {
            }
        };

        $auth = new Auth(new SessionStateStore($stubborn));
        $auth->addProvider('ldap', new ProviderSpy(new Identity('42')));

        try {
            $auth->authenticate(new PasswordCredentials('alice', 'valid'));
            self::fail('A session ID that will not rotate must abort the login.');
        } catch (RuntimeException $exception) {
            self::assertStringContainsString('rotate', $exception->getMessage());
        }

        self::assertFalse($auth->check());
        self::assertNull($stubborn->get('auth'), 'Neither the new nor the old login may survive.');
    }
}
