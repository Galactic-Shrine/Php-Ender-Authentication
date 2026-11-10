<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\Password;

use GalacticShrine\Ender\Authentication\User\UserProviderInterface;
use GalacticShrine\Ender\Security\Principal;

/** Does not expose whether an account exists; add login throttling before production use. */
final class PasswordAuthenticator
{
    public function __construct(
        private readonly UserProviderInterface $Users,
        private readonly PasswordHasher $Hasher,
    ) {}

    public function Authenticate(string $Username, string $Password): ?Principal
    {
        $Account = $this->Users->FindByUsername($Username);
        // Performing a verification for unknown usernames reduces obvious timing discrepancies.
        $Hash = $Account?->PasswordHash ?? self::DummyHash();
        $Valid = $this->Hasher->Verify($Password, $Hash);
        return $Account !== null && $Account->Enabled && $Valid ? $Account->ToPrincipal() : null;
    }

    private static function DummyHash(): string
    {
        // Valid bcrypt hash (cost 10), never used to authenticate a real user.
        return '$2y$10$uN8b19LoWJntbPziqr50teOKFxYXc7JBs2YfthkWlTnf0Ua6M6S1m';
    }
}
