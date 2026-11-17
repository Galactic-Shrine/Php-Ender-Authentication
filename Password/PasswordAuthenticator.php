<?php declare(strict_types=1);
/*
 * This file is part of Ender\Authentication.
 *
 * Copyright (c) Galactic-Shrine <support@galactic-shrine.com> and Contributors
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 *
 */
namespace GalacticShrine\Ender\Authentication\Password;

use GalacticShrine\Ender\Authentication\User\UserProviderInterface;
use GalacticShrine\Ender\Security\Principal;

/** 
 * Does not expose whether an account exists; add login throttling before production use.
 * 
 * Ne permet pas de savoir si un compte existe; 
 * mettez en place une limitation du nombre de tentatives de connexion avant toute utilisation en production.
 */
final class PasswordAuthenticator {

    public function __construct(private readonly UserProviderInterface $Users, private readonly PasswordHasher $Hasher,) {
        
    }

    public function Authenticate(string $Username, string $Password): ?Principal {

        $Account = $this->Users->FindByUsername($Username);
        // Performing a verification for unknown usernames reduces obvious timing discrepancies.
        // Effectuer une vérification pour les noms d'utilisateur inconnus réduit les différences de temps évidentes.
        $Hash = $Account?->PasswordHash ?? self::DummyHash();
        $Valid = $this->Hasher->Verify($Password, $Hash);

        return $Account !== null && $Account->Enabled && $Valid ? $Account->ToPrincipal() : null;
    }

    private static function DummyHash(): string {
        
        // Valid bcrypt hash (cost 10), never used to authenticate a real user.
        // Hachage bcrypt valide (coût 10), jamais utilisé pour authentifier un utilisateur réel.
        return '$2y$10$uN8b19LoWJntbPziqr50teOKFxYXc7JBs2YfthkWlTnf0Ua6M6S1m';
    }
}
