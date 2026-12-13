<?php declare(strict_types=1);
/*
 * This file is part of Ender\Authentication.
 *
 * Copyright (c) Galactic-Shrine <support@galactic-shrine.com> and Contributors
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */
namespace GalacticShrine\Ender\Authentication\Token;

use GalacticShrine\Translation\Contracts\ExceptionMessages;
use Closure;
use GalacticShrine\Ender\Security\Principal;
use InvalidArgumentException;

/**
 * Development / single-process bearer-token store. Never persists token plaintext.
 * For multi-host deployment implement TokenProviderInterface over a shared store.
 * 
 * Magasin de jetons porteurs de développement / processus unique. Ne persiste jamais le texte brut du jeton.
 * Pour un déploiement multi-hôte, implémentez TokenProviderInterface sur un magasin partagé.
 */
final class ExpiringHashedTokenProvider implements TokenProviderInterface {

    /** @var array<string, array{principal: Principal, expires_at: int}> */
    private array $Tokens = [];

    /** @param ?Closure():int $Clock */
    public function __construct(private readonly string $Secret, private readonly ?Closure $Clock = null) {

        if (strlen($Secret) < 32) {

            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Token HMAC secret must contain at least 32 bytes.'),
                'ender.auth.token_key_invalid',
            );
        }
    }

    public function Issue(Principal $Principal, int $Lifetime = 3600): string {

        if ($Lifetime < 1) {
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Token lifetime must be positive.'),
                'ender.auth.token_lifetime_invalid',
            );
        }

        $Raw = bin2hex(random_bytes(32));
        $this->Tokens[$this->Digest($Raw)] = [
            'principal' => $Principal,
            'expires_at' => $this->Now() + $Lifetime,
        ];

        return $Raw;
    }

    public function Authenticate(string $Token): ?Principal {

        if (!preg_match('/\A[a-fA-F0-9]{64}\z/D', $Token)) {

            return null;
        }

        $Digest = $this->Digest($Token);
        $Stored = $this->Tokens[$Digest] ?? null;

        if ($Stored === null) {
            
            return null;
        }

        if ($Stored['expires_at'] <= $this->Now()) {

            unset($this->Tokens[$Digest]);

            return null;
        }

        return $Stored['principal'];
    }

    public function Revoke(string $Token): void {

        unset($this->Tokens[$this->Digest($Token)]);
    }

    private function Digest(string $Token): string {

        return hash_hmac('sha256', $Token, $this->Secret);
    }

    private function Now(): int {
        
        return $this->Clock === null ? time() : ($this->Clock)();
    }
}
