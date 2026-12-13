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
use GalacticShrine\Ender\Security\Principal;
use InvalidArgumentException;

/** 
 * Development-only provider; stores digests, not plaintext bearer tokens.
 * 
 * Fournisseur uniquement pour le développement; stocke les empreintes, pas les jetons porteurs en texte clair.
 */
final class InMemoryTokenProvider implements TokenProviderInterface {

    /** @var array<string,Principal> */
    private array $Tokens = [];

    public function Add(string $Token, Principal $Principal): void {

        if (strlen($Token) < 32) {

            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Bearer tokens must be at least 32 bytes.'),
                'ender.auth.token_invalid',
            );
        }

        $this->Tokens[hash('sha256', $Token)] = $Principal;
    }

    public function Revoke(string $Token): void {

        unset($this->Tokens[hash('sha256', $Token)]);
    }

    public function Authenticate(string $Token): ?Principal {
        
        return $this->Tokens[hash('sha256', $Token)] ?? null;
    }
}
