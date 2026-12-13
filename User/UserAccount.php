<?php declare(strict_types=1);
/*
 * This file is part of Ender\Authentication.
 *
 * Copyright (c) Galactic-Shrine <support@galactic-shrine.com> and Contributors
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */
namespace GalacticShrine\Ender\Authentication\User;

use GalacticShrine\Translation\Contracts\ExceptionMessages;
use GalacticShrine\Ender\Contracts\Identity\IdentifierInterface;
use GalacticShrine\Ender\Security\Principal;
use InvalidArgumentException;

final readonly class UserAccount {

    /** @param list<string> $Roles */
    public function __construct(public IdentifierInterface $Id, public string $Username, public string $PasswordHash, 
    public array $Roles = [], public bool $Enabled = true,) {

        if ($Username === '') {

            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Username is required.'),
                'ender.auth.username_required',
            );
        }

        new Principal($Id, $Roles);
    }

    public function ToPrincipal(): Principal {
        
        return new Principal($this->Id, $this->Roles);
    }
}
