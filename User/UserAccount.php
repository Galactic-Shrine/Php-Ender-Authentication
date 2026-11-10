<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\User;

use GalacticShrine\Ender\Contracts\Identity\IdentifierInterface;
use GalacticShrine\Ender\Security\Principal;
use InvalidArgumentException;

final readonly class UserAccount
{
    /** @param list<string> $Roles */
    public function __construct(
        public IdentifierInterface $Id,
        public string $Username,
        public string $PasswordHash,
        public array $Roles = [],
        public bool $Enabled = true,
    ) {
        if ($Username === '') { throw new InvalidArgumentException('Username is required.'); }
        new Principal($Id, $Roles);
    }

    public function ToPrincipal(): Principal { return new Principal($this->Id, $this->Roles); }
}
