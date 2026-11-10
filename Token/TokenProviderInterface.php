<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\Token;

use GalacticShrine\Ender\Security\Principal;

interface TokenProviderInterface
{
    public function Authenticate(string $Token): ?Principal;
}
