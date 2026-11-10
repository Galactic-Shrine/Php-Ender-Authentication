<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\User;

interface UserProviderInterface
{
    public function FindByUsername(string $Username): ?UserAccount;
    public function FindById(string $Type, string $Id): ?UserAccount;
}
