<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\User;

/** Development/test provider, not a shared user database. */
final class InMemoryUserProvider implements UserProviderInterface
{
    /** @var array<string,UserAccount> */
    private array $Users = [];

    public function Set(UserAccount $User): void
    {
        $this->Users[$this->Key($User->Id->GetType(), $User->Id->ToStorageString())] = $User;
    }

    public function Remove(UserAccount $User): void
    {
        unset($this->Users[$this->Key($User->Id->GetType(), $User->Id->ToStorageString())]);
    }

    public function FindByUsername(string $Username): ?UserAccount
    {
        foreach ($this->Users as $User) {
            if ($User->Username === $Username) { return $User; }
        }
        return null;
    }

    public function FindById(string $Type, string $Id): ?UserAccount
    {
        return $this->Users[$this->Key($Type, $Id)] ?? null;
    }

    private function Key(string $Type, string $Id): string { return $Type . ':' . $Id; }
}
