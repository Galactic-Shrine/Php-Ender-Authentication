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
namespace GalacticShrine\Ender\Authentication\User;

/** 
 * Development/test provider, not a shared user database. 
 * 
 * Fournisseur de développement/test, pas une base de données d'utilisateurs partagée.
 */
final class InMemoryUserProvider implements UserProviderInterface {

    /** @var array<string,UserAccount> */
    private array $Users = [];

    public function Set(UserAccount $User): void {

        $this->Users[$this->Key($User->Id->GetType(), $User->Id->ToStorageString())] = $User;
    }

    public function Remove(UserAccount $User): void {

        unset($this->Users[$this->Key($User->Id->GetType(), $User->Id->ToStorageString())]);
    }

    public function FindByUsername(string $Username): ?UserAccount {

        foreach ($this->Users as $User) {

            if ($User->Username === $Username) {

                return $User;
            }
        }

        return null;
    }

    public function FindById(string $Type, string $Id): ?UserAccount {

        return $this->Users[$this->Key($Type, $Id)] ?? null;
    }

    private function Key(string $Type, string $Id): string {

        return $Type . ':' . $Id;
    }
}
