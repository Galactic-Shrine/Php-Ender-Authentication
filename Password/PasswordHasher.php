<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\Password;

use InvalidArgumentException;
use RuntimeException;

/** Uses PHP's native password API. Never store plaintext passwords. */
final class PasswordHasher
{
    public function Hash(string $Password): string
    {
        if ($Password === '') { throw new InvalidArgumentException('Password cannot be empty.'); }
        $Algorithm = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
        if ($Algorithm === PASSWORD_BCRYPT && strlen($Password) > 72) {
            throw new InvalidArgumentException('Bcrypt passwords must not exceed 72 bytes.');
        }
        $Hash = password_hash($Password, $Algorithm);
        if ($Hash === false) { throw new RuntimeException('Unable to hash password.'); }
        return $Hash;
    }

    public function Verify(string $Password, string $Hash): bool
    {
        if ($Hash === '') { return false; }
        // PHP bcrypt truncates at 72 bytes; refuse longer input to avoid prefix-only matches.
        if (password_get_info($Hash)['algo'] === PASSWORD_BCRYPT && strlen($Password) > 72) {
            return false;
        }
        return password_verify($Password, $Hash);
    }

    public function NeedsRehash(string $Hash): bool
    {
        return password_needs_rehash($Hash, defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT);
    }
}
