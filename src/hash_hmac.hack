/** simple-web-token is MIT licensed, see /LICENSE. */
namespace HTL\SimpleWebToken;

use namespace HH\Lib\Str;

/**
 * @see `this_is_the_secret_key` to tag your string as a secret key.
 */
newtype TSecretKey as string = string;

function this_is_the_secret_key(string $string)[]: TSecretKey {
  return $string;
}

/**
 * `\hash_hmac()`, but available from a pure context.
 *
 * `\hash_hmac()` has `[write_props]` contexts at the time of writing.
 * @see https://github.com/facebook/hhvm/commit/9ec4a4400535521c74ebc9db47dcdf7b9785a2bc
 *
 * Similar to `\hash_hmac()`, but it accepts a function for `$hash_func`.
 * Both `SimpleWebToken\sha256_native<>` and `SimpleWebToken\sha256_pure<>`
 * allow calls from a pure context.
 *
 * @param $hash_func must return the 32-byte raw binary SHA-256 digest.
 * @see `SimpleWebToken\sha256_pure<>`, `SimpleWebToken\sha256_native<>`
 */
function hash_hmac(
  (function(string)[_]: string) $hash_func,
  string $data,
  TSecretKey $key,
)[ctx $hash_func]: string {
  if (Str\length($key) > _Private\SIZE_OF_SHA_256_CHUNK) {
    $key = $hash_func($key);
  }

  if (Str\length($key) < _Private\SIZE_OF_SHA_256_CHUNK) {
    $key =
      $key.Str\repeat("\0", _Private\SIZE_OF_SHA_256_CHUNK - Str\length($key));
  }

  $inner_pad = Str\repeat("\x36", _Private\SIZE_OF_SHA_256_CHUNK);
  $outer_pad = Str\repeat("\x5c", _Private\SIZE_OF_SHA_256_CHUNK);

  return $hash_func(
    _Private\str_bitwise_xor($outer_pad, $key).
    $hash_func(_Private\str_bitwise_xor($inner_pad, $key).$data),
  );
}
