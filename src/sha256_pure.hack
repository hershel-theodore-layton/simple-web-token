/** simple-web-token is MIT licensed, see /LICENSE. */
namespace HTL\SimpleWebToken;

/** @see `sha256_native` for the native implementation. */
function sha256_pure(string $data)[]: string {
  return _Private\sha256_pure($data);
}
