/** simple-web-token is MIT licensed, see /LICENSE. */
namespace HTL\SimpleWebToken;

/** Backwards-compatible alias for sha256_native. */
function sha256_pure(string $data)[]: string {
  return sha256_native($data);
}
