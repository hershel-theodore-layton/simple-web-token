/** simple-web-token is MIT licensed, see /LICENSE. */
namespace HTL\SimpleWebToken;

use function hash;

function sha256_native(string $data)[]: string {
  return hash('sha256', $data, true) as string;
}
