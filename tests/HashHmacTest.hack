/** simple-web-token is MIT licensed, see /LICENSE. */
namespace HTL\SimpleWebToken\Tests;

use namespace HH\Lib\{PseudoRandom, Vec};
use namespace HTL\{SimpleWebToken, TestChain};
use function HTL\Expect\expect;
use function bin2hex, chr, hash_hmac;

<<TestChain\Discover>>
function hash_hmac_test(TestChain\Chain $chain)[]: TestChain\Chain {
  return $chain->group(__FUNCTION__)
    ->testWith2Params(
      'test_sha256_wrappers',
      () ==> vec[
        tuple(
          '',
          'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        ),
        tuple(
          'abc',
          'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
        ),
        tuple(
          "\x00\xff",
          '06eb7d6a69ee19e5fbdf749018d3d2abfa04bcbd1365db312eb86dc7169389b8',
        ),
      ],
      (string $data, string $expected) ==> {
        expect(bin2hex(SimpleWebToken\sha256_pure($data)))->toEqual($expected);
        expect(bin2hex(SimpleWebToken\sha256_native($data)))->toEqual($expected);
      },
    )
    ->testWith2Params(
      'test_hash_hmac',
      ()[defaults] ==> Vec\concat(
        // The empty cases
        vec[tuple('', ''), tuple('a', ''), tuple('', 'a')],
        // Every single byte key and single byte secret
        Vec\range(0, 1 << 15)
          |> Vec\map($$, $v ==> tuple(chr($v >> 8), chr($v & 0xff))),
        // Many keys and data sequences of random length and random contents
        Vec\range(0, 100000)
          |> Vec\map(
            $$,
            $_ ==> tuple(
              PseudoRandom\string(PseudoRandom\int(3, 10000)),
              PseudoRandom\string(PseudoRandom\int(3, 10000)),
            ),
          ),
      )
        |> Vec\map(
          $$,
          $t ==> tuple($t[0], SimpleWebToken\this_is_the_secret_key($t[1])),
        ),
      ($data, $secret_key)[defaults] ==> {
        expect(SimpleWebToken\hash_hmac(
          SimpleWebToken\sha256_native<>,
          $data,
          $secret_key,
        ))->toEqual(hash_hmac('sha256', $data, $secret_key, true));
      },
    );
}
