# sml-codec

[![CI](https://github.com/sjqtentacles/sml-codec/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-codec/actions/workflows/ci.yml)

Pure binary codecs and hashes for Standard ML: Base16, Base64, CRC-32,
SHA-1 and the SHA-2 family (SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224,
SHA-512/256).

`sml-codec` is the byte-twiddling foundation of the web stack -- the pieces
needed to compute a WebSocket accept key, sign a cookie (via `sml-crypto`),
checksum a gzip member, or encode binary data for transport. Everything is
pure Standard ML over the Basis library, with no dependencies.

Verified against the published RFC 4648, RFC 3174 and FIPS 180-4 / RFC 6234
test vectors on **MLton** and **Poly/ML**; the suite produces byte-for-byte
identical output across both.

## Modules

| Structure | Spec | Highlights |
| --- | --- | --- |
| `Base16` | RFC 4648 | lower/upper hex encode, case-insensitive decode, typed decode errors |
| `Base64` | RFC 4648, RFC 2045 | standard, URL-safe and MIME forms; lenient and strict decoders; typed decode errors |
| `Crc32`  | ISO 3309 | reflected poly `0xEDB88320`; one-shot, incremental, `combine` |
| `Sha1`   | RFC 3174 | 20-byte digest |
| `Sha224`, `Sha256` | RFC 6234 / FIPS 180-4 | 28- and 32-byte digests |
| `Sha384`, `Sha512` | RFC 6234 / FIPS 180-4 | 48- and 64-byte digests |
| `Sha512_224`, `Sha512_256` | FIPS 180-4 | SHA-512/224 and SHA-512/256: 28- and 32-byte digests |

Every hash matches the signature `HASH`: one-shot `digest`/`hexDigest`, and
incremental `init`/`update`/`final` over an immutable context.

## API

```sml
structure Base16 : sig
  datatype error =
      BadChar of int * char    (* offset, character outside the alphabet *)
    | BadLength of int         (* input length that cannot be an encoding *)
    | BadPadding of int        (* Base64: offset of a misplaced '=' *)
    | NonCanonical             (* Base64 strict: unused bits not zero *)
  datatype 'a result = Ok of 'a | Err of error
  val errorMessage : error -> string

  val encode : string -> string         (* lowercase hex *)
  val encodeUpper : string -> string    (* uppercase: the RFC 4648 form *)
  val decode : string -> string option  (* NONE on odd length / non-hex *)
  val decodeResult : string -> string result

  val encodeBytes : Word8Vector.vector -> string
  val decodeBytes : string -> Word8Vector.vector option
end

structure Base64 : sig
  datatype error = datatype Base16.error
  datatype result = datatype Base16.result
  val errorMessage : error -> string

  val encode : string -> string          (* standard, '=' padded *)
  val encodeUrl : string -> string       (* URL-safe, no padding *)
  val encodeUrlPadded : string -> string (* URL-safe, '=' padded *)
  val encodeMime : string -> string      (* 76-character lines, each ended CR LF *)

  val decode : string -> string option       (* lenient: either alphabet, padding optional *)
  val decodeStrict : string -> string option (* exactly the output of encode *)
  val decodeUrl : string -> string option    (* exactly the output of encodeUrl *)
  val decodeMime : string -> string option   (* skips CR, LF, space, tab; then strict *)

  val decodeResult : string -> string result
  val decodeStrictResult : string -> string result
  val decodeUrlResult : string -> string result

  val encodedLength : {padded : bool} -> int -> int
  val decodedLength : string -> int option

  val encodeBytes : Word8Vector.vector -> string
  val decodeBytes : string -> Word8Vector.vector option
end

structure Crc32 : sig
  val crc : string -> Word32.word
  val crcHex : string -> string          (* 8 lowercase hex digits *)
  val crcBytes : Word8Vector.vector -> Word32.word

  val init : Word32.word                               (* 0, the CRC of no bytes *)
  val update : Word32.word * string -> Word32.word     (* update (crc a, b) = crc (a ^ b) *)
  val finish : Word32.word -> Word32.word              (* identity *)
  val combine : Word32.word * Word32.word * int -> Word32.word
                                         (* combine (crc a, crc b, size b) = crc (a ^ b) *)
  val toBytesBE : Word32.word -> string  (* 4 bytes, most significant first *)
  val toBytesLE : Word32.word -> string
end

signature HASH = sig
  type ctx
  val init : ctx
  val update : ctx * string -> ctx
  val updateBytes : ctx * Word8VectorSlice.slice -> ctx
  val final : ctx -> string              (* raw digest; ctx stays usable *)

  val digest : string -> string          (* raw bytes *)
  val digestBytes : Word8Vector.vector -> Word8Vector.vector
  val hexDigest : string -> string       (* lowercase hex *)

  val blockSize : int                    (* 64, or 128 for the SHA-512 family *)
  val digestSize : int
end

structure Sha1       : HASH   (* 20-byte digest *)
structure Sha224     : HASH   (* 28 *)
structure Sha256     : HASH   (* 32 *)
structure Sha384     : HASH   (* 48 *)
structure Sha512     : HASH   (* 64; also lengthField : int -> string, used by the tests *)
structure Sha512_224 : HASH   (* 28 *)
structure Sha512_256 : HASH   (* 32 *)
```

`Base16.encode` is lowercase, the form digests are usually printed in; RFC 4648
Base16 is uppercase, which is `Base16.encodeUpper`. `decode` accepts both.

### Choosing a Base64 decoder

`decode` is lenient: it accepts either alphabet (even mixed), with or without
padding, and ignores the unused bits of the last character, so `"Zg=="`,
`"Zg"` and `"Zh"` all decode to `"f"`. Use `decodeStrict` or `decodeUrl`
wherever the text itself is compared, signed or used as a key: each accepts
exactly one spelling per payload. The `...Result` forms say what was wrong.

### Hashing in pieces

```sml
val c = Sha256.update (Sha256.init, header)
val whole = Sha256.final (Sha256.update (c, body))  (* = Sha256.digest (header ^ body) *)
val other = Sha256.final (Sha256.update (c, body')) (* c is a value: reuse it *)

functor Hmac (H : HASH) = struct (* ... written once for every hash ... *) end
```

### Example

```sml
val () = print (Base64.encode "foobar" ^ "\n")            (* Zm9vYmFy *)
val () = print (Sha256.hexDigest "abc" ^ "\n")
(* ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *)
val () = print (Crc32.crcHex "123456789" ^ "\n")          (* cbf43926 *)
```

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
encodes/decodes and hashes fixed inputs with each codec (RFC 4648 / 2045 /
3174 / 6234 / CRC-32 vectors):

```
$ make example
Base16 (RFC 4648):
  encode "foobar" = 666f6f626172
  decode roundtrip = "foobar"

Base64 (RFC 4648):
  encode    "foobar" = Zm9vYmFy
  encodeUrl "foobar" = Zm9vYmFy
  decode roundtrip   = "foobar"
  encodeMime "foobar" = Zm9vYmFy\r\n
  decode       "Zh" = Ok "f"
  decodeUrl    "Zh" = Err: non-zero unused bits in the last character
  decodeStrict "Zg" = Err: invalid input length 2

CRC-32 (ISO 3309):
  crcHex "123456789" = cbf43926
  in two pieces      = cbf43926
  combine            = cbf43926

Hashes of "abc":
  SHA-1   = a9993e364706816aba3e25717850c26c9cd0d89d
  SHA-224 = 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7
  SHA-256 = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
  SHA-384 = cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7
  SHA-512 = ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f
  SHA-512/224 = 4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa
  SHA-512/256 = 53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23

Incremental:
  SHA-256 of "a", "b", "c" = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

## Build & test

Requires [MLton](http://mlton.org/) and/or [Poly/ML](https://polyml.org/).

```sh
make test        # build + run the suite under MLton
make test-poly   # run the suite under Poly/ML
make all-tests   # both
make example     # build + run the demo
make clean
```

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-codec
smlpkg sync
```

Reference `lib/github.com/sjqtentacles/sml-codec/sml-codec.mlb` from your own
`.mlb` (MLton / MLKit), or feed `sources.mlb` to `tools/polybuild` (Poly/ML).

## Layout

```
sml.pkg                                       smlpkg manifest
Makefile                                      MLton + Poly/ML targets
.github/workflows/ci.yml                      CI: MLton + Poly/ML
lib/github.com/sjqtentacles/sml-codec/
  base16.sig/.sml  hex, and the decode error type
  base64.sig/.sml  base64 (standard, url-safe, MIME)
  crc32.sig/.sml   CRC-32
  hash.sig         signature HASH, shared by every hash
  hash-fn.sml      buffering and padding shared by every hash (internal)
  sha1.sig/.sml    SHA-1
  sha256.sig/.sml  SHA-256
  sha224.sml       SHA-224
  sha512.sig/.sml  SHA-512
  sha384.sml       SHA-384
  sha512t.sml      SHA-512/224, SHA-512/256
  sources.mlb      ordered source list
  sml-codec.mlb    public basis
test/
  harness.sml  shared assertion harness
  test.sml     RFC-vector suite (341 checks)
  entry.sml / main.sml
tools/polybuild  Poly/ML build wrapper
```

## Tests

341 deterministic checks:

- the RFC 4648 section 10 vectors for Base16 and Base64, in both directions;
- the RFC 3174 and FIPS 180-4 / RFC 6234 vectors (`""`, `"abc"`, the
  two-block message) for all seven hashes, and the one-million-`a` vector for
  SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512;
- digests at the padding boundaries (55, 56, 63, 64, 65 bytes, or 111, 112,
  127, 128, 129 for the SHA-512 family), the Base64 text of all 256 byte
  values, a MIME-wrapped sample and further CRC-32 values, each compared
  with the output of an independent implementation (Python `hashlib`,
  `base64`, `zlib`);
- incremental hashing against one-shot hashing at every split point of a
  200-byte message, and CRC-32 `update` and `combine` at every split point of
  a 300-byte one;
- the standard CRC-32 check value (`crc32("123456789") = 0xCBF43926`) and a
  bit-at-a-time reference CRC computed in the test;
- one rejection per error constructor per decoder, and round trips over
  pseudo-random inputs of every length from 0 to 300.

Run `make all-tests` to verify identical output under both compilers.

## License

MIT. See [LICENSE](LICENSE).
