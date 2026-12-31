(* Tests for sml-codec: RFC 4648 (base16/base64), RFC 2045 (MIME base64),
   RFC 3174 (sha1), RFC 6234 / FIPS 180-4 (the SHA-2 family), and standard
   CRC-32 vectors. *)

(* The checks every hash gets. Expected digests of the fixed messages come
   from FIPS 180-4 / RFC 6234 ("", "abc", the two-block message) and, for the
   padding-boundary lengths, from an independent implementation (Python
   hashlib) run over the same `pat` bytes. *)
functor HashChecks (structure H : HASH) =
struct
  open Harness

  fun pat n = CharVector.tabulate (n, fn i => Char.chr ((i * 7 + 3) mod 251))
  fun upto (lo, hi) p = lo > hi orelse (p lo andalso upto (lo + 1, hi) p)

  (* feed s in pieces of k bytes *)
  fun chunked k s =
    let
      val n = String.size s
      fun go (i, c) =
        if i >= n then c
        else
          let val m = Int.min (k, n - i)
          in go (i + m, H.update (c, String.substring (s, i, m))) end
    in
      H.final (go (0, H.init))
    end

  fun run {name, blockSize, digestSize, empty, abc, twoBlock, twoBlockHex,
           boundaries} =
    let
      val () = section (name ^ " (HASH interface)")
      val () = checkInt "blockSize" (blockSize, H.blockSize)
      val () = checkInt "digestSize" (digestSize, H.digestSize)
      val () = checkString "empty" (empty, H.hexDigest "")
      val () = checkString "abc" (abc, H.hexDigest "abc")
      val () = checkString "two-block" (twoBlockHex, H.hexDigest twoBlock)
      val () =
        List.app
          (fn (n, hex) =>
             checkString ("padding boundary, " ^ Int.toString n ^ " bytes")
               (hex, H.hexDigest (pat n)))
          boundaries
      val () = checkBool "raw digest is the bytes of hexDigest, lengths 0-300"
                 (true, upto (0, 300) (fn n =>
                    let val d = H.digest (pat n)
                    in String.size d = digestSize
                       andalso Base16.encode d = H.hexDigest (pat n) end))
      val () = checkString "final init" (empty, Base16.encode (H.final H.init))
      val () = checkString "empty updates change nothing"
                 (abc, Base16.encode
                         (H.final (H.update (H.update (H.update (H.init, ""), "abc"), ""))))
      val m200 = pat 200
      val d200 = H.digest m200
      val () = checkBool "incremental = one-shot at every split of 200 bytes"
                 (true, upto (0, 200) (fn k =>
                    H.final (H.update (H.update (H.init, String.substring (m200, 0, k)),
                                       String.extract (m200, k, NONE))) = d200))
      val m1000 = pat 1000
      val d1000 = H.digest m1000
      val () = checkBool "fed in pieces of 1 to 300 bytes"
                 (true, List.all (fn k => chunked k m1000 = d1000)
                          [1, 2, 3, 7, 55, 56, 63, 64, 65, 111, 112, 127, 128,
                           129, 191, 192, 193, 255, 256, 257, 300])
      (* a context is a value: finishing or extending it leaves it usable *)
      val c = H.update (H.init, String.substring (m200, 0, 150))
      val viaX = H.final (H.update (c, "x"))
      val mid = H.final c
      val viaRest = H.final (H.update (c, String.extract (m200, 150, NONE)))
      val () = checkBool "a context can be forked and finished twice"
                 (true, viaX = H.digest (String.substring (m200, 0, 150) ^ "x")
                        andalso mid = H.digest (String.substring (m200, 0, 150))
                        andalso H.final c = mid
                        andalso viaRest = d200)
      val v = Byte.stringToBytes m200
      val () = checkBool "digestBytes"
                 (true, Byte.bytesToString (H.digestBytes v) = d200
                        andalso Word8Vector.length (H.digestBytes (Byte.stringToBytes "")) = digestSize)
      val () = checkBool "updateBytes over slices"
                 (true, upto (0, 200) (fn k =>
                    H.final (H.updateBytes
                               (H.updateBytes (H.init, Word8VectorSlice.slice (v, 0, SOME k)),
                                Word8VectorSlice.slice (v, k, NONE))) = d200)
                        andalso H.final (H.updateBytes
                                  (H.init, Word8VectorSlice.slice (v, 20, SOME 100)))
                                = H.digest (String.substring (m200, 20, 100)))
    in
      ()
    end
end

structure Sha1Checks = HashChecks (structure H = Sha1)
structure Sha224Checks = HashChecks (structure H = Sha224)
structure Sha256Checks = HashChecks (structure H = Sha256)
structure Sha384Checks = HashChecks (structure H = Sha384)
structure Sha512Checks = HashChecks (structure H = Sha512)
structure Sha512_224Checks = HashChecks (structure H = Sha512_224)
structure Sha512_256Checks = HashChecks (structure H = Sha512_256)

structure CodecTests =
struct
  open Harness

  fun run () =
    let
      val () = section "Base16"
      val () = checkString "encode foobar" ("666f6f626172", Base16.encode "foobar")
      val () = checkString "encode empty" ("", Base16.encode "")
      val () = checkString "encodeUpper" ("48656C6C6F", Base16.encodeUpper "Hello")
      val () = checkBool "decode roundtrip"
                 (true, Base16.decode (Base16.encode "any bytes!") = SOME "any bytes!")
      val () = checkBool "decode odd length is NONE" (true, Base16.decode "abc" = NONE)
      val () = checkBool "decode non-hex is NONE" (true, Base16.decode "zz" = NONE)
      val () = checkBool "decode case-insensitive"
                 (true, Base16.decode "48656C6C6F" = SOME "Hello")

      (* RFC 4648 section 10 test vectors. *)
      val () = section "Base64 (RFC 4648 vectors)"
      val () = checkString "''" ("", Base64.encode "")
      val () = checkString "f" ("Zg==", Base64.encode "f")
      val () = checkString "fo" ("Zm8=", Base64.encode "fo")
      val () = checkString "foo" ("Zm9v", Base64.encode "foo")
      val () = checkString "foob" ("Zm9vYg==", Base64.encode "foob")
      val () = checkString "fooba" ("Zm9vYmE=", Base64.encode "fooba")
      val () = checkString "foobar" ("Zm9vYmFy", Base64.encode "foobar")

      val () = section "Base64 decode"
      val () = checkBool "decode Zg==" (true, Base64.decode "Zg==" = SOME "f")
      val () = checkBool "decode Zm8=" (true, Base64.decode "Zm8=" = SOME "fo")
      val () = checkBool "decode foobar" (true, Base64.decode "Zm9vYmFy" = SOME "foobar")
      val () = checkBool "decode without padding"
                 (true, Base64.decode "Zg" = SOME "f")
      val () = checkBool "decode empty" (true, Base64.decode "" = SOME "")
      val () = checkBool "decode stray char NONE" (true, Base64.decode "!!!!" = NONE)
      val () = checkBool "encode/decode roundtrip"
                 (true, Base64.decode (Base64.encode "The quick brown fox") = SOME "The quick brown fox")

      val () = section "Base64 misplaced padding"
      fun rejects s = checkBool ("decode " ^ s ^ " is NONE") (true, Base64.decode s = NONE)
      val () = List.app rejects
                 [ "Zg==Zg==", "Zm8=Zm8=", "Z=g", "Z=g=", "=Zg=", "Zg="
                 , "Zm8==", "Zm9v=", "Zm9v==", "Zm9v====", "Zg======"
                 , "Z===", "=", "==", "====" ]
      val () = checkBool "decode padded last group after a full one"
                 (true, Base64.decode "Zm9vYg==" = SOME "foob"
                        andalso Base64.decode "Zm9vYmE=" = SOME "fooba")
      val () = checkBool "decode unpadded last group"
                 (true, Base64.decode "Zm9vYg" = SOME "foob"
                        andalso Base64.decode "Zm9vYmE" = SOME "fooba")
      val () = checkBool "decode padded URL-safe"
                 (true, Base64.decode "-_8=" = SOME (String.implode [Char.chr 0xfb, Char.chr 0xff]))

      val () = section "Base64 URL-safe"
      (* 0xfb 0xff -> standard "+/8=" ; url-safe "-_8" *)
      val () = checkString "url-safe alphabet"
                 ("-_8", Base64.encodeUrl (String.implode [Char.chr 0xfb, Char.chr 0xff]))
      val () = checkBool "url-safe decodes"
                 (true, Base64.decode "-_8" = SOME (String.implode [Char.chr 0xfb, Char.chr 0xff]))

      (* RFC 3174 / FIPS 180 SHA-1 vectors. *)
      val () = section "SHA-1 (RFC 3174 vectors)"
      val () = checkString "empty"
                 ("da39a3ee5e6b4b0d3255bfef95601890afd80709", Sha1.hexDigest "")
      val () = checkString "abc"
                 ("a9993e364706816aba3e25717850c26c9cd0d89d", Sha1.hexDigest "abc")
      val () = checkString "two-block"
                 ("84983e441c3bd26ebaae4aa1f95129e5e54670f1",
                  Sha1.hexDigest "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
      val () = checkString "million a's"
                 ("34aa973cd4c4daa4f61eeb2bdbad27316534016f",
                  Sha1.hexDigest (String.implode (List.tabulate (1000000, fn _ => #"a"))))
      val () = checkInt "digest length is 20" (20, String.size (Sha1.digest "abc"))

      (* RFC 6234 / FIPS 180 SHA-256 vectors. *)
      val () = section "SHA-256 (RFC 6234 vectors)"
      val () = checkString "empty"
                 ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                  Sha256.hexDigest "")
      val () = checkString "abc"
                 ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                  Sha256.hexDigest "abc")
      val () = checkString "two-block"
                 ("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                  Sha256.hexDigest "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
      val () = checkInt "digest length is 32" (32, String.size (Sha256.digest "abc"))

      (* FIPS 180-4 SHA-512 vectors. *)
      val () = section "SHA-512 (FIPS 180-4 vectors)"
      val () = checkString "empty"
                 ("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                  \47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
                  Sha512.hexDigest "")
      val () = checkString "abc"
                 ("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                  \2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                  Sha512.hexDigest "abc")
      val () = checkString "two-block"
                 ("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
                  \501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
                  Sha512.hexDigest
                    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                    \ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")
      val () = checkString "million a's"
                 ("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb\
                  \de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
                  Sha512.hexDigest (String.implode (List.tabulate (1000000, fn _ => #"a"))))
      val () = checkInt "digest length is 64" (64, String.size (Sha512.digest "abc"))
      (* 2^28 bytes is the first length whose bit count exceeds a 32-bit int *)
      fun lenHex n = Base16.encode (Sha512.lengthField n)
      val () = checkString "length field of 3 bytes" ("0000000000000018", lenHex 3)
      val () = checkString "length field of 0 bytes" ("0000000000000000", lenHex 0)
      val () = checkString "length field below 2^28 bytes"
                 ("000000007ffffff8", lenHex 268435455)
      val () = checkString "length field of 2^28 bytes"
                 ("0000000080000000", lenHex 268435456 handle Overflow => "Overflow")
      val () = checkString "length field of 2^30 - 1 bytes"
                 ("00000001fffffff8", lenHex 1073741823 handle Overflow => "Overflow")

      (* CRC-32 vectors. crc32("") = 0; crc32("123456789") = 0xCBF43926. *)
      val () = section "CRC-32"
      val () = checkBool "empty is 0" (true, Crc32.crc "" = 0w0)
      val () = checkString "check value hex" ("cbf43926", Crc32.crcHex "123456789")
      val () = checkString "'The quick brown fox jumps over the lazy dog'"
                 ("414fa339", Crc32.crcHex "The quick brown fox jumps over the lazy dog")

      (* ------------------------------------------------------------------
         Helpers for the checks below. `pat` is a fixed byte pattern, `lcg` a
         fixed pseudo-random one (numerical recipes constants, top byte of
         each state), so every run sees the same inputs. *)
      fun pat n = CharVector.tabulate (n, fn i => Char.chr ((i * 7 + 3) mod 251))
      val allBytes = CharVector.tabulate (256, Char.chr)
      fun lcg (seed : Word32.word, n : int) =
        let
          fun go (0, _, acc) = String.implode (List.rev acc)
            | go (k, x, acc) =
                let val x' = Word32.+ (Word32.* (x, 0w1664525), 0w1013904223)
                in go (k - 1, x', Char.chr (Word32.toInt (Word32.>> (x', 0w24))) :: acc) end
        in
          go (n, seed, [])
        end
      fun rnd n = lcg (Word32.fromInt (n + 1), n)
      fun upto (lo, hi) p = lo > hi orelse (p lo andalso upto (lo + 1, hi) p)
      val fbff = String.implode [Char.chr 0xfb, Char.chr 0xff]
      val rfc = [ ("", "", ""), ("f", "66", "Zg=="), ("fo", "666F", "Zm8=")
                , ("foo", "666F6F", "Zm9v"), ("foob", "666F6F62", "Zm9vYg==")
                , ("fooba", "666F6F6261", "Zm9vYmE=")
                , ("foobar", "666F6F626172", "Zm9vYmFy") ]
      (* every string of up to 4 characters over a small alphabet that mixes
         valid, padding, URL-only, standard-only and invalid characters *)
      val small =
        let
          val cs = String.explode "Zg8h=-/!"
          fun ext ss = List.concat (List.map (fn s => List.map (fn c => s ^ String.str c) cs) ss)
          val l1 = ext [""] val l2 = ext l1 val l3 = ext l2 val l4 = ext l3
        in
          "" :: l1 @ l2 @ l3 @ l4
        end

      (* RFC 4648 section 10: BASE16("foobar") = "666F6F626172", uppercase. *)
      val () = section "Base16 (RFC 4648 section 10 vectors)"
      val () = List.app
                 (fn (plain, hex, _) =>
                    ( checkString ("encodeUpper \"" ^ plain ^ "\"") (hex, Base16.encodeUpper plain)
                    ; checkString ("encode \"" ^ plain ^ "\" is the lowercase form")
                        (String.map Char.toLower hex, Base16.encode plain)
                    ; checkBool ("decode " ^ hex) (true, Base16.decode hex = SOME plain) ))
                 rfc

      val () = section "Base16 edge cases"
      val () = checkBool "decode empty" (true, Base16.decode "" = SOME "")
      val () = checkBool "bad second nibble is NONE" (true, Base16.decode "0g" = NONE)
      val () = checkBool "bad first nibble is NONE" (true, Base16.decode "g0" = NONE)
      val () = checkBool "characters next to the hex ranges are NONE"
                 (true, List.all (fn s => Base16.decode s = NONE)
                          ["0/", "0:", "0@", "0G", "0`", "0 ", " 0", "0x00", "00\n"])
      val () = checkBool "mixed case" (true, Base16.decode "dEaDbEeF" = Base16.decode "deadbeef"
                                             andalso Base16.decode "dEaDbEeF" = Base16.decode "DEADBEEF"
                                             andalso Base16.decode "dEaDbEeF"
                                                     = SOME (String.implode (List.map Char.chr [0xde, 0xad, 0xbe, 0xef])))
      (* independent reference: the Basis integer formatter *)
      val () = checkString "all 256 byte values match Int.fmt"
                 (String.concat (List.tabulate (256, fn b =>
                    StringCvt.padLeft #"0" 2 (Int.fmt StringCvt.HEX b))),
                  Base16.encodeUpper allBytes)
      val () = checkBool "all 256 byte values round-trip"
                 (true, Base16.decode (Base16.encode allBytes) = SOME allBytes
                        andalso Base16.decode (Base16.encodeUpper allBytes) = SOME allBytes)
      val () = checkBool "round trip, pseudo-random bytes of lengths 0-300"
                 (true, upto (0, 300) (fn n =>
                    let val s = rnd n
                    in String.size (Base16.encode s) = 2 * n
                       andalso Base16.decode (Base16.encode s) = SOME s
                       andalso Base16.decode (Base16.encodeUpper s) = SOME s end))

      val () = section "Base16 decodeResult"
      val () = checkBool "Ok" (true, Base16.decodeResult "666f6F" = Base16.Ok "foo"
                                     andalso Base16.decodeResult "" = Base16.Ok "")
      val () = checkBool "BadChar carries offset and character"
                 (true, Base16.decodeResult "0g" = Base16.Err (Base16.BadChar (1, #"g"))
                        andalso Base16.decodeResult "zz" = Base16.Err (Base16.BadChar (0, #"z"))
                        andalso Base16.decodeResult "00ff 0" = Base16.Err (Base16.BadChar (4, #" ")))
      val () = checkBool "BadLength carries the input length"
                 (true, Base16.decodeResult "abc" = Base16.Err (Base16.BadLength 3)
                        andalso Base16.decodeResult "0" = Base16.Err (Base16.BadLength 1))
      val () = checkBool "a bad character is reported before an odd length"
                 (true, Base16.decodeResult "abz" = Base16.Err (Base16.BadChar (2, #"z")))
      val () = checkBool "decode is decodeResult without the reason"
                 (true, List.all (fn s =>
                          (case Base16.decodeResult s of
                               Base16.Ok b => Base16.decode s = SOME b
                             | Base16.Err _ => Base16.decode s = NONE))
                          ["", "0", "00", "0g", "g0", "abc", "ABCD", "abcde", "zz"])
      val () = checkString "errorMessage BadChar"
                 ("invalid character #\"g\" at offset 1", Base16.errorMessage (Base16.BadChar (1, #"g")))
      val () = checkString "errorMessage BadChar escapes control characters"
                 ("invalid character #\"\\n\" at offset 4", Base16.errorMessage (Base16.BadChar (4, #"\n")))
      val () = checkString "errorMessage BadLength"
                 ("invalid input length 3", Base16.errorMessage (Base16.BadLength 3))
      val () = checkString "errorMessage BadPadding"
                 ("misplaced padding at offset 2", Base16.errorMessage (Base16.BadPadding 2))
      val () = checkString "errorMessage NonCanonical"
                 ("non-zero unused bits in the last character", Base16.errorMessage Base16.NonCanonical)

      val () = section "Base16 byte vectors"
      val () = checkString "encodeBytes" ("666f6f", Base16.encodeBytes (Byte.stringToBytes "foo"))
      val () = checkBool "decodeBytes"
                 (true, Option.map Byte.bytesToString (Base16.decodeBytes "666F6f") = SOME "foo"
                        andalso Base16.decodeBytes "6" = NONE
                        andalso Base16.decodeBytes "6x" = NONE
                        andalso Option.map Word8Vector.length (Base16.decodeBytes "") = SOME 0)

      val () = section "Base64 decoding the RFC 4648 section 10 vectors"
      val () = List.app
                 (fn (plain, _, b64) =>
                    ( checkBool ("decode " ^ b64) (true, Base64.decode b64 = SOME plain)
                    ; checkBool ("decodeStrict " ^ b64) (true, Base64.decodeStrict b64 = SOME plain) ))
                 rfc
      val () = checkBool "decode rejects Z, Zm9vZ and a trailing newline"
                 (true, List.all (fn s => Base64.decode s = NONE) ["Z", "Zm9vZ", "Zm9v\n"])

      val () = section "Base64 all byte values"
      (* expected text from an independent implementation (Python base64) *)
      val std256 =
          "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1\
           \Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWpr\
           \bG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6Ch\
           \oqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX\
           \2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7/P3+/w=="
      val url256 = String.map (fn #"+" => #"-" | #"/" => #"_" | c => c) std256
      val url256np = String.substring (url256, 0, String.size url256 - 2)
      val () = checkString "encode 0x00..0xff" (std256, Base64.encode allBytes)
      val () = checkString "encodeUrl 0x00..0xff" (url256np, Base64.encodeUrl allBytes)
      val () = checkString "encodeUrlPadded 0x00..0xff" (url256, Base64.encodeUrlPadded allBytes)
      val () = checkBool "0x00..0xff round-trips through every decoder"
                 (true, Base64.decode std256 = SOME allBytes
                        andalso Base64.decodeStrict std256 = SOME allBytes
                        andalso Base64.decode url256np = SOME allBytes
                        andalso Base64.decodeUrl url256np = SOME allBytes
                        andalso Base64.decode url256 = SOME allBytes)
      val stdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
      val urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
      val () = checkBool "all 64 characters of each alphabet, in order"
                 (true, (case Base64.decodeStrict stdAlphabet of
                             SOME b => String.size b = 48
                                       andalso Base64.encode b = stdAlphabet
                                       andalso Base64.encodeUrl b = urlAlphabet
                                       andalso Base64.decodeUrl urlAlphabet = SOME b
                           | NONE => false))

      val () = section "Base64 decodeStrict"
      val () = checkBool "accepts exactly what encode produces (lengths 0-300)"
                 (true, upto (0, 300) (fn n =>
                    let val s = rnd n in Base64.decodeStrict (Base64.encode s) = SOME s end))
      val () = checkBool "rejects missing padding"
                 (true, List.all (fn s => Base64.decodeStrict s = NONE) ["Zg", "Zm8", "Zm9vYg", "Zg="])
      val () = checkBool "rejects the URL-safe alphabet"
                 (true, Base64.decodeStrict "-_8=" = NONE andalso Base64.decodeStrict "+/8=" = SOME fbff)
      val () = checkBool "rejects non-zero unused bits"
                 (true, List.all (fn s => Base64.decodeStrict s = NONE) ["Zh==", "Zm9=", "Zg/=", "//=="]
                        andalso Base64.decode "Zh==" = SOME "f")
      val () = checkBool "rejects whitespace and misplaced padding"
                 (true, List.all (fn s => Base64.decodeStrict s = NONE)
                          ["Zm9v\n", " Zm9v", "Zg==Zg==", "Zm9v====", "Z===", "=", "====", "Z=g="])
      val () = checkBool "over every short string: SOME b exactly when the input is encode b"
                 (true, List.all
                          (fn s =>
                             case (Base64.decodeStrict s, Base64.decode s) of
                                 (SOME b, d) => Base64.encode b = s andalso d = SOME b
                               | (NONE, SOME b) => Base64.encode b <> s
                               | (NONE, NONE) => true)
                          small)

      val () = section "Base64 decodeUrl"
      val () = checkBool "accepts exactly what encodeUrl produces (lengths 0-300)"
                 (true, upto (0, 300) (fn n =>
                    let val s = rnd n in Base64.decodeUrl (Base64.encodeUrl s) = SOME s end))
      val () = checkBool "RFC 4648 vectors without padding"
                 (true, List.all (fn (plain, b64) => Base64.decodeUrl b64 = SOME plain)
                          [("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"),
                           ("foob", "Zm9vYg"), ("fooba", "Zm9vYmE"), ("foobar", "Zm9vYmFy")])
      val () = checkBool "rejects padding"
                 (true, List.all (fn s => Base64.decodeUrl s = NONE) ["Zg==", "Zm8=", "-_8=", "="])
      val () = checkBool "rejects the standard alphabet"
                 (true, Base64.decodeUrl "+/8" = NONE andalso Base64.decodeUrl "-_8" = SOME fbff
                        andalso Base64.decodeUrl "+_8" = NONE andalso Base64.decode "+_8" = SOME fbff)
      val () = checkBool "rejects non-zero unused bits, bad lengths and whitespace"
                 (true, List.all (fn s => Base64.decodeUrl s = NONE) ["Zh", "Zm9", "Z", "Zm9vZ", "Zm9v\n", "Zm 9v"])
      val () = checkBool "over every short string: SOME b exactly when the input is encodeUrl b"
                 (true, List.all
                          (fn s =>
                             case (Base64.decodeUrl s, Base64.decode s) of
                                 (SOME b, d) => Base64.encodeUrl b = s andalso d = SOME b
                               | (NONE, SOME b) => Base64.encodeUrl b <> s
                               | (NONE, NONE) => true)
                          small)

      val () = section "Base64 decode errors"
      fun err name (expected, actual : string Base64.result) =
        checkBool name (true, actual = Base64.Err expected)
      val () = checkBool "Ok" (true, Base64.decodeResult "Zm9v" = Base64.Ok "foo"
                                     andalso Base64.decodeStrictResult "Zg==" = Base64.Ok "f"
                                     andalso Base64.decodeUrlResult "Zg" = Base64.Ok "f"
                                     andalso Base64.decodeResult "" = Base64.Ok ""
                                     andalso Base64.decodeStrictResult "" = Base64.Ok ""
                                     andalso Base64.decodeUrlResult "" = Base64.Ok "")
      val () = err "decodeResult BadChar" (Base64.BadChar (0, #"!"), Base64.decodeResult "!!!!")
      val () = err "decodeResult BadChar at the end" (Base64.BadChar (4, #"\n"), Base64.decodeResult "Zm9v\n")
      val () = err "decodeResult BadLength" (Base64.BadLength 5, Base64.decodeResult "Zm9vZ")
      val () = err "decodeResult BadPadding, '=' inside" (Base64.BadPadding 1, Base64.decodeResult "Z=g")
      val () = err "decodeResult BadPadding, two encodings joined" (Base64.BadPadding 2, Base64.decodeResult "Zg==Zg==")
      val () = err "decodeResult BadPadding, group not completed" (Base64.BadPadding 2, Base64.decodeResult "Zg=")
      val () = err "decodeResult BadPadding, surplus" (Base64.BadPadding 2, Base64.decodeResult "Zg======")
      val () = err "decodeResult BadPadding, nothing but padding" (Base64.BadPadding 0, Base64.decodeResult "==")
      val () = checkBool "decodeResult never reports NonCanonical"
                 (true, Base64.decodeResult "Zh==" = Base64.Ok "f"
                        andalso List.all (fn s => Base64.decodeResult s <> Base64.Err Base64.NonCanonical) small)
      val () = err "decodeStrictResult BadChar, URL-safe character" (Base64.BadChar (0, #"-"), Base64.decodeStrictResult "-_8=")
      val () = err "decodeStrictResult BadChar, newline" (Base64.BadChar (4, #"\n"), Base64.decodeStrictResult "Zm9v\n")
      val () = err "decodeStrictResult BadLength, padding missing" (Base64.BadLength 2, Base64.decodeStrictResult "Zg")
      val () = err "decodeStrictResult BadLength, padding short" (Base64.BadLength 3, Base64.decodeStrictResult "Zg=")
      val () = err "decodeStrictResult BadPadding, '=' inside" (Base64.BadPadding 2, Base64.decodeStrictResult "Zg==Zg==")
      val () = err "decodeStrictResult BadPadding, surplus" (Base64.BadPadding 4, Base64.decodeStrictResult "Zm9v====")
      val () = err "decodeStrictResult BadPadding, three" (Base64.BadPadding 1, Base64.decodeStrictResult "Z===")
      val () = err "decodeStrictResult NonCanonical, 4 spare bits" (Base64.NonCanonical, Base64.decodeStrictResult "Zh==")
      val () = err "decodeStrictResult NonCanonical, 2 spare bits" (Base64.NonCanonical, Base64.decodeStrictResult "Zm9=")
      val () = err "decodeUrlResult BadChar, standard character" (Base64.BadChar (0, #"+"), Base64.decodeUrlResult "+/8")
      val () = err "decodeUrlResult BadChar, space" (Base64.BadChar (2, #" "), Base64.decodeUrlResult "Zm 9v")
      val () = err "decodeUrlResult BadLength" (Base64.BadLength 1, Base64.decodeUrlResult "Z")
      val () = err "decodeUrlResult BadPadding, trailing" (Base64.BadPadding 2, Base64.decodeUrlResult "Zg==")
      val () = err "decodeUrlResult BadPadding, inside" (Base64.BadPadding 1, Base64.decodeUrlResult "Z=g")
      val () = err "decodeUrlResult NonCanonical" (Base64.NonCanonical, Base64.decodeUrlResult "Zh")
      val () = checkBool "the option decoders are the result decoders without the reason"
                 (true, List.all
                          (fn s =>
                             let fun same (r, opt) =
                                   case r of Base64.Ok b => opt = SOME b | Base64.Err _ => opt = NONE
                             in same (Base64.decodeResult s, Base64.decode s)
                                andalso same (Base64.decodeStrictResult s, Base64.decodeStrict s)
                                andalso same (Base64.decodeUrlResult s, Base64.decodeUrl s) end)
                          small)
      val () = checkBool "Base16 and Base64 share the error type"
                 (true, Base64.errorMessage (Base16.BadChar (0, #"!")) = Base16.errorMessage (Base64.BadChar (0, #"!"))
                        andalso Base64.errorMessage Base64.NonCanonical
                                = "non-zero unused bits in the last character")

      val () = section "Base64 MIME (RFC 2045)"
      val () = checkString "encodeMime empty" ("", Base64.encodeMime "")
      val () = checkString "encodeMime one short line" ("Zm9vYmFy\r\n", Base64.encodeMime "foobar")
      (* expected text from Python's base64.encodebytes, with CR LF line ends *)
      val () = checkString "encodeMime 120 bytes"
                 ("AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vH4BAsSGSAnLjU8Q0pRWF9mbXR7gomQ\r\n\
           \l56lrLO6wcjP1t3k6/L5BQwTGiEoLzY9REtSWWBnbnV8g4qRmJ+mrbS7wsnQ197l7PP6Bg0UGyIp\r\n\
           \MDc+RUxT\r\n",
                  Base64.encodeMime (pat 120))
      val () = checkInt "57 bytes fill one 76-character line exactly"
                 (78, String.size (Base64.encodeMime (pat 57)))
      val () = checkBool "58 bytes start a second line"
                 (true, Base64.encodeMime (pat 58)
                        = String.substring (Base64.encode (pat 58), 0, 76) ^ "\r\n"
                          ^ String.extract (Base64.encode (pat 58), 76, NONE) ^ "\r\n")
      fun crlfLines s =   (* the lines of s if each ends in CR LF, else NONE *)
        let
          fun go (i, start, acc) =
            if i >= String.size s
            then (if start = i then SOME (List.rev acc) else NONE)
            else if String.sub (s, i) = #"\n"
            then (if i > start andalso String.sub (s, i - 1) = #"\r"
                  then go (i + 1, i + 1, String.substring (s, start, i - 1 - start) :: acc)
                  else NONE)
            else go (i + 1, start, acc)
        in go (0, 0, []) end
      val () = checkBool "lines are 76 characters, the last 1-76, and join to encode (lengths 0-300)"
                 (true, upto (0, 300) (fn n =>
                    let val s = rnd n
                    in case crlfLines (Base64.encodeMime s) of
                           NONE => false
                         | SOME ls =>
                             String.concat ls = Base64.encode s
                             andalso List.all (fn l => String.size l >= 1 andalso String.size l <= 76) ls
                             andalso (List.null ls
                                      orelse List.all (fn l => String.size l = 76)
                                               (List.take (ls, List.length ls - 1)))
                    end))
      val () = checkBool "decodeMime inverts encodeMime (lengths 0-300)"
                 (true, upto (0, 300) (fn n =>
                    let val s = rnd n in Base64.decodeMime (Base64.encodeMime s) = SOME s end))
      val () = checkBool "decodeMime skips CR, LF, space and tab"
                 (true, Base64.decodeMime "Zm9v\n" = SOME "foo"
                        andalso Base64.decodeMime " Zm9v\r\n\tYmFy \r\n" = SOME "foobar"
                        andalso Base64.decodeMime "Z g\n=\r=" = SOME "f"
                        andalso Base64.decodeMime "\r\n \t" = SOME ""
                        andalso Base64.decodeMime "" = SOME "")
      val () = checkBool "decodeMime is otherwise strict"
                 (true, List.all (fn s => Base64.decodeMime s = NONE)
                          ["Zm9v!", "Zg\r\n", "Zh==\r\n", "-_8=\r\n", "Zg==Zg==\r\n"])
      (* \ddd is decimal in SML: 11 is vertical tab, 12 form feed, 0 NUL *)
      val () = checkBool "decodeMime skips no other control character"
                 (true, List.all (fn s => Base64.decodeMime s = NONE)
                          ["Zm9v\011", "Zm9v\012", "\000Zm9v", "Zm9v\127"]
                        andalso Base64.decodeMime "Zm9v\009\010\013\032" = SOME "foo")

      val () = section "Base64 encodeUrlPadded, lengths, byte vectors"
      val () = checkString "encodeUrlPadded" ("-_8=", Base64.encodeUrlPadded fbff)
      val () = checkBool "encodeUrlPadded is encode in the other alphabet (lengths 0-300)"
                 (true, upto (0, 300) (fn n =>
                    let val s = rnd n
                    in Base64.encodeUrlPadded s
                       = String.map (fn #"+" => #"-" | #"/" => #"_" | c => c) (Base64.encode s)
                       andalso Base64.decode (Base64.encodeUrlPadded s) = SOME s end))
      val () = checkIntList "encodedLength padded, 0-7 bytes"
                 ([0, 4, 4, 4, 8, 8, 8, 12], List.tabulate (8, Base64.encodedLength {padded = true}))
      val () = checkIntList "encodedLength unpadded, 0-7 bytes"
                 ([0, 2, 3, 4, 6, 7, 8, 10], List.tabulate (8, Base64.encodedLength {padded = false}))
      val () = checkBool "encodedLength matches the encoders (lengths 0-300)"
                 (true, upto (0, 300) (fn n =>
                    let val s = rnd n
                    in Base64.encodedLength {padded = true} n = String.size (Base64.encode s)
                       andalso Base64.encodedLength {padded = true} n = String.size (Base64.encodeUrlPadded s)
                       andalso Base64.encodedLength {padded = false} n = String.size (Base64.encodeUrl s) end))
      val () = checkInt "encodedLength of 300,000,000 bytes" (400000000, Base64.encodedLength {padded = true} 300000000)
      val () = checkBool "encodedLength of a negative length raises Domain"
                 (true, (ignore (Base64.encodedLength {padded = true} ~1); false) handle Domain => true)
      val () = checkRaises "encodedLength unpadded of a negative length raises"
                 (fn () => Base64.encodedLength {padded = false} ~3)
      val () = checkBool "decodedLength"
                 (true, List.all (fn (s, n) => Base64.decodedLength s = n)
                          [("", SOME 0), ("Zg==", SOME 1), ("Zg", SOME 1), ("Zm8=", SOME 2),
                           ("Zm8", SOME 2), ("Zm9v", SOME 3), ("Zm9vYg==", SOME 4),
                           ("Z", NONE), ("Zm9vZ", NONE), ("Zg=", NONE), ("Zm9v====", NONE),
                           ("Z===", NONE), ("=", NONE)])
      val () = checkBool "decodedLength does not look at the characters"
                 (true, Base64.decodedLength "!!!!" = SOME 3 andalso Base64.decode "!!!!" = NONE)
      val () = checkBool "decodedLength is NONE for a '=' before the trailing run"
                 (true, List.all (fn s => Base64.decodedLength s = NONE)
                          ["Zg==Zg==", "Z=g", "Z=g=", "=Zg=", "Zm8=Zm8=", "=Zm9", "Zm=9"])
      val () = checkBool "decodedLength is NONE exactly for BadPadding and BadLength inputs"
                 (true, List.all
                          (fn s =>
                             let
                               (* decodeResult names a bad character first, so
                                  replace those to see the shape underneath *)
                               val shape = String.map (fn #"!" => #"A" | c => c) s
                             in
                               case Base64.decodeResult shape of
                                   Base64.Ok b => Base64.decodedLength s = SOME (String.size b)
                                 | Base64.Err (Base64.BadPadding _) => Base64.decodedLength s = NONE
                                 | Base64.Err (Base64.BadLength _) => Base64.decodedLength s = NONE
                                 | Base64.Err _ => false
                             end)
                          small)
      val () = checkBool "decodedLength agrees with decode (every short string, lengths 0-300)"
                 (true, List.all (fn s => case Base64.decode s of
                                              SOME b => Base64.decodedLength s = SOME (String.size b)
                                            | NONE => true) small
                        andalso upto (0, 300) (fn n =>
                                  Base64.decodedLength (Base64.encode (rnd n)) = SOME n
                                  andalso Base64.decodedLength (Base64.encodeUrl (rnd n)) = SOME n))
      val () = checkString "encodeBytes" ("Zm9vYg==", Base64.encodeBytes (Byte.stringToBytes "foob"))
      val () = checkBool "decodeBytes"
                 (true, Option.map Byte.bytesToString (Base64.decodeBytes "Zm9vYg==") = SOME "foob"
                        andalso Option.map Byte.bytesToString (Base64.decodeBytes "-_8") = SOME fbff
                        andalso Base64.decodeBytes "Z" = NONE
                        andalso Option.map Word8Vector.length (Base64.decodeBytes "") = SOME 0)
      val () = checkBool "round trip, pseudo-random bytes of lengths 0-300"
                 (true, upto (0, 300) (fn n =>
                    let val s = rnd n
                    in Base64.decode (Base64.encode s) = SOME s
                       andalso Base64.decode (Base64.encodeUrl s) = SOME s end))

      val () = Sha1Checks.run
          { name = "SHA-1", blockSize = 64, digestSize = 20
          , empty = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
          , abc = "a9993e364706816aba3e25717850c26c9cd0d89d"
          , twoBlock = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
          , twoBlockHex = "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
          , boundaries = [
          (55, "8829dc293fb52f1477aa7323310a5bcf949ce4f8"),
          (56, "3c440665799f6f245108a068a11e59507d4f9e2c"),
          (63, "5e2cdca8ef9552e40ad2228153e778e586eebc50"),
          (64, "24d0ab86ac7542b26241687c97b79ae2cc22ac90"),
          (65, "f71ba60012ec8015b3d5ba56798c4ff43aeb8beb") ] }

      val () = Sha224Checks.run
          { name = "SHA-224", blockSize = 64, digestSize = 28
          , empty = "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
          , abc = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
          , twoBlock = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
          , twoBlockHex = "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
          , boundaries = [
          (55, "55608cc8d19643d988227c18bd0ae024aa5a666d873e63878892f2ec"),
          (56, "79d90db18d878645ce397011141cd599cab051d40a8e4e115d26cb75"),
          (63, "0b6975d77e29540cf227b428ff9283bec172270ec3a7cceb74ba7be4"),
          (64, "66071624305ed69699a64da4209c5990ea95ccaab19ec40b2981250f"),
          (65, "97cbe8ea781b3fef06d36878d0eeb5d6e262638500e8d92c8ef291ef") ] }

      val () = Sha256Checks.run
          { name = "SHA-256", blockSize = 64, digestSize = 32
          , empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
          , abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
          , twoBlock = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
          , twoBlockHex = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
          , boundaries = [
          (55, "1deace58c745f3ecadde68a5923f494c3703fa73f0306483ccb898a5826e8d70"),
          (56, "06dbe23685750e4d3881ded95047abaf93fa8f9c5d3501dc57c717a72ff1398e"),
          (63, "47fb38b12335c9298d09280515c0666489a189d1554bb0ac1a0740806ce9d8b6"),
          (64, "dfa798724b1a8014994f363e5da7474ed26ce3757fb29e07aa47ad5a9352d37b"),
          (65, "dd2eab5a5507d7717c63ce953d9ac61752c21e664425ad1227054722a0d97f69") ] }

      val () = Sha384Checks.run
          { name = "SHA-384", blockSize = 128, digestSize = 48
          , empty = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
            \274edebfe76f65fbd51ad2f14898b95b"
          , abc = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
            \8086072ba1e7cc2358baeca134c825a7"
          , twoBlock = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
            \ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
          , twoBlockHex = "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712\
            \fcc7c71a557e2db966c3e9fa91746039"
          , boundaries = [
          (111, "15d0faf0d34231c5a3daa35321315f6a9c8185fc9e24240acbb508b5049002b8\
            \26906bd03b65f4c23ddbf0bd87848e82"),
          (112, "3f2f40f7d21ee0ece037ccb1c2ae05f1d9999888c7ef45c7bd731b218422cd7e\
            \0b970dd827979c2a35459a030e749ebe"),
          (127, "7ccfb0aaa18666e62745e4712b5cfa942410522f79d0bd8dd06b73e3d50d6761\
            \49a9d3160c65b948d29f4444e3577627"),
          (128, "cc793001513820ab7cb27b05590881ca83d7130063454ff76e61b271f5a85818\
            \ec751b3b2af1ac3c7f48f2ef86e1ccbe"),
          (129, "c9f0d67d9f66dbd7e14cd7432f200341f89a7f5d475041d3321ba388eabe798a\
            \510dede6101236fb1e934b0177b471a7") ] }

      val () = Sha512Checks.run
          { name = "SHA-512", blockSize = 128, digestSize = 64
          , empty = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
            \47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
          , abc = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
            \2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
          , twoBlock = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
            \ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
          , twoBlockHex = "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
            \501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
          , boundaries = [
          (111, "0ef0e383d1e3b7f1e7477f27d7d62a25b3d637c42b509c96f230889cc05cade8\
            \7cb595834c2f3cccd4c842221251636e3ef6c8b57ee0656e5352a9e968044ab7"),
          (112, "3b30650ae40d6cf145136a38623ebf064e642157296df6595c6b1a3fac9f5c30\
            \461bbc698b19fff7192763656ffc619002ce0cf39eb9efdfd9914a81d81fd71f"),
          (127, "07d05c6a64f1c2ebc735334f428871fca7153286d369318b52427074c3d97e97\
            \af523a00b2dd02e5150ee7f962380cf841bcb566cd4921e0226602986e59aff6"),
          (128, "9ac7d9bb8e42c2ce0230fe54f60868dca869afe8c4c02771ae54a7827818e6a8\
            \840b1fc2efbf2b5163150ed3710318d750c0ac2998b2c628ce4e66cb12cabfff"),
          (129, "8e14a5884c493da00130dddf9c0140009e7a4fbfebe9c88416bfae10fee38409\
            \fa50288087ff2d50e631b0695c95d6bb33a781069487fde48b2fde8d0c4230ab") ] }

      val () = Sha512_224Checks.run
          { name = "SHA-512/224", blockSize = 128, digestSize = 28
          , empty = "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4"
          , abc = "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
          , twoBlock = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
            \ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
          , twoBlockHex = "23fec5bb94d60b23308192640b0c453335d664734fe40e7268674af9"
          , boundaries = [
          (111, "de39a3850f696b9856878ad0ea9345b611ca30f6ec892f434cfe970e"),
          (112, "a12af71d46f42d5d8e39f9e36b66612d6beae0d1e71986000b9738e3"),
          (127, "0994f340766197028c21fbfb5b10a3ce570e273321804498f348f381"),
          (128, "4464030b499925d76a528d0200fc65db2e8b9c3b802f17bec357ee54"),
          (129, "0c664df17c4469cdd5345b4940838dad96b63609870c8c2a61c04e89") ] }

      val () = Sha512_256Checks.run
          { name = "SHA-512/256", blockSize = 128, digestSize = 32
          , empty = "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a"
          , abc = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
          , twoBlock = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
            \ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
          , twoBlockHex = "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a"
          , boundaries = [
          (111, "e3f2571d71820060e7a5653dec302336caec20f66f02c5d2e2d290ae90474f86"),
          (112, "673982b3651886f7b8d8b82616fcef070e1c604f5827edeae7611d7703b02fb6"),
          (127, "88299242d8942a00739e1d56c7025862f659652585499b9c21feae945150762a"),
          (128, "f1a85368d8a077085ec04bde237a54f7d37da9b338556733177351db56928826"),
          (129, "20c20a6de5fd94d9e011356d13b2a07fda987d8f32653c222a1a11e0fa29f549") ] }

      val () = section "Hashes, further vectors"
      val millionA = CharVector.tabulate (1000000, fn _ => #"a")
      (* FIPS 180-4 / RFC 6234 one-million-'a' vectors *)
      val () = checkString "SHA-256 million a's"
                 ("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
                  Sha256.hexDigest millionA)
      val () = checkString "SHA-224 million a's"
                 ("20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67",
                  Sha224.hexDigest millionA)
      val () = checkString "SHA-384 million a's"
                 ("9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b\
                  \07b8b3dc38ecc4ebae97ddd87f3d8985",
                  Sha384.hexDigest millionA)
      val () = checkBool "million a's fed 1000 bytes at a time"
                 (true,
                  let
                    val piece = CharVector.tabulate (1000, fn _ => #"a")
                    fun feed (0, c1, c2, c5) = (Sha1.final c1, Sha256.final c2, Sha512.final c5)
                      | feed (k, c1, c2, c5) =
                          feed (k - 1, Sha1.update (c1, piece), Sha256.update (c2, piece),
                                Sha512.update (c5, piece))
                  in
                    feed (1000, Sha1.init, Sha256.init, Sha512.init)
                    = (Sha1.digest millionA, Sha256.digest millionA, Sha512.digest millionA)
                  end)
      val () = checkBool "truncated variants are not prefixes of the full digest"
                 (true, Sha224.digest "abc" <> String.substring (Sha256.digest "abc", 0, 28)
                        andalso Sha384.digest "abc" <> String.substring (Sha512.digest "abc", 0, 48)
                        andalso Sha512_224.digest "abc" <> String.substring (Sha512.digest "abc", 0, 28)
                        andalso Sha512_256.digest "abc" <> String.substring (Sha512.digest "abc", 0, 32)
                        andalso Sha512_224.digest "abc" <> Sha224.digest "abc"
                        andalso Sha512_256.digest "abc" <> Sha256.digest "abc")

      val () = section "CRC-32, further vectors"
      (* expected values from zlib *)
      val () = checkString "crc of \"a\"" ("e8b7be43", Crc32.crcHex "a")
      val () = checkString "crc of the 256 byte values in order" ("29058c73", Crc32.crcHex allBytes)
      val () = checkString "crc of 300 pattern bytes" ("2252ec72", Crc32.crcHex (pat 300))
      (* independent reference: the bit-at-a-time definition, no table *)
      fun bitwiseCrc s =
        let
          fun bits (c, 0) = c
            | bits (c, k) =
                bits (if Word32.andb (c, 0w1) <> 0w0
                      then Word32.xorb (Word32.>> (c, 0w1), 0wxEDB88320)
                      else Word32.>> (c, 0w1), k - 1)
          fun byte (ch, c) = bits (Word32.xorb (c, Word32.fromInt (Char.ord ch)), 8)
        in
          Word32.xorb (CharVector.foldl byte 0wxFFFFFFFF s, 0wxFFFFFFFF)
        end
      val () = checkBool "matches the bit-at-a-time definition (lengths 0-300)"
                 (true, upto (0, 300) (fn n => Crc32.crc (rnd n) = bitwiseCrc (rnd n)))

      val () = section "CRC-32 incremental"
      val m300 = rnd 300
      val c300 = Crc32.crc m300
      fun splitAt k = (String.substring (m300, 0, k), String.extract (m300, k, NONE))
      val () = checkBool "init is 0, the CRC of no bytes" (true, Crc32.init = 0w0 andalso Crc32.init = Crc32.crc "")
      val () = checkBool "finish (update (init, s)) = crc s"
                 (true, Crc32.finish (Crc32.update (Crc32.init, "123456789")) = 0wxCBF43926
                        andalso Crc32.finish (Crc32.update (Crc32.update (Crc32.init, "1234"), "56789"))
                                = Crc32.crc "123456789")
      val () = checkBool "update with no bytes changes nothing"
                 (true, Crc32.update (Crc32.init, "") = 0w0 andalso Crc32.update (c300, "") = c300)
      val () = checkBool "finish returns its argument"
                 (true, Crc32.finish c300 = c300 andalso Crc32.finish 0w0 = 0w0)
      val () = checkBool "two updates = one crc at every split of 300 bytes"
                 (true, upto (0, 300) (fn k =>
                    let val (a, b) = splitAt k
                    in Crc32.update (Crc32.update (Crc32.init, a), b) = c300 end))
      val () = checkBool "one byte at a time"
                 (true, CharVector.foldl (fn (ch, c) => Crc32.update (c, String.str ch)) Crc32.init m300 = c300)
      val () = checkBool "crcBytes"
                 (true, Crc32.crcBytes (Byte.stringToBytes m300) = c300
                        andalso Crc32.crcBytes (Byte.stringToBytes "") = 0w0)

      val () = section "CRC-32 combine"
      val () = checkBool "combine = crc of the concatenation at every split of 300 bytes"
                 (true, upto (0, 300) (fn k =>
                    let val (a, b) = splitAt k
                    in Crc32.combine (Crc32.crc a, Crc32.crc b, String.size b) = c300 end))
      val () = checkBool "combine with an empty second part returns the first CRC"
                 (true, Crc32.combine (c300, Crc32.crc "", 0) = c300
                        andalso Crc32.combine (0w0, 0w0, 0) = 0w0)
      val () = checkBool "combine with an empty first part returns the second CRC"
                 (true, Crc32.combine (Crc32.crc "", c300, 300) = c300)
      val long = lcg (0w7, 70001)
      val () = checkBool "combine over a 70,001-byte second part"
                 (true, Crc32.combine (c300, Crc32.crc long, 70001) = Crc32.crc (m300 ^ long)
                        andalso Crc32.combine (Crc32.crc long, c300, 300) = Crc32.crc (long ^ m300))
      val () = checkBool "combine of three parts, either grouping"
                 (true,
                  let val a = "1234" val b = "567" val c = "89"
                      val (ca, cb, cc) = (Crc32.crc a, Crc32.crc b, Crc32.crc c)
                  in Crc32.combine (Crc32.combine (ca, cb, 3), cc, 2) = 0wxCBF43926
                     andalso Crc32.combine (ca, Crc32.combine (cb, cc, 2), 5) = 0wxCBF43926 end)
      val () = checkBool "combine with a negative length raises Domain"
                 (true, (ignore (Crc32.combine (0w1, 0w2, ~1)); false) handle Domain => true)

      val () = section "CRC-32 bytes"
      val () = checkString "toBytesBE" ("cbf43926", Base16.encode (Crc32.toBytesBE (Crc32.crc "123456789")))
      val () = checkString "toBytesLE" ("2639f4cb", Base16.encode (Crc32.toBytesLE (Crc32.crc "123456789")))
      val () = checkBool "toBytes of 0 and 0xFFFFFFFF"
                 (true, Base16.encode (Crc32.toBytesBE 0w0) = "00000000"
                        andalso Base16.encode (Crc32.toBytesLE 0w0) = "00000000"
                        andalso Base16.encode (Crc32.toBytesBE 0wxFFFFFFFF) = "ffffffff"
                        andalso Base16.encode (Crc32.toBytesLE 0wx00000001) = "01000000")
      val () = checkBool "crcHex is the hex of toBytesBE (lengths 0-300)"
                 (true, upto (0, 300) (fn n =>
                    Crc32.crcHex (rnd n) = Base16.encode (Crc32.toBytesBE (Crc32.crc (rnd n)))))
    in
      ()
    end
end
