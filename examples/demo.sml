(* demo.sml - encode/decode and hash fixed inputs with each codec, printing
   deterministic output (RFC 4648 / 2045 / 3174 / 6234 / CRC-32 vectors). Same output
   on every run and compiler (no RNG, no clock). *)

(* Base16 *)
val () = print "Base16 (RFC 4648):\n"
val () = print ("  encode \"foobar\" = " ^ Base16.encode "foobar" ^ "\n")
val () = print ("  decode roundtrip = "
                ^ (case Base16.decode (Base16.encode "foobar")
                     of SOME s => "\"" ^ s ^ "\"" | NONE => "<none>") ^ "\n")

(* Base64 *)
val () = print "\nBase64 (RFC 4648):\n"
val () = print ("  encode    \"foobar\" = " ^ Base64.encode "foobar" ^ "\n")
val () = print ("  encodeUrl \"foobar\" = " ^ Base64.encodeUrl "foobar" ^ "\n")
val () = print ("  decode roundtrip   = "
                ^ (case Base64.decode (Base64.encode "foobar")
                     of SOME s => "\"" ^ s ^ "\"" | NONE => "<none>") ^ "\n")

val () = print ("  encodeMime \"foobar\" = "
                ^ String.toString (Base64.encodeMime "foobar") ^ "\n")
fun show r =
  case r of
      Base64.Ok s => "Ok \"" ^ s ^ "\""
    | Base64.Err e => "Err: " ^ Base64.errorMessage e
val () = print ("  decode       \"Zh\" = " ^ show (Base64.decodeResult "Zh") ^ "\n")
val () = print ("  decodeUrl    \"Zh\" = " ^ show (Base64.decodeUrlResult "Zh") ^ "\n")
val () = print ("  decodeStrict \"Zg\" = " ^ show (Base64.decodeStrictResult "Zg") ^ "\n")

(* CRC-32 *)
val () = print "\nCRC-32 (ISO 3309):\n"
val () = print ("  crcHex \"123456789\" = " ^ Crc32.crcHex "123456789" ^ "\n")

val () = print ("  in two pieces      = "
                ^ Base16.encode (Crc32.toBytesBE
                    (Crc32.finish (Crc32.update (Crc32.update (Crc32.init, "1234"), "56789"))))
                ^ "\n")
val () = print ("  combine            = "
                ^ Base16.encode (Crc32.toBytesBE
                    (Crc32.combine (Crc32.crc "1234", Crc32.crc "56789", 5)))
                ^ "\n")

(* SHA-1 / SHA-2 family *)
val () = print "\nHashes of \"abc\":\n"
val () = print ("  SHA-1   = " ^ Sha1.hexDigest "abc" ^ "\n")
val () = print ("  SHA-224 = " ^ Sha224.hexDigest "abc" ^ "\n")
val () = print ("  SHA-256 = " ^ Sha256.hexDigest "abc" ^ "\n")
val () = print ("  SHA-384 = " ^ Sha384.hexDigest "abc" ^ "\n")
val () = print ("  SHA-512 = " ^ Sha512.hexDigest "abc" ^ "\n")
val () = print ("  SHA-512/224 = " ^ Sha512_224.hexDigest "abc" ^ "\n")
val () = print ("  SHA-512/256 = " ^ Sha512_256.hexDigest "abc" ^ "\n")

(* Incremental hashing, and one function for every hash via HASH. *)
functor Pieces (H : HASH) =
struct
  fun hex pieces =
    Base16.encode (H.final (List.foldl (fn (p, c) => H.update (c, p)) H.init pieces))
end
structure P256 = Pieces (Sha256)
val () = print "\nIncremental:\n"
val () = print ("  SHA-256 of \"a\", \"b\", \"c\" = " ^ P256.hex ["a", "b", "c"] ^ "\n")
