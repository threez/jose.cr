module JOSE
  # Represents a JSON Web Key (JWK) for EC, RSA, oct, and OKP key types.
  class JWK
    # The underlying JSON map holding all key parameters.
    getter map : Hash(String, JSON::Any)

    # Wraps *map* in a new `JWK`. Prefer `from_map` or the factory methods.
    def initialize(@map : Hash(String, JSON::Any))
    end

    # ── Constructors ─────────────────────────────────────────────────────────

    # Constructs a `JWK` wrapping the given *map*.
    def self.from_map(map : Hash(String, JSON::Any)) : JWK
      new(map)
    end

    # Constructs a `JWK` wrapping *map* with *overrides* merged in.
    # String overrides are automatically boxed into `JSON::Any`.
    #
    # ```
    # JOSE::JWK.from_map(k1.map, kid: "sig")
    # ```
    def self.from_map(map : Hash(String, JSON::Any), **overrides : String) : JWK
      override_map = {} of String => JSON::Any
      overrides.each { |k, v| override_map[k.to_s] = JSON::Any.new(v) }
      new(map.merge(override_map))
    end

    # Parses *json* and returns the resulting `JWK`.
    def self.from_binary(json : String) : JWK
      new(JSON.parse(json).as_h)
    end

    # Creates an oct (symmetric) JWK from raw key bytes, which must not be empty.
    def self.from_oct(key : Bytes) : JWK
      raise ArgumentError.new("Symmetric key must not be empty") if key.empty?
      map = JSON.parse({
        "kty" => "oct",
        "k"   => Base64Url.encode(key),
      }.to_json).as_h
      new(map)
    end

    # Loads an EC, RSA or Ed25519 key from PEM and returns the corresponding `JWK`.
    # Returns a JWK with private fields if the PEM contains a private key,
    # or a public-only JWK if it contains only a public key.
    #
    # Pass *password* to load an encrypted private key. Without it such a key is
    # refused with an `ArgumentError`; nothing is ever read from the terminal.
    #
    # Accepted PEM formats and the OpenSSL commands that produce them:
    #
    # ```bash
    # # EC private key  (SEC 1 / RFC 5915)
    # openssl ecparam -name prime256v1 -genkey -noout -out ec-p256.pem
    #
    # # EC public key  (SubjectPublicKeyInfo)
    # openssl ec -in ec-p256.pem -pubout -out ec-p256-pub.pem
    #
    # # RSA private key  (PKCS#1 or PKCS#8)
    # openssl genrsa -out rsa-2048.pem 2048
    #
    # # RSA public key  (SubjectPublicKeyInfo)
    # openssl rsa -in rsa-2048.pem -pubout -out rsa-2048-pub.pem
    #
    # # Ed25519 private key  (PKCS#8)
    # openssl genpkey -algorithm ed25519 -out ed25519.pem
    # ```
    #
    # ```
    # jwk = JOSE::JWK.from_pem(File.read("ec-p256.pem"))
    # ```
    def self.from_pem(pem : String, password : String? = nil) : JWK
      # OpenSSL's default callback takes the passphrase from its user data and only
      # prompts on the terminal when there is none, so always hand it a string.
      passphrase = password || ""
      passphrase.check_no_null_byte
      userdata = passphrase.to_unsafe.as(Void*)
      none = Pointer(LibCryptoJose::EVP_PKEY).null

      private_key = true
      pkey = with_pem_bio(pem) { |bio| LibCryptoJose.PEM_read_bio_PrivateKey(bio, none, Pointer(Void).null, userdata) }
      if pkey.null?
        private_key = false
        pkey = with_pem_bio(pem) { |bio| LibCryptoJose.PEM_read_bio_PUBKEY(bio, none, Pointer(Void).null, userdata) }
      end
      if pkey.null?
        hint = pem.includes?("ENCRYPTED") ? " (encrypted: missing or wrong password)" : ""
        raise ArgumentError.new("Could not parse PEM as EC, RSA or Ed25519 key#{hint}")
      end

      begin
        new(pkey_to_jwk_map(pkey, private_key))
      ensure
        LibCryptoJose.EVP_PKEY_free(pkey)
      end
    ensure
      # Failed attempts leave errors behind that would otherwise be blamed on
      # the next TLS operation of this thread.
      LibCryptoJose.ERR_clear_error
    end

    # Generates a new key according to *params*.
    #
    # The *params* hash must contain at least `"kty"` and, depending on the
    # key type, optional shape keys:
    #
    # - `"EC"`  — `"crv"`: curve name (`"P-256"` … `"P-521"`), default `"P-256"`
    # - `"RSA"` — `"bits"`: key size in bits, default `2048`
    # - `"oct"` — `"size"`: key length in bytes, default `32`
    # - `"OKP"` — `"crv"`: curve name (`"Ed25519"`), default `"Ed25519"`
    #
    # NOTE: RSA key generation is synchronous and may take a moment for large
    # bit sizes. EC and OKP generation is near-instant.
    #
    # **Using OpenSSL to generate keys externally:**
    #
    # ```bash
    # # EC
    # openssl ecparam -name prime256v1 -genkey -noout -out ec-p256.pem
    # # RSA
    # openssl genrsa -out rsa-2048.pem 2048
    # ```
    #
    # Load with `JWK.from_pem(File.read("ec-p256.pem"))`.
    #
    # Prefer the typed convenience wrappers `generate_key_ec`, `generate_key_rsa`,
    # `generate_key_oct`, and `generate_key_okp` for common cases.
    #
    # ```
    # ec_key = JOSE::JWK.generate_key({"kty" => JSON::Any.new("EC"), "crv" => JSON::Any.new("P-384")})
    # rsa_key = JOSE::JWK.generate_key({"kty" => JSON::Any.new("RSA"), "bits" => JSON::Any.new(2048_i64)})
    # sym_key = JOSE::JWK.generate_key({"kty" => JSON::Any.new("oct"), "size" => JSON::Any.new(32_i64)})
    # okp_key = JOSE::JWK.generate_key({"kty" => JSON::Any.new("OKP"), "crv" => JSON::Any.new("Ed25519")})
    # ```
    def self.generate_key(params : Hash(String, JSON::Any)) : JWK
      kty = params["kty"]?.try(&.as_s) || raise ArgumentError.new("Missing kty")
      case kty
      when "EC"
        crv = params["crv"]?.try(&.as_s) || "P-256"
        nid = JWA::ECDH_ES.nid_for_crv(crv)
        key = LibCrypto.ec_key_new_by_curve_name(nid)
        raise "EC_KEY_new_by_curve_name failed" if key.null?
        begin
          raise "EC_KEY_generate_key failed" unless LibCryptoJose.EC_KEY_generate_key(key) == 1
          map = ec_to_jwk_map(key, private_key: true)
          new(map)
        ensure
          LibCrypto.ec_key_free(key)
        end
      when "RSA"
        bits = params["bits"]?.try(&.as_i) || 2048
        raise ArgumentError.new("RSA key size must be at least 2048 bits (got #{bits})") if bits < 2048
        rsa = LibCryptoJose.RSA_new
        raise "RSA_new failed" if rsa.null?
        begin
          e_bn = LibCryptoJose.BN_new
          raise "BN_new failed" if e_bn.null?
          LibCryptoJose.BN_set_word(e_bn, 65537_u64)
          ret = LibCryptoJose.RSA_generate_key_ex(rsa, bits, e_bn, Pointer(Void).null)
          LibCryptoJose.BN_free(e_bn)
          raise "RSA_generate_key_ex failed" unless ret == 1
          new(rsa_to_jwk_map(rsa, private_key: true))
        ensure
          LibCryptoJose.RSA_free(rsa)
        end
      when "oct"
        size = params["size"]?.try(&.as_i) || 32
        from_oct(Random::Secure.random_bytes(size))
      when "OKP"
        crv = params["crv"]?.try(&.as_s) || "Ed25519"
        raise ArgumentError.new("Only Ed25519 OKP supported") unless crv == "Ed25519"
        pkey = okp_new_pkey
        begin
          new(okp_to_jwk_map(pkey, private_key: true))
        ensure
          LibCryptoJose.EVP_PKEY_free(pkey)
        end
      else
        raise ArgumentError.new("Unsupported kty: #{kty}")
      end
    end

    private macro def_generate_key(name, kty, param_name, param_default)
      # Generates a new `{{ kty }}` key.
      # *{{ param_name }}* defaults to `{{ param_default }}`. See `generate_key` for details.
      def self.generate_key_{{ name }}(
        {{ param_name }} : {% if param_default.is_a?(NumberLiteral) %}Int32{% else %}String{% end %} = {{ param_default }}
      ) : JWK
        generate_key({
          "kty"                    => JSON::Any.new({{ kty }}),
          {{ param_name.stringify }} => JSON::Any.new({% if param_default.is_a?(NumberLiteral) %}{{ param_name }}.to_i64{% else %}{{ param_name }}{% end %}),
        })
      end
    end

    def_generate_key ec, "EC", crv, "P-256"
    def_generate_key rsa, "RSA", bits, 2048
    def_generate_key oct, "oct", size, 32
    def_generate_key okp, "OKP", crv, "Ed25519"

    # ── Accessors ─────────────────────────────────────────────────────────────

    # Returns the value for *key* from the key map.
    def [](key : String) : JSON::Any
      @map[key]
    end

    # Returns the value for *key*, or `nil` if absent.
    def []?(key : String) : JSON::Any?
      @map[key]?
    end

    # Returns the key type (`"EC"`, `"RSA"`, `"oct"`, or `"OKP"`).
    def kty : String
      @map["kty"].as_s
    end

    # Returns `true` if this key contains no secret key material.
    # Symmetric (`oct`) keys are never public.
    def public? : Bool
      !@map.has_key?(kty == "oct" ? "k" : "d")
    end

    # Returns `true` if this key contains private or symmetric key material.
    def private? : Bool
      !public?
    end

    # Returns whether the `"use"` and `"alg"` members of this key (RFC 7517 §4.2,
    # §4.4) allow it to be used for *use* (`"sig"` or `"enc"`) with *alg*. Members
    # that are absent restrict nothing. With `dir` the key's `"alg"` may also name
    # the content encryption algorithm *enc* (RFC 7520 §3.6).
    def permits?(use : String, alg : String, enc : String? = nil) : Bool
      key_use = @map["use"]?.try(&.as_s?)
      return false if key_use && key_use != use && key_use.in?("sig", "enc")

      key_alg = @map["alg"]?.try(&.as_s?)
      return true if key_alg.nil? || key_alg == alg
      return true if alg == "dir" && key_alg == enc
      key_alg == "Ed25519" && alg == "EdDSA" # RFC 9864 name of the same algorithm
    end

    # Returns a copy of this JWK with the given string fields merged in.
    # Existing fields are overwritten; all other fields are preserved.
    #
    # ```
    # jwk.with(kid: "sig")
    # jwk.with(kid: "sig", use: "sig", alg: "ES256")
    # ```
    def with(**fields : String) : JWK
      overrides = {} of String => JSON::Any
      fields.each { |k, v| overrides[k.to_s] = JSON::Any.new(v) }
      JWK.new(@map.merge(overrides))
    end

    # Returns a copy of this JWK with all private fields removed.
    #
    # NOTE: `oct` keys have no public half and are returned unchanged, secret
    # included. `JWKS#to_public` leaves them out.
    def to_public : JWK
      return self if public? || kty == "oct"
      private_fields = %w[d p q dp dq qi oth]
      new_map = @map.reject { |k, _| private_fields.includes?(k) }
      JWK.new(new_map)
    end

    # Returns the underlying JSON map.
    def to_map : Hash(String, JSON::Any)
      @map
    end

    # Serializes this key to a JSON string.
    def to_binary : String
      @map.to_json
    end

    # Returns `true` if both JWKs have identical key parameters.
    def ==(other : JWK) : Bool
      @map == other.map
    end

    # Hashes by key map content, making `JWK` usable in `Hash` and `Set`.
    def hash(hasher)
      @map.hash(hasher)
    end

    # Writes a description without key material, so that keys do not end up in logs.
    # Use `to_binary` to serialize the key.
    def to_s(io : IO) : Nil
      io << "#<JOSE::JWK kty=" << (@map["kty"]? || "?")
      %w[crv kid use alg].each { |name| @map[name]?.try { |value| io << ' ' << name << '=' << value } }
      io << (@map.has_key?("k") || @map.has_key?("d") ? " private>" : " public>")
    end

    # :ditto:
    def inspect(io : IO) : Nil
      to_s(io)
    end

    # :nodoc:
    def pretty_print(pp : PrettyPrint) : Nil
      pp.text(to_s)
    end

    # Serializes this key to PEM format. Private keys are written unencrypted.
    def to_pem : String
      case kty
      when "EC"  then ec_to_pem
      when "RSA" then rsa_to_pem
      when "OKP" then okp_to_pem
      else            raise ArgumentError.new("to_pem not supported for kty=#{kty}")
      end
    end

    # ── Encryption / Decryption ───────────────────────────────────────────────

    # Encrypts *plain_text* using this key. Delegates to `JWE.block_encrypt`.
    def block_encrypt(plain_text : String, header = nil) : EncryptedBinary
      JWE.block_encrypt(self, plain_text, header)
    end

    # Decrypts *encrypted* using this key. Delegates to `JWE.block_decrypt`.
    def block_decrypt(encrypted : String | EncryptedBinary, *,
                      algs : Array(String)? = nil, encs : Array(String)? = nil) : String
      JWE.block_decrypt(self, encrypted, algs: algs, encs: encs)
    end

    # ── Signing / Verification ────────────────────────────────────────────────

    # Signs *plain_text* using this key. Delegates to `JWS.sign`.
    def sign(plain_text : String, header = nil) : SignedBinary
      JWS.sign(self, plain_text, header)
    end

    # Verifies *signed* using this key. Delegates to `JWS.verify`.
    def verify(signed : String | SignedBinary, *, algs : Array(String)? = nil) : {Bool, String}
      JWS.verify(self, signed, algs: algs)
    end

    # ── Internal key accessors (used by JWE / JWS) ───────────────────────────

    # Returns an `EC_KEY` with only the public key set.
    # NOTE: Caller must free the returned key with `LibCrypto.ec_key_free`.
    def ec_public_key : LibCrypto::EC_KEY
      crv = @map["crv"]?.try(&.as_s) || "P-256"
      nid = JWA::ECDH_ES.nid_for_crv(crv)
      field_size = JWA::ECDH_ES.ec_field_size_for_nid(nid)

      x = member("x")
      y = member("y")
      raise ArgumentError.new("EC coordinates are too long for #{crv}") if x.size > field_size || y.size > field_size

      point_bytes = Bytes.new(1 + 2 * field_size, 0x00_u8)
      point_bytes[0] = 0x04_u8
      x.copy_to(point_bytes + (1 + field_size - x.size))
      y.copy_to(point_bytes + (1 + field_size + field_size - y.size))

      key = LibCrypto.ec_key_new_by_curve_name(nid)
      raise "EC_KEY_new_by_curve_name failed" if key.null?

      group = LibCryptoJose.EC_KEY_get0_group(key)
      point = LibCryptoJose.EC_POINT_new(group)
      raise "EC_POINT_new failed" if point.null?

      begin
        ret = LibCryptoJose.EC_POINT_oct2point(group, point, point_bytes, point_bytes.size, Pointer(Void).null)
        raise "EC_POINT_oct2point failed" unless ret == 1
        ret = LibCryptoJose.EC_KEY_set_public_key(key, point)
        raise "EC_KEY_set_public_key failed" unless ret == 1
      rescue ex
        LibCrypto.ec_key_free(key)
        raise ex
      ensure
        LibCryptoJose.EC_POINT_free(point)
      end
      key
    end

    # Returns an `EC_KEY` with both public and private key set.
    # NOTE: Caller must free the returned key with `LibCrypto.ec_key_free`.
    def ec_private_key : LibCrypto::EC_KEY
      raise ArgumentError.new("JWK has no private key (d)") unless @map["d"]?
      d_bytes = member("d")
      key = ec_public_key
      bn = bytes_to_bn(d_bytes)
      ret = LibCryptoJose.EC_KEY_set_private_key(key, bn)
      LibCryptoJose.BN_free(bn)
      unless ret == 1
        LibCrypto.ec_key_free(key)
        raise "EC_KEY_set_private_key failed"
      end
      key
    end

    # Returns the raw `LibCryptoJose::RSA` handle built from this key's parameters.
    # NOTE: Caller must free the returned handle with `LibCryptoJose.RSA_free`.
    def rsa_raw_key : LibCryptoJose::RSA
      n_bytes = member("n")
      # Leading zeros do not make a key any stronger.
      leading = n_bytes.index { |byte| byte != 0 } || n_bytes.size
      key_bits = (n_bytes.size - leading) * 8
      key_bits -= n_bytes[leading].leading_zeros_count if key_bits > 0
      raise ArgumentError.new("RSA key size must be at least 2048 bits (got #{key_bits})") if key_bits < 2048

      e_bytes = member("e")
      d_bytes = member("d") if @map["d"]?
      # RFC 7518 §6.3.2: "d" is enough for a private key, the CRT values are optional.
      crt = %w[p q dp dq qi].compact_map { |name| member(name) if @map[name]? }

      rsa = LibCryptoJose.RSA_new
      raise "RSA_new failed" if rsa.null?

      n_bn = bytes_to_bn(n_bytes)
      e_bn = bytes_to_bn(e_bytes)
      d_bn = d_bytes ? bytes_to_bn(d_bytes) : LibCryptoJose::BIGNUM.null

      ok = LibCryptoJose.RSA_set0_key(rsa, n_bn, e_bn, d_bn) == 1
      if ok && d_bytes && crt.size == 5
        ok = LibCryptoJose.RSA_set0_factors(rsa, bytes_to_bn(crt[0]), bytes_to_bn(crt[1])) == 1 &&
             LibCryptoJose.RSA_set0_crt_params(rsa, bytes_to_bn(crt[2]), bytes_to_bn(crt[3]), bytes_to_bn(crt[4])) == 1
      end
      unless ok
        LibCryptoJose.RSA_free(rsa)
        raise "Could not set RSA key parameters"
      end

      rsa
    end

    # Returns this key as an `EVP_PKEY`, the public half unless *private_key* is set.
    # NOTE: Caller must free the returned handle with `LibCryptoJose.EVP_PKEY_free`.
    # :nodoc:
    def evp_pkey(private_key : Bool) : LibCryptoJose::EVP_PKEY
      case kty
      when "OKP" then okp_pkey(private_key)
      when "EC"
        key = private_key ? ec_private_key : ec_public_key
        begin
          wrap_pkey { |pkey| LibCryptoJose.EVP_PKEY_set1_EC_KEY(pkey, key) }
        ensure
          LibCrypto.ec_key_free(key)
        end
      when "RSA"
        raise ArgumentError.new("JWK has no private key (d)") if private_key && !private?
        rsa = rsa_raw_key
        begin
          wrap_pkey { |pkey| LibCryptoJose.EVP_PKEY_set1_RSA(pkey, rsa) }
        ensure
          LibCryptoJose.RSA_free(rsa)
        end
      else
        raise ArgumentError.new("No asymmetric key for kty=#{kty}")
      end
    end

    # Returns the raw symmetric key bytes for `oct` keys.
    def key_bytes : Bytes
      raise ArgumentError.new("key_bytes only valid for oct kty") unless kty == "oct"
      member("k")
    end

    # Returns the Ed25519 verify key for `OKP` keys.
    @[Deprecated("Signatures are handled by OpenSSL now; use `JWS.verify` instead")]
    def ed25519_verify_key : Ed25519::VerifyKey
      raise ArgumentError.new("ed25519_verify_key only valid for OKP kty") unless kty == "OKP"
      Ed25519::VerifyKey.new(member("x"))
    end

    # Returns the Ed25519 signing key for `OKP` private keys.
    @[Deprecated("Signatures are handled by OpenSSL now; use `JWS.sign` instead")]
    def ed25519_signing_key : Ed25519::SigningKey
      raise ArgumentError.new("ed25519_signing_key requires private OKP key") unless kty == "OKP" && private?
      Ed25519::SigningKey.new(member("d"))
    end

    # ── Private helpers ───────────────────────────────────────────────────────

    # Decodes the base64url member *name* of the key.
    private def member(name : String) : Bytes
      value = @map[name]?.try(&.as_s?) || raise ArgumentError.new("JWK has no valid #{name.inspect} member")
      Base64Url.decode_lenient(value)
    rescue ex : Base64::Error
      raise ArgumentError.new("JWK member #{name.inspect} is not valid base64url: #{ex.message}")
    end

    private def bytes_to_bn(bytes : Bytes) : LibCryptoJose::BIGNUM
      bn = LibCryptoJose.BN_bin2bn(bytes, bytes.size, LibCryptoJose::BIGNUM.null)
      raise "BN_bin2bn failed" if bn.null?
      bn
    end

    private def wrap_pkey(& : LibCryptoJose::EVP_PKEY -> LibC::Int) : LibCryptoJose::EVP_PKEY
      pkey = LibCryptoJose.EVP_PKEY_new
      raise "EVP_PKEY_new failed" if pkey.null?
      return pkey if yield(pkey) == 1
      LibCryptoJose.EVP_PKEY_free(pkey)
      raise "Could not assign key to EVP_PKEY"
    end

    private def okp_pkey(private_key : Bool) : LibCryptoJose::EVP_PKEY
      crv = @map["crv"]?.try(&.as_s?)
      raise ArgumentError.new("Only Ed25519 OKP supported") unless crv.nil? || crv == "Ed25519"
      raise ArgumentError.new("JWK has no private key (d)") if private_key && !private?

      bytes = member(private_key ? "d" : "x")
      # libsodium style private keys carry the public key in the second half.
      bytes = bytes[0, 32] if private_key && bytes.size == 64
      raise ArgumentError.new("Ed25519 keys are 32 bytes (got #{bytes.size})") unless bytes.size == 32

      pkey = if private_key
               LibCryptoJose.EVP_PKEY_new_raw_private_key(LibCryptoJose::EVP_PKEY_ED25519, Pointer(Void).null, bytes, bytes.size)
             else
               LibCryptoJose.EVP_PKEY_new_raw_public_key(LibCryptoJose::EVP_PKEY_ED25519, Pointer(Void).null, bytes, bytes.size)
             end
      raise "Could not load Ed25519 key" if pkey.null?
      pkey
    end

    private def okp_to_pem : String
      pkey = okp_pkey(private?)
      begin
        bio = LibCrypto.BIO_new(LibCryptoJose.BIO_s_mem)
        raise "BIO_new failed" if bio.null?
        begin
          if private?
            ret = LibCryptoJose.PEM_write_bio_PrivateKey(bio, pkey, Pointer(Void).null,
              Pointer(UInt8).null, 0, Pointer(Void).null, Pointer(Void).null)
          else
            ret = LibCryptoJose.PEM_write_bio_PUBKEY(bio, pkey)
          end
          raise "PEM write failed" unless ret == 1
          bio_to_string(bio)
        ensure
          LibCrypto.BIO_free(bio)
        end
      ensure
        LibCryptoJose.EVP_PKEY_free(pkey)
      end
    end

    private def ec_to_pem : String
      key = private? ? ec_private_key : ec_public_key
      begin
        bio = LibCrypto.BIO_new(LibCryptoJose.BIO_s_mem)
        raise "BIO_new failed" if bio.null?
        begin
          if private?
            ret = LibCryptoJose.PEM_write_bio_ECPrivateKey(bio, key, Pointer(Void).null,
              Pointer(UInt8).null, 0, Pointer(Void).null, Pointer(Void).null)
          else
            ret = LibCryptoJose.PEM_write_bio_EC_PUBKEY(bio, key)
          end
          raise "PEM write failed" unless ret == 1
          bio_to_string(bio)
        ensure
          LibCrypto.BIO_free(bio)
        end
      ensure
        LibCrypto.ec_key_free(key)
      end
    end

    private def rsa_to_pem : String
      rsa = rsa_raw_key
      begin
        bio = LibCrypto.BIO_new(LibCryptoJose.BIO_s_mem)
        raise "BIO_new failed" if bio.null?
        begin
          if private?
            ret = LibCryptoJose.PEM_write_bio_RSAPrivateKey(bio, rsa, Pointer(Void).null,
              Pointer(UInt8).null, 0, Pointer(Void).null, Pointer(Void).null)
          else
            ret = LibCryptoJose.PEM_write_bio_RSA_PUBKEY(bio, rsa)
          end
          raise "PEM write failed" unless ret == 1
          bio_to_string(bio)
        ensure
          LibCrypto.BIO_free(bio)
        end
      ensure
        LibCryptoJose.RSA_free(rsa)
      end
    end

    private def bio_to_string(bio : LibCrypto::Bio*) : String
      data_ptr = Pointer(UInt8).null
      len = LibCryptoJose.BIO_ctrl(bio, LibCryptoJose::BIO_CTRL_INFO, 0_i64, pointerof(data_ptr).as(Void*))
      String.new(data_ptr, len.to_i)
    end

    # ── Class-level helpers for from_pem / generate_key ───────────────────────

    private def self.with_pem_bio(pem : String, & : LibCrypto::Bio* -> LibCryptoJose::EVP_PKEY) : LibCryptoJose::EVP_PKEY
      bytes = pem.to_slice
      bio = LibCryptoJose.BIO_new_mem_buf(bytes.to_unsafe.as(Void*), bytes.size)
      raise "BIO_new_mem_buf failed" if bio.null?
      begin
        yield bio
      ensure
        LibCrypto.BIO_free(bio)
      end
    end

    private def self.pkey_to_jwk_map(pkey : LibCryptoJose::EVP_PKEY, private_key : Bool) : Hash(String, JSON::Any)
      if LibCryptoJose.EVP_PKEY_base_id(pkey) == LibCryptoJose::EVP_PKEY_ED25519
        return okp_to_jwk_map(pkey, private_key)
      end

      rsa = LibCryptoJose.EVP_PKEY_get1_RSA(pkey)
      unless rsa.null?
        begin
          return rsa_to_jwk_map(rsa, private_key)
        ensure
          LibCryptoJose.RSA_free(rsa)
        end
      end

      ec = LibCryptoJose.EVP_PKEY_get1_EC_KEY(pkey)
      raise ArgumentError.new("Could not parse PEM as EC, RSA or Ed25519 key") if ec.null?
      begin
        ec_to_jwk_map(ec, private_key)
      ensure
        LibCrypto.ec_key_free(ec)
      end
    end

    private def self.okp_new_pkey : LibCryptoJose::EVP_PKEY
      seed = Random::Secure.random_bytes(32)
      pkey = LibCryptoJose.EVP_PKEY_new_raw_private_key(LibCryptoJose::EVP_PKEY_ED25519, Pointer(Void).null, seed, seed.size)
      raise "Could not generate Ed25519 key" if pkey.null?
      pkey
    end

    private def self.okp_to_jwk_map(pkey : LibCryptoJose::EVP_PKEY, private_key : Bool) : Hash(String, JSON::Any)
      map = {"kty" => JSON::Any.new("OKP"), "crv" => JSON::Any.new("Ed25519")}
      buf = Bytes.new(32)
      len = LibC::SizeT.new(32)
      raise "EVP_PKEY_get_raw_public_key failed" unless LibCryptoJose.EVP_PKEY_get_raw_public_key(pkey, buf, pointerof(len)) == 1
      map["x"] = JSON::Any.new(Base64Url.encode(buf))
      if private_key
        len = LibC::SizeT.new(32)
        raise "EVP_PKEY_get_raw_private_key failed" unless LibCryptoJose.EVP_PKEY_get_raw_private_key(pkey, buf, pointerof(len)) == 1
        map["d"] = JSON::Any.new(Base64Url.encode(buf))
      end
      map
    end

    private def self.ec_to_jwk_map(key : LibCrypto::EC_KEY, private_key : Bool) : Hash(String, JSON::Any)
      group = LibCryptoJose.EC_KEY_get0_group(key)
      nid = LibCryptoJose.EC_GROUP_get_curve_name(group)
      crv = JWA::ECDH_ES.crv_for_nid(nid)
      field_size = JWA::ECDH_ES.ec_field_size_for_nid(nid)

      pub = LibCryptoJose.EC_KEY_get0_public_key(key)
      buf = Bytes.new(1 + 2 * field_size)
      len = LibCryptoJose.EC_POINT_point2oct(group, pub, LibCryptoJose::POINT_CONVERSION_UNCOMPRESSED,
        buf, buf.size, Pointer(Void).null)
      raise "EC_POINT_point2oct failed" unless len == buf.size

      x = buf[1, field_size]
      y = buf[1 + field_size, field_size]

      h = {"kty" => "EC", "crv" => crv, "x" => Base64Url.encode(x), "y" => Base64Url.encode(y)}

      if private_key
        priv_bn = LibCryptoJose.EC_KEY_get0_private_key(key)
        unless priv_bn.null?
          d_len = (LibCryptoJose.BN_num_bits(priv_bn) + 7) // 8
          d_buf = Bytes.new(field_size, 0x00_u8)
          LibCryptoJose.BN_bn2bin(priv_bn, d_buf.to_unsafe + (field_size - d_len))
          h = h.merge({"d" => Base64Url.encode(d_buf)})
        end
      end

      JSON.parse(h.to_json).as_h
    end

    private def self.rsa_to_jwk_map(rsa : LibCryptoJose::RSA, private_key : Bool) : Hash(String, JSON::Any)
      h = {
        "kty" => "RSA",
        "n"   => Base64Url.encode(bn_to_bytes(LibCryptoJose.RSA_get0_n(rsa))),
        "e"   => Base64Url.encode(bn_to_bytes(LibCryptoJose.RSA_get0_e(rsa))),
      }
      if private_key
        h = h.merge({
          "d"  => Base64Url.encode(bn_to_bytes(LibCryptoJose.RSA_get0_d(rsa))),
          "p"  => Base64Url.encode(bn_to_bytes(LibCryptoJose.RSA_get0_p(rsa))),
          "q"  => Base64Url.encode(bn_to_bytes(LibCryptoJose.RSA_get0_q(rsa))),
          "dp" => Base64Url.encode(bn_to_bytes(LibCryptoJose.RSA_get0_dmp1(rsa))),
          "dq" => Base64Url.encode(bn_to_bytes(LibCryptoJose.RSA_get0_dmq1(rsa))),
          "qi" => Base64Url.encode(bn_to_bytes(LibCryptoJose.RSA_get0_iqmp(rsa))),
        })
      end
      JSON.parse(h.to_json).as_h
    end

    private def self.bn_to_bytes(bn : LibCryptoJose::BIGNUM) : Bytes
      return Bytes.empty if bn.null?
      len = (LibCryptoJose.BN_num_bits(bn) + 7) // 8
      return Bytes.new(1, 0x00_u8) if len == 0
      buf = Bytes.new(len)
      LibCryptoJose.BN_bn2bin(bn, buf)
      buf
    end
  end
end
