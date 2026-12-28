module JOSE
  # JWE (JSON Web Encryption) compact serialization (RFC 7516).
  #
  # The two header parameters that control how a JWE token is produced are
  # defined in RFC 7516 §4.1:
  #
  # **`alg` — Key Management Algorithm** (how the Content Encryption Key is
  # protected):
  # - *Single asymmetric key pair (RSA):* `RSA1_5`, `RSA-OAEP`, `RSA-OAEP-256`
  # - *Two key pairs with key agreement (ECDH-ES):*
  #   `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW`
  # - *Symmetric key wrap (AES-KW):* `A128KW`, `A192KW`, `A256KW`
  # - *Symmetric direct key (pre-shared):* `dir`
  #
  # Symmetric keys must have exactly the size the algorithm names, e.g. 16 bytes for
  # `A128KW` or for `dir` with `A128GCM` (RFC 7518 §4, §5).
  #
  # **`enc` — Content Encryption Algorithm** (authenticated encryption of the
  # plaintext using the CEK):
  # - *AES-GCM:* `A128GCM`, `A192GCM`, `A256GCM`
  # - *AES-CBC + HMAC-SHA2:* `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`
  module JWE
    # {cek_len, iv_len} of every supported content encryption algorithm.
    private ENC_PARAMS = {
      "A128GCM"       => {16, 12},
      "A192GCM"       => {24, 12},
      "A256GCM"       => {32, 12},
      "A128CBC-HS256" => {32, 16},
      "A192CBC-HS384" => {48, 16},
      "A256CBC-HS512" => {64, 16},
    }

    # Largest PBES2 iteration count (`p2c`) accepted by `block_encrypt` and
    # `block_decrypt`. When decrypting, the value
    # comes from the untrusted token header and directly controls the CPU time
    # spent. Raise it if you encrypt with a larger `p2c`.
    class_property max_p2c : Int32 = 1_000_000

    # Smallest PBES2 iteration count `block_encrypt` uses (RFC 7518 §4.8.1.2).
    MIN_P2C = 1000

    # Largest size in bytes a `"zip": "DEF"` payload may expand to on decryption.
    class_property max_inflated_size : Int32 = 10 * 1024 * 1024

    # Encrypts *plain_text* for *jwk* and returns a compact `EncryptedBinary`.
    #
    # *header_overrides* is an optional map that may contain:
    # - `"alg"` — override the key-wrap algorithm (default is the `"alg"` member of
    #   *jwk*, else inferred from the key type: EC → `"ECDH-ES+A256KW"`, RSA →
    #   `"RSA-OAEP"`, oct 16/24/32 bytes → `"A128KW"`/`"A192KW"`/`"A256KW"`, other
    #   oct → `"dir"`)
    # - `"enc"` — override the content-encryption algorithm (default: `"A256GCM"`,
    #   with `dir` the algorithm that fits the size of the key)
    # - `"zip"` — `"DEF"` compresses the plaintext before encrypting it
    # - `"kid"` — included verbatim in the protected header
    # - Any other key — included in the protected header as-is
    #
    # ```
    # jwk = JOSE::JWK.generate_key({"kty" => JSON::Any.new("EC"), "crv" => JSON::Any.new("P-256")})
    # enc = JOSE::JWE.block_encrypt(jwk, "hello world")
    # plain = JOSE::JWE.block_decrypt(jwk, enc)
    # ```
    def self.block_encrypt(jwk : JWK, plain_text : String,
                           header_overrides : Hash(String, JSON::Any)? = nil) : EncryptedBinary
      alg, enc = resolve_alg_enc(jwk, header_overrides)
      zip = zip_param(header_overrides)
      cek_len, iv_len = enc_params(enc)

      # ── Generate CEK and encrypted_key ────────────────────────────────────
      cek, encrypted_key, epk_json, gcmkw = generate_cek(jwk, alg, enc, cek_len, header_overrides)

      # ── Build protected header ─────────────────────────────────────────────
      kid = (header_overrides.try(&.["kid"]?) || jwk["kid"]?).try(&.as_s?)
      protected_header = build_protected_header(alg, enc, zip, kid, epk_json, gcmkw, header_overrides)

      # ── Encrypt content ────────────────────────────────────────────────────
      iv = Random::Secure.random_bytes(iv_len)
      aad = protected_header.to_slice
      content = zip == "DEF" ? deflate_compress(plain_text.to_slice) : plain_text.to_slice
      ciphertext, tag = enc_encrypt(enc, cek, iv, content, aad)

      assemble_compact(protected_header, encrypted_key, iv, ciphertext, tag)
    end

    # Decrypts a compact JWE using *jwk*, which must contain the private key
    # (or the symmetric key for `"dir"` / AES Key Wrap algorithms).
    #
    # *encrypted* may be either a raw compact serialization `String` or an
    # `EncryptedBinary` returned by `#block_encrypt`. The token chooses the
    # algorithms; pass *algs* and *encs* to accept only the ones you expect
    # (RFC 8725 §3.1), e.g. to refuse `RSA1_5`.
    #
    # Raises `JOSE::Error` (an `ArgumentError`) if the token is malformed, uses an
    # algorithm that is not accepted or cannot be decrypted with *jwk*.
    def self.block_decrypt(jwk : JWK, encrypted : String | EncryptedBinary, *,
                           algs : Array(String)? = nil, encs : Array(String)? = nil) : String
      decrypting do
        protected_header_b64, encrypted_key, iv, ciphertext, tag, header = parse_compact(encrypted)
        alg, enc = accepted_algs(header, algs, encs)
        zip = zip_param(header)
        cek = unwrap_cek(jwk, alg, enc, header, encrypted_key)
        plaintext = enc_decrypt(enc, cek, iv, ciphertext, tag, protected_header_b64.to_slice)
        String.new(zip ? deflate_decompress(plaintext) : plaintext)
      end
    end

    # Encrypts *plain_text* for *jwk* and returns a JWE Flattened JSON
    # Serialization string (RFC 7516 §7.2.2).
    #
    # All key-management parameters go into the protected header.  An optional
    # *aad* byte slice is base64url-encoded and stored as the `"aad"` member;
    # it is also included in the AEAD computation.
    def self.json_encrypt(jwk : JWK, plain_text : String,
                          header_overrides : Hash(String, JSON::Any)? = nil,
                          aad : Bytes? = nil) : String
      alg, enc = resolve_alg_enc(jwk, header_overrides)
      zip = zip_param(header_overrides)
      cek_len, iv_len = enc_params(enc)

      cek, encrypted_key, epk_json, gcmkw = generate_cek(jwk, alg, enc, cek_len, header_overrides)

      kid = (header_overrides.try(&.["kid"]?) || jwk["kid"]?).try(&.as_s?)
      protected_b64 = build_protected_header(alg, enc, zip, kid, epk_json, gcmkw, header_overrides)

      aad_b64 = aad.try { |bytes| Base64Url.encode(bytes) }
      content_aad = aad_b64 ? "#{protected_b64}.#{aad_b64}".to_slice : protected_b64.to_slice
      content = zip == "DEF" ? deflate_compress(plain_text.to_slice) : plain_text.to_slice
      iv = Random::Secure.random_bytes(iv_len)
      ciphertext, tag = enc_encrypt(enc, cek, iv, content, content_aad)

      String.build do |io|
        JSON.build(io) do |json|
          json.object do
            json.field "protected", protected_b64
            json.field "encrypted_key", Base64Url.encode(encrypted_key) unless encrypted_key.empty?
            json.field "aad", aad_b64 if aad_b64
            json.field "iv", Base64Url.encode(iv)
            json.field "ciphertext", Base64Url.encode(ciphertext)
            json.field "tag", Base64Url.encode(tag)
          end
        end
      end
    end

    # Decrypts a JWE JSON Serialization (RFC 7516 §7.2), either the Flattened
    # or General form.  For the general form with multiple recipients, iterates
    # until a recipient whose `encrypted_key` can be unwrapped with *jwk* is
    # found.  *algs* and *encs* restrict the algorithms as in `block_decrypt`.
    #
    # Raises `JOSE::Error` (an `ArgumentError`) if *json* is malformed or no
    # matching recipient exists.
    def self.json_decrypt(jwk : JWK, json : String, *,
                          algs : Array(String)? = nil, encs : Array(String)? = nil) : String
      decrypting do
        parsed = Header.parse_object(json, "JWE")
        protected_b64 = parsed["protected"]?.try(&.as_s) || ""
        unprotected_h = parsed["unprotected"]?.try(&.as_h)
        iv = Base64Url.decode(Header.string(parsed, "iv"))
        ciphertext = Base64Url.decode(Header.string(parsed, "ciphertext"))
        tag = Base64Url.decode(Header.string(parsed, "tag"))

        # RFC 7516 §5.2 step 13 — build AEAD AAD
        aad = if aad_b64 = parsed["aad"]?.try(&.as_s)
                "#{protected_b64}.#{aad_b64}".to_slice
              else
                protected_b64.to_slice
              end

        protected_h = protected_b64.empty? ? {} of String => JSON::Any : Header.decode(protected_b64)

        # General form has a "recipients" array; flattened form is a single entry.
        entries = parsed["recipients"]?.try(&.as_a) || [JSON::Any.new(parsed)]

        failure : Exception? = nil
        entries.each do |entry|
          header, encrypted_key = recipient(entry, unprotected_h, protected_h)
          alg, enc = accepted_algs(header, algs, encs)
          cek = begin
            unwrap_cek(jwk, alg, enc, header, encrypted_key)
          rescue
            next
          end

          # RSA1_5 only detects a foreign recipient here, so keep trying the others.
          plaintext = enc_decrypt(enc, cek, iv, ciphertext, tag, aad)
          return String.new(zip_param(header) ? deflate_decompress(plaintext) : plaintext)
        rescue ex
          failure ||= ex
        end

        raise(failure || Error.new("No matching recipient in JWE JSON"))
      end
    end

    # Encrypts *plain_text* using a PBES2 password-based key-wrap algorithm.
    #
    # *header_overrides* may include:
    # - `"alg"` — PBES2 variant; default is `"PBES2-HS512+A256KW"`
    # - `"enc"` — content-encryption algorithm; default is `"A256GCM"`
    # - `"p2c"` — PBKDF2 iteration count (integer) between `MIN_P2C` and `max_p2c`;
    #   default is `310000`
    # - Any other key — included verbatim in the protected header
    #
    # A random 16-byte salt input (`p2s`) is always generated and stored in
    # the protected header alongside `p2c`.
    def self.block_encrypt(password : String, plain_text : String,
                           header_overrides : Hash(String, JSON::Any)? = nil) : EncryptedBinary
      alg = header_overrides.try(&.["alg"]?.try(&.as_s)) || "PBES2-HS512+A256KW"
      enc = header_overrides.try(&.["enc"]?.try(&.as_s)) || "A256GCM"
      p2c = header_overrides.try(&.["p2c"]?.try(&.as_i)) || 310_000
      cek_len, iv_len = enc_params(enc)

      unless alg.starts_with?("PBES2-")
        raise ArgumentError.new("block_encrypt(password) requires a PBES2 alg, got: #{alg}")
      end
      unless MIN_P2C <= p2c <= max_p2c
        raise ArgumentError.new("PBES2 iteration count must be between #{MIN_P2C} and #{max_p2c} (JWE.max_p2c), got: #{p2c}")
      end

      p2s = Random::Secure.random_bytes(16)
      kek = JWA::PBES2.derive_key(password.to_slice, alg, p2s, p2c)
      cek = Random::Secure.random_bytes(cek_len)
      encrypted_key = JWA::AES_KW.wrap(kek, cek)

      protected_header = Base64Url.encode(
        String.build do |io|
          JSON.build(io) do |json|
            json.object do
              json.field "alg", alg
              json.field "enc", enc
              json.field "p2s", Base64Url.encode(p2s)
              json.field "p2c", p2c
              header_overrides.try &.each do |k, v|
                next if %w[alg enc p2s p2c].includes?(k)
                json.field k, v
              end
            end
          end
        end.to_slice
      )

      iv = Random::Secure.random_bytes(iv_len)
      aad = protected_header.to_slice
      zip = zip_param(header_overrides)
      content = zip == "DEF" ? deflate_compress(plain_text.to_slice) : plain_text.to_slice
      ciphertext, tag = enc_encrypt(enc, cek, iv, content, aad)

      assemble_compact(protected_header, encrypted_key, iv, ciphertext, tag)
    end

    # Decrypts a compact PBES2 JWE token using the given *password*.
    # Reads `alg`, `p2s`, and `p2c` from the protected header to reconstruct
    # the key-encryption key via PBKDF2, then unwraps the CEK and decrypts.
    # *algs* and *encs* restrict the algorithms as with a `JWK`.
    def self.block_decrypt(password : String, encrypted : String | EncryptedBinary, *,
                           algs : Array(String)? = nil, encs : Array(String)? = nil) : String
      decrypting do
        protected_header_b64, encrypted_key, iv, ciphertext, tag, header = parse_compact(encrypted)
        alg, enc = accepted_algs(header, algs, encs)
        raise Error.new("block_decrypt(password) requires a PBES2 alg, got: #{alg}") unless alg.starts_with?("PBES2-")
        zip = zip_param(header)

        p2s = Base64Url.decode(Header.string(header, "p2s"))
        raise Error.new("PBES2 salt must have at least 8 bytes") if p2s.size < 8
        p2c = header["p2c"]?.try(&.as_i64?) || raise Error.new("Missing or invalid \"p2c\"")
        raise Error.new("PBES2 iteration count #{p2c} exceeds JWE.max_p2c") if p2c > max_p2c
        raise Error.new("PBES2 iteration count must be positive") if p2c < 1

        # Checked before the expensive key derivation.
        cek_len, _ = enc_params(enc)
        check_wrapped_size(encrypted_key, cek_len + 8)
        kek = JWA::PBES2.derive_key(password.to_slice, alg, p2s, p2c.to_i)
        cek = JWA::AES_KW.unwrap(kek, encrypted_key)

        plaintext = enc_decrypt(enc, cek, iv, ciphertext, tag, protected_header_b64.to_slice)
        String.new(zip ? deflate_decompress(plaintext) : plaintext)
      end
    end

    # ── Peek helpers ──────────────────────────────────────────────────────────

    # Returns the decoded protected header from *compact* without decrypting.
    def self.peek_protected(compact : String) : Hash(String, JSON::Any)
      Header.decode(compact.split('.').first)
    end

    # Returns the wrapped CEK bytes from *compact*.
    def self.peek_encrypted_key(compact : String) : Bytes
      Base64Url.decode(Header.split(compact, 5, "JWE")[1])
    end

    # Returns the IV bytes from *compact*.
    def self.peek_iv(compact : String) : Bytes
      Base64Url.decode(Header.split(compact, 5, "JWE")[2])
    end

    # Returns the ciphertext bytes from *compact*.
    def self.peek_ciphertext(compact : String) : Bytes
      Base64Url.decode(Header.split(compact, 5, "JWE")[3])
    end

    # Returns the authentication tag bytes from *compact*.
    def self.peek_tag(compact : String) : Bytes
      Base64Url.decode(Header.split(compact, 5, "JWE")[4])
    end

    # ── Private helpers ───────────────────────────────────────────────────────

    private def self.generate_cek(
      jwk : JWK, alg : String, enc : String, cek_len : Int32,
      header_overrides : Hash(String, JSON::Any)?,
    ) : {Bytes, Bytes, Hash(String, JSON::Any)?, {Bytes, Bytes}?}
      cek : Bytes
      encrypted_key = Bytes.empty
      epk_json : Hash(String, JSON::Any)? = nil
      gcmkw : {Bytes, Bytes}? = nil

      case alg
      when "dir"
        cek = symmetric_key(jwk, "dir with #{enc}", cek_len)
      when "A128KW", "A192KW", "A256KW"
        cek = Random::Secure.random_bytes(cek_len)
        encrypted_key = JWA::AES_KW.wrap(symmetric_key(jwk, alg, kw_alg_key_len(alg)), cek)
      when "A128GCMKW", "A192GCMKW", "A256GCMKW"
        cek = Random::Secure.random_bytes(cek_len)
        kw_iv = Random::Secure.random_bytes(12)
        encrypted_key, kw_tag = JWA::AES_GCM.encrypt(symmetric_key(jwk, alg, kw_alg_key_len(alg)), kw_iv, cek, Bytes.empty)
        gcmkw = {kw_iv, kw_tag}
      when "ECDH-ES"
        # RFC 7518 §4.6.2: for direct key agreement the ConcatKDF algorithm ID
        # is the "enc" value, not the "alg" value.
        cek, epk_json = ecdh_es_derive(jwk, enc, cek_len * 8, header_overrides)
      when "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"
        kw_alg = alg[8..] # "A128KW" etc.
        kw_key_len = kw_alg_key_len(kw_alg)
        # RFC 7518 §4.6.2: for key wrapping, the ConcatKDF algorithm ID is the
        # full "alg" value (e.g. "ECDH-ES+A128KW"), not the stripped KW portion.
        derived, epk_json = ecdh_es_derive(jwk, alg, kw_key_len * 8, header_overrides)
        cek = Random::Secure.random_bytes(cek_len)
        encrypted_key = JWA::AES_KW.wrap(derived, cek)
      when "RSA-OAEP"
        cek = Random::Secure.random_bytes(cek_len)
        encrypted_key = rsa_encrypt(jwk, cek, :oaep_sha1)
      when "RSA-OAEP-256"
        cek = Random::Secure.random_bytes(cek_len)
        encrypted_key = rsa_encrypt(jwk, cek, :oaep_sha256)
      when "RSA1_5"
        cek = Random::Secure.random_bytes(cek_len)
        encrypted_key = rsa_encrypt(jwk, cek, :pkcs1)
      else
        raise ArgumentError.new("Unsupported JWE alg: #{alg}")
      end

      {cek, encrypted_key, epk_json, gcmkw}
    end

    private def self.build_protected_header(
      alg : String, enc : String, zip : String?,
      kid : String?, epk_json : Hash(String, JSON::Any)?,
      gcmkw : {Bytes, Bytes}?,
      header_overrides : Hash(String, JSON::Any)?,
    ) : String
      Base64Url.encode(
        String.build do |io|
          JSON.build(io) do |json|
            json.object do
              json.field "alg", alg
              json.field "enc", enc
              json.field "zip", zip if zip
              json.field "kid", kid if kid
              if epk_json
                json.field "epk" do
                  json.object do
                    epk_json.each { |k, v| json.field k, v }
                  end
                end
              end
              if kw = gcmkw
                json.field "iv", Base64Url.encode(kw[0])
                json.field "tag", Base64Url.encode(kw[1])
              end
              header_overrides.try &.each do |k, v|
                next if %w[alg enc zip kid epk iv tag].includes?(k)
                json.field k, v
              end
            end
          end
        end.to_slice
      )
    end

    private def self.assemble_compact(
      protected_header : String, encrypted_key : Bytes,
      iv : Bytes, ciphertext : Bytes, tag : Bytes,
    ) : EncryptedBinary
      EncryptedBinary.new(String.build do |io|
        io << protected_header
        io << '.'
        io << Base64Url.encode(encrypted_key)
        io << '.'
        io << Base64Url.encode(iv)
        io << '.'
        io << Base64Url.encode(ciphertext)
        io << '.'
        io << Base64Url.encode(tag)
      end)
    end

    private def self.parse_compact(
      encrypted : String | EncryptedBinary,
    ) : {String, Bytes, Bytes, Bytes, Bytes, Hash(String, JSON::Any)}
      compact = encrypted.is_a?(EncryptedBinary) ? encrypted.compact : encrypted
      parts = Header.split(compact, 5, "JWE")

      protected_b64 = parts[0]
      encrypted_key = Base64Url.decode(parts[1])
      iv = Base64Url.decode(parts[2])
      ciphertext = Base64Url.decode(parts[3])
      tag = Base64Url.decode(parts[4])
      header = Header.decode(protected_b64)
      check_crit(header)

      {protected_b64, encrypted_key, iv, ciphertext, tag, header}
    end

    # RFC 7516 §4.1.13 — no critical extensions are supported.
    private def self.check_crit(header : Hash(String, JSON::Any)) : Nil
      raise Error.new("Unsupported critical JWE header") unless Crit.understood?(header, [] of String)
    end

    # Reports every failure as `Error`, without leaving OpenSSL errors behind that
    # would be blamed on the next TLS operation of this thread.
    private def self.decrypting(& : -> String) : String
      yield
    rescue ex : Error
      raise ex
    rescue ex
      raise Error.new(ex.message, cause: ex)
    ensure
      LibCryptoJose.ERR_clear_error
    end

    # Returns the `alg` and `enc` of *header* if the caller accepts them.
    private def self.accepted_algs(header : Hash(String, JSON::Any), algs : Array(String)?,
                                   encs : Array(String)?) : {String, String}
      alg = Header.string(header, "alg")
      enc = Header.string(header, "enc")
      raise Error.new("JWE alg not allowed: #{alg}") if algs && !algs.includes?(alg)
      raise Error.new("JWE enc not allowed: #{enc}") if encs && !encs.includes?(enc)
      {alg, enc}
    end

    # Returns the merged header and the encrypted key of one JSON recipient.
    private def self.recipient(entry : JSON::Any, unprotected_h : Hash(String, JSON::Any)?,
                               protected_h : Hash(String, JSON::Any)) : {Hash(String, JSON::Any), Bytes}
      members = entry.as_h
      # Ascending precedence: per-recipient < unprotected < protected
      merged = {} of String => JSON::Any
      members["header"]?.try { |hdr| merged.merge!(hdr.as_h) }
      unprotected_h.try { |hdr| merged.merge!(hdr) }
      # RFC 7516 §4.1.3
      raise Error.new("\"zip\" must be in the protected header") if merged.has_key?("zip")
      merged.merge!(protected_h)
      check_crit(merged)
      {merged, Base64Url.decode(members["encrypted_key"]?.try(&.as_s) || "")}
    end

    # Returns the compression algorithm. `"DEF"` is the only one RFC 7516 defines.
    private def self.zip_param(header : Hash(String, JSON::Any)?) : String?
      return unless zip = header.try(&.["zip"]?)
      raise Error.new("Unsupported JWE zip: #{zip}") unless zip == "DEF"
      "DEF"
    end

    private def self.resolve_alg_enc(jwk : JWK, overrides : Hash(String, JSON::Any)?) : {String, String}
      alg = overrides.try(&.["alg"]?.try(&.as_s))
      enc = overrides.try(&.["enc"]?.try(&.as_s))

      # The key may be reserved for an algorithm, with `dir` for an "enc".
      if alg.nil? && (key_alg = jwk["alg"]?.try(&.as_s?))
        if ENC_PARAMS.has_key?(key_alg)
          alg = "dir"
          enc ||= key_alg
        else
          alg = key_alg
        end
      end

      alg ||= default_alg(jwk)
      enc ||= alg == "dir" ? dir_enc(jwk.key_bytes.size) : "A256GCM"
      unless jwk.permits?("enc", alg, enc)
        raise ArgumentError.new("The \"use\" or \"alg\" of the key does not permit encrypting with #{alg}")
      end
      {alg, enc}
    end

    private def self.default_alg(jwk : JWK) : String
      case jwk.kty
      when "EC"  then "ECDH-ES+A256KW"
      when "RSA" then "RSA-OAEP"
      when "oct"
        case jwk.key_bytes.size
        when 16 then "A128KW"
        when 24 then "A192KW"
        when 32 then "A256KW"
        else         "dir"
        end
      when "OKP" then raise ArgumentError.new("OKP keys are for JWS only")
      else            raise ArgumentError.new("Cannot infer alg for kty=#{jwk.kty}")
      end
    end

    # Returns the `enc` a key of *size* bytes can be used with directly.
    private def self.dir_enc(size : Int32) : String
      case size
      when 16 then "A128GCM"
      when 24 then "A192GCM"
      when 32 then "A256GCM"
      when 48 then "A192CBC-HS384"
      when 64 then "A256CBC-HS512"
      else         raise ArgumentError.new("No JWE enc for a symmetric key of #{size} bytes")
      end
    end

    # Returns the bytes of *jwk*, which must be exactly *size* long.
    private def self.symmetric_key(jwk : JWK, usage : String, size : Int32) : Bytes
      key = jwk.key_bytes
      raise ArgumentError.new("#{usage} requires a #{size}-byte key (got #{key.size})") unless key.size == size
      key
    end

    # The size of a wrapped CEK is known. Unwrapping takes time proportional to it,
    # so an oversized one must be refused first.
    private def self.check_wrapped_size(encrypted_key : Bytes, size : Int32) : Nil
      return if encrypted_key.size == size
      raise Error.new("JWE encrypted key must be #{size} bytes (got #{encrypted_key.size})")
    end

    # Returns {cek_len, iv_len} for a given enc algorithm.
    private def self.enc_params(enc : String) : {Int32, Int32}
      ENC_PARAMS[enc]? || raise ArgumentError.new("Unsupported JWE enc: #{enc}")
    end

    private def self.kw_alg_key_len(kw_alg : String) : Int32
      case kw_alg
      when "A128KW", "A128GCMKW" then 16
      when "A192KW", "A192GCMKW" then 24
      when "A256KW", "A256GCMKW" then 32
      else                            raise ArgumentError.new("Unknown KW alg: #{kw_alg}")
      end
    end

    # Unwraps the Content Encryption Key for a single recipient.
    # *header* is the merged header map that provides algorithm-specific
    # parameters (e.g. `"epk"` for ECDH-ES, `"iv"`/`"tag"` for GCMKW).
    private def self.unwrap_cek(jwk : JWK, alg : String, enc : String,
                                header : Hash(String, JSON::Any),
                                encrypted_key : Bytes) : Bytes
      unless jwk.permits?("enc", alg, enc)
        raise Error.new("The \"use\" or \"alg\" of the key does not permit decrypting #{alg}")
      end
      cek_len, _ = enc_params(enc)

      cek = case alg
            when "dir"
              check_wrapped_size(encrypted_key, 0)
              symmetric_key(jwk, "dir with #{enc}", cek_len)
            when "A128KW", "A192KW", "A256KW"
              check_wrapped_size(encrypted_key, cek_len + 8)
              JWA::AES_KW.unwrap(symmetric_key(jwk, alg, kw_alg_key_len(alg)), encrypted_key)
            when "A128GCMKW", "A192GCMKW", "A256GCMKW"
              check_wrapped_size(encrypted_key, cek_len)
              kw_iv = Base64Url.decode(Header.string(header, "iv"))
              kw_tag = Base64Url.decode(Header.string(header, "tag"))
              JWA::AES_GCM.decrypt(symmetric_key(jwk, alg, kw_alg_key_len(alg)), kw_iv, encrypted_key, kw_tag, Bytes.empty)
            when "ECDH-ES"
              check_wrapped_size(encrypted_key, 0)
              ecdh_es_unwrap(jwk, header, enc, cek_len * 8)
            when "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"
              check_wrapped_size(encrypted_key, cek_len + 8)
              derived = ecdh_es_unwrap(jwk, header, alg, kw_alg_key_len(alg[8..]) * 8)
              JWA::AES_KW.unwrap(derived, encrypted_key)
            when "RSA-OAEP"
              rsa_decrypt(jwk, encrypted_key, :oaep_sha1)
            when "RSA-OAEP-256"
              rsa_decrypt(jwk, encrypted_key, :oaep_sha256)
            when "RSA1_5"
              rsa1_5_unwrap(jwk, encrypted_key, cek_len)
            else
              raise Error.new("Unsupported JWE alg: #{alg}")
            end
      raise Error.new("JWE content encryption key has the wrong size for #{enc}") unless cek.size == cek_len
      cek
    end

    # RFC 7516 §11.5: a decryption failure must be indistinguishable from a wrong
    # key (padding oracle), so continue with a random CEK and let the
    # authentication tag check fail instead.
    private def self.rsa1_5_unwrap(jwk : JWK, encrypted_key : Bytes, cek_len : Int32) : Bytes
      fallback = Random::Secure.random_bytes(cek_len)
      raise ArgumentError.new("RSA1_5 requires a private RSA key") unless jwk.kty == "RSA" && jwk.private?
      rsa = jwk.rsa_raw_key
      begin
        cek = JWA::RSA_KW.decrypt(rsa, encrypted_key, :pkcs1)
        cek.size == cek_len ? cek : fallback
      rescue
        fallback
      ensure
        LibCryptoJose.RSA_free(rsa)
      end
    end

    # Returns {cek, epk_json_map} for ECDH-ES alg variants (encryption side).
    private def self.ecdh_es_derive(jwk : JWK, alg : String, key_bits : Int32,
                                    header : Hash(String, JSON::Any)?) : {Bytes, Hash(String, JSON::Any)}
      recipient_pub = jwk.ec_public_key
      begin
        crv = jwk["crv"].as_s
        nid = JWA::ECDH_ES.nid_for_crv(crv)
        ephemeral = JWA::ECDH_ES.generate_ephemeral(nid)
        begin
          shared = JWA::ECDH_ES.compute_shared_secret(ephemeral, recipient_pub)
          derived = JWA::ECDH_ES.derive_key(shared, alg, key_bits, party_info(header, "apu"), party_info(header, "apv"))

          pub_bytes = JWA::ECDH_ES.public_key_bytes(ephemeral)
          field_size = JWA::ECDH_ES.ec_field_size(ephemeral)
          epk_x = pub_bytes[1, field_size]
          epk_y = pub_bytes[1 + field_size, field_size]

          epk_map = JSON.parse({
            "kty" => "EC",
            "crv" => crv,
            "x"   => Base64Url.encode(epk_x),
            "y"   => Base64Url.encode(epk_y),
          }.to_json).as_h

          {derived, epk_map}
        ensure
          LibCrypto.ec_key_free(ephemeral)
        end
      ensure
        LibCrypto.ec_key_free(recipient_pub)
      end
    end

    # Returns derived key for ECDH-ES (decryption side) using header["epk"].
    private def self.ecdh_es_unwrap(jwk : JWK, header : Hash(String, JSON::Any),
                                    alg : String, key_bits : Int32) : Bytes
      epk_map = header["epk"].as_h
      epk_jwk = JWK.from_map(epk_map)
      ephemeral_pub = epk_jwk.ec_public_key
      begin
        recipient_priv = jwk.ec_private_key
        begin
          shared = JWA::ECDH_ES.compute_shared_secret(recipient_priv, ephemeral_pub)
          JWA::ECDH_ES.derive_key(shared, alg, key_bits, party_info(header, "apu"), party_info(header, "apv"))
        ensure
          LibCrypto.ec_key_free(recipient_priv)
        end
      ensure
        LibCrypto.ec_key_free(ephemeral_pub)
      end
    end

    # Decodes the PartyUInfo / PartyVInfo header (RFC 7518 §4.6.1.2, §4.6.1.3).
    private def self.party_info(header : Hash(String, JSON::Any)?, name : String) : Bytes
      header.try(&.[name]?).try { |value| Base64Url.decode(value.as_s) } || Bytes.empty
    end

    private def self.enc_encrypt(enc : String, cek : Bytes, iv : Bytes,
                                 plaintext : Bytes, aad : Bytes) : {Bytes, Bytes}
      case enc
      when "A128GCM", "A192GCM", "A256GCM"
        JWA::AES_GCM.encrypt(cek, iv, plaintext, aad)
      when "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"
        JWA::AES_CBC_HMAC.encrypt(cek, iv, plaintext, aad)
      else
        raise ArgumentError.new("Unsupported enc: #{enc}")
      end
    end

    private def self.enc_decrypt(enc : String, cek : Bytes, iv : Bytes,
                                 ciphertext : Bytes, tag : Bytes, aad : Bytes) : Bytes
      case enc
      when "A128GCM", "A192GCM", "A256GCM"
        JWA::AES_GCM.decrypt(cek, iv, ciphertext, tag, aad)
      when "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"
        JWA::AES_CBC_HMAC.decrypt(cek, iv, ciphertext, tag, aad)
      else
        raise ArgumentError.new("Unsupported enc: #{enc}")
      end
    end

    private def self.rsa_encrypt(jwk : JWK, plaintext : Bytes, mode : Symbol) : Bytes
      rsa = jwk.rsa_raw_key
      begin
        JWA::RSA_KW.encrypt(rsa, plaintext, mode)
      ensure
        LibCryptoJose.RSA_free(rsa)
      end
    end

    private def self.rsa_decrypt(jwk : JWK, ciphertext : Bytes, mode : Symbol) : Bytes
      rsa = jwk.rsa_raw_key
      begin
        JWA::RSA_KW.decrypt(rsa, ciphertext, mode)
      ensure
        LibCryptoJose.RSA_free(rsa)
      end
    end

    private def self.deflate_compress(data : Bytes) : Bytes
      io = IO::Memory.new
      Compress::Deflate::Writer.open(io, &.write(data))
      io.to_slice
    end

    private def self.deflate_decompress(data : Bytes) : Bytes
      out_io = IO::Memory.new
      Compress::Deflate::Reader.open(IO::Memory.new(data)) { |rdr| IO.copy(rdr, out_io, max_inflated_size.to_i64 + 1) }
      raise ArgumentError.new("Decompressed JWE payload exceeds JWE.max_inflated_size") if out_io.size > max_inflated_size
      out_io.to_slice
    end
  end
end
