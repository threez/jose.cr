require "../spec_helper"

private def json(value) : JSON::Any
  JSON.parse(value.to_json)
end

private def b64(data) : String
  JOSE::Base64Url.encode(data.to_slice)
end

# Regression specs for the hardening done in 1.4.0.
describe "hardening" do
  describe "AES-CBC-HMAC IV length" do
    {"dir" => 32, "A256KW" => 32}.each do |alg, size|
      it "rejects ciphertext blocks moved into the IV (#{alg})" do
        jwk = generate_oct_jwk(size)
        token = jwk.block_encrypt("0123456789abcdef" * 4, {"alg" => json(alg), "enc" => json("A128CBC-HS256")})
        parts = token.compact.split('.')
        iv, ciphertext = token.peek_iv, token.peek_ciphertext
        (1..3).each do |blocks|
          parts[2] = b64(iv + ciphertext[0, 16 * blocks])
          parts[3] = b64(ciphertext[16 * blocks..])
          expect_raises(JOSE::Error, /IV must be 16 bytes/) { jwk.block_decrypt(parts.join('.')) }
        end
      end
    end

    it "is enforced by the primitive when encrypting, too" do
      expect_raises(ArgumentError, /IV/) { JOSE::JWA::AES_CBC_HMAC.encrypt(Bytes.new(32), Bytes.new(32), "x".to_slice, Bytes.empty) }
      expect_raises(ArgumentError, /IV/) { JOSE::JWA::AES_GCM.encrypt(Bytes.new(16), Bytes.new(16), "x".to_slice, Bytes.empty) }
    end
  end

  describe "HMAC key size (RFC 7518 §3.2)" do
    it "never accepts an empty key" do
      expect_raises(ArgumentError, /empty/) { JOSE::JWK.from_oct(Bytes.empty) }
      empty = JOSE::JWK.from_binary(%({"kty":"oct","k":""}))
      expect_raises(ArgumentError, /at least 32 bytes/) { empty.sign("x") }

      input = "#{b64(%({"alg":"HS256"}))}.#{b64("{}")}"
      forged = "#{input}.#{b64(OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, Bytes.empty, input))}"
      begin
        JOSE::JWS.allow_short_hmac_keys = true
        expect_raises(ArgumentError) { empty.verify(forged) }
        expect_raises(ArgumentError) { JOSE::JWT.verify_strict(empty, ["HS256"], forged) }
      ensure
        JOSE::JWS.allow_short_hmac_keys = false
      end
    end

    it "requires a key as long as the hash" do
      {"HS256" => 32, "HS384" => 48, "HS512" => 64}.each do |alg, size|
        header = {"alg" => json(alg)}
        jwk = generate_oct_jwk(size)
        jwk.verify(jwk.sign("x", header)).should eq({true, "x"})
        expect_raises(ArgumentError, /at least #{size} bytes/) { generate_oct_jwk(size - 1).sign("x", header) }
      end
    end

    it "reports a key too short for any algorithm, but not an algorithm chosen by the token" do
      token = generate_oct_jwk(64).sign("x", {"alg" => json("HS512")})
      generate_oct_jwk(32).verify(token).should eq({false, "x"})
      expect_raises(ArgumentError, /at least 32 bytes/) { generate_oct_jwk(31).verify(token) }
      expect_raises(ArgumentError, /at least 32 bytes/) do
        JOSE::JWS.verify_json(generate_oct_jwk(31), JOSE::JWS.sign_json(generate_oct_jwk(32), "x"))
      end
    end

    it "can be relaxed for legacy secrets" do
      jwk = JOSE::JWK.from_oct("legacy".to_slice)
      begin
        JOSE::JWS.allow_short_hmac_keys = true
        jwk.verify(jwk.sign("x")).should eq({true, "x"})
      ensure
        JOSE::JWS.allow_short_hmac_keys = false
      end
    end
  end

  describe "alg and use of a JWK (RFC 7517 §4.2, §4.4)" do
    it "signs with the alg of the key" do
      jwk = generate_rsa_jwk.with(alg: "PS256")
      signed = jwk.sign("x")
      signed.peek_protected["alg"].should eq("PS256")
      jwk.verify(signed).should eq({true, "x"})
    end

    it "refuses any other signature alg" do
      plain = generate_oct_jwk(64)
      jwk = plain.with(alg: "HS512")
      expect_raises(ArgumentError, /does not permit/) { jwk.sign("x", {"alg" => json("HS256")}) }
      jwk.verify(plain.sign("x")).should eq({false, "x"})
      JOSE::JWS.verify_json(jwk, JOSE::JWS.sign_json(plain, "x")).should eq({false, "x"})
    end

    it "encrypts with the alg of the key and refuses any other" do
      plain = generate_rsa_jwk
      jwk = plain.with(alg: "RSA-OAEP-256")
      token = jwk.block_encrypt("x")
      token.peek_protected["alg"].should eq("RSA-OAEP-256")
      jwk.block_decrypt(token).should eq("x")
      rsa15 = plain.block_encrypt("x", {"alg" => json("RSA1_5")})
      expect_raises(JOSE::Error, /does not permit/) { jwk.block_decrypt(rsa15) }
      expect_raises(ArgumentError, /does not permit/) { jwk.block_encrypt("x", {"alg" => json("RSA1_5")}) }
    end

    it "accepts an enc value as alg for dir (RFC 7520 §3.6)" do
      jwk = generate_oct_jwk(32).with(alg: "A256GCM", use: "enc")
      token = jwk.block_encrypt("x")
      token.peek_protected["alg"].should eq("dir")
      jwk.block_decrypt(token).should eq("x")
    end

    it "keeps signing and encryption keys apart" do
      plain = JOSE::JWK.generate_key_ec
      sig, enc = plain.with(use: "sig"), plain.with(use: "enc")
      sig.verify(sig.sign("x")).should eq({true, "x"})
      enc.block_decrypt(enc.block_encrypt("x")).should eq("x")
      expect_raises(ArgumentError, /does not permit/) { enc.sign("x") }
      enc.verify(sig.sign("x")).should eq({false, "x"})
      expect_raises(ArgumentError, /does not permit/) { sig.block_encrypt("x") }
      expect_raises(JOSE::Error, /does not permit/) { sig.block_decrypt(enc.block_encrypt("x")) }
    end

    it "accepts the RFC 9864 name for EdDSA" do
      jwk = JOSE::JWK.generate_key_okp.with(alg: "Ed25519")
      jwk.verify(jwk.sign("x")).should eq({true, "x"})
    end
  end

  describe "algorithm allowlists" do
    it "restricts JWS" do
      jwk = generate_oct_jwk(64)
      signed = jwk.sign("x")
      jwk.verify(signed, algs: ["HS256"]).should eq({true, "x"})
      jwk.verify(signed, algs: ["HS512"]).should eq({false, "x"})
      JOSE::JWS.verify_json(jwk, JOSE::JWS.sign_json(jwk, "x"), algs: ["HS512"]).should eq({false, "x"})
      JOSE::JWS.verify_detached(jwk, signed.detach, "x", algs: ["HS512"]).should eq({false, "x"})
    end

    it "restricts JWE" do
      jwk = generate_rsa_jwk
      header = {"alg" => json("RSA1_5"), "enc" => json("A128GCM")}
      compact = jwk.block_encrypt("{}", header)
      jwk.block_decrypt(compact, algs: ["RSA1_5"], encs: ["A128GCM"]).should eq("{}")
      expect_raises(JOSE::Error, /alg not allowed/) { jwk.block_decrypt(compact, algs: ["RSA-OAEP"]) }
      expect_raises(JOSE::Error, /enc not allowed/) { jwk.block_decrypt(compact, encs: ["A256GCM"]) }
      expect_raises(JOSE::Error, /alg not allowed/) { JOSE::JWT.decrypt(jwk, compact, algs: ["RSA-OAEP"]) }
      expect_raises(JOSE::Error, /alg not allowed/) do
        JOSE::JWE.json_decrypt(jwk, JOSE::JWE.json_encrypt(jwk, "x", header), algs: ["RSA-OAEP"])
      end
    end
  end

  describe "JWK.from_pem" do
    encrypted = {
      "PKCS#8" => <<-PEM,
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCf0jQQHS+Tkw46tVNc
        J4hoAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBAgQQZYU1l4f/IfQCKKJL
        DcPYxwSBkLcC7XP7Ai7VtOHNjyUlx3xwUvIpXN02BlQDhQyK5v4S010CvPr1IZTp
        IJ4f7HCYHSrbPr24z97VM+8w+P0rqBU40KwQM6+6P83CFf4PmC2Hb4tAvVxazau2
        dpgPFIdNOMVoDHPIXmY43474rxgOIanVux0P3B1zp8t7vKlt+dPwaf4WUwKAAKfS
        gQ8DPkI96A==
        -----END ENCRYPTED PRIVATE KEY-----
        PEM
      "SEC 1" => <<-PEM,
        -----BEGIN EC PRIVATE KEY-----
        Proc-Type: 4,ENCRYPTED
        DEK-Info: AES-128-CBC,1B39FA6F0D206FD6193FDB44146297C0

        iqz8CJ4Ms9pKzJFemAP6oAg0D/fFMCdPdxmELGvtyKfHiS1FHi+JqggetL51t1LE
        UU1GW+5CMpI/2j1mk8WvZoewJCZwc0ZOlriF93PHh1xhEsIeoUuQH5AOk4ZPbEgS
        PMIS/Xi7x/CiMBNiQ2P8WCX2Vzox9dyuPZdDiDdJms0=
        -----END EC PRIVATE KEY-----
        PEM
    }

    it "decrypts with a password and never prompts without one" do
      encrypted.each_value do |pem|
        jwk = JOSE::JWK.from_pem(pem, password: "secret")
        jwk.private?.should be_true
        jwk.verify(jwk.sign("x")).should eq({true, "x"})
        # Would block on the terminal (or stdin) when prompting.
        expect_raises(ArgumentError, /missing or wrong password/) { JOSE::JWK.from_pem(pem) }
        expect_raises(ArgumentError, /missing or wrong password/) { JOSE::JWK.from_pem(pem, password: "wrong") }
        LibCrypto.err_get_error.should eq(0)
      end
    end

    it "round-trips Ed25519" do
      jwk = JOSE::JWK.generate_key_okp
      JOSE::JWK.from_pem(jwk.to_pem).should eq(jwk)
      JOSE::JWK.from_pem(jwk.to_public.to_pem).should eq(jwk.to_public)
    end

    it "rejects key types that are not supported" do
      x25519 = <<-PEM
        -----BEGIN PRIVATE KEY-----
        MC4CAQAwBQYDK2VuBCIEIKBteGgvkrRMF47wI6xoRv9h5yw1PHaxZnTA7dFqtNZY
        -----END PRIVATE KEY-----
        PEM
      secp256k1 = <<-PEM
        -----BEGIN EC PRIVATE KEY-----
        MHQCAQEEIAhWqVQSOjwOHOjMHsxniOJmgtCzg9U0OsHgz962lLX0oAcGBSuBBAAK
        oUQDQgAE54PJip2VToikP2XJsvt1OuvH6kToU6mwmCE9/RnD/PihlthgDYh229e0
        uB+dZDwwHJFW66d/7UFZ/fM8C0t9qA==
        -----END EC PRIVATE KEY-----
        PEM
      expect_raises(ArgumentError, /Could not parse PEM/) { JOSE::JWK.from_pem(x25519) }
      expect_raises(ArgumentError, /Unsupported EC curve/) { JOSE::JWK.from_pem(secp256k1) }
      expect_raises(ArgumentError, /Could not parse PEM/) { JOSE::JWK.from_pem("") }
    end
  end

  it "signs and verifies the Ed25519 example of RFC 8037 Appendix A.4" do
    jwk = JOSE::JWK.from_binary(%({"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}))
    token = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
    jwk.sign("Example of Ed25519 signing").compact.should eq(token)
    jwk.to_public.verify(token).should eq({true, "Example of Ed25519 signing"})
  end

  describe "JWT.verify_strict" do
    jwk = generate_oct_jwk(32)
    strict = ->(token : String) { JOSE::JWT.verify_strict(jwk, ["HS256"], token) }

    it "returns false for malformed tokens" do
      signed = jwk.sign("{}").compact
      header, _, sig = signed.split('.')
      [
        "", "..", "a.b.c", "a.b", "#{signed}.x", "!!!.e30.AA", "bnVsbA.e30.AA", "e30.e30.", "#{b64("[1]")}.e30.AA",
        "#{header}.#{b64("not json")}.#{sig}", "#{header}.#{b64("[1]")}.#{sig}", "#{b64(%({"alg":1}))}.e30.AA",
        "#{b64(%({"alg":"HS256","b64":"no"}))}.e30.AA", "#{b64(Bytes[0x7b, 0xff, 0x7d])}.e30.AA",
      ].each { |token| strict.call(token)[0].should be_false }
      strict.call(jwk.sign("[1]").compact)[0].should be_false
    end

    it "returns false for claims of the wrong type" do
      [%({"exp":"soon"}), %({"exp":null}), %({"exp":1e30}), %({"nbf":[]}), %({"exp":9223372036854775807})].each do |claims|
        strict.call(jwk.sign(claims).compact)[0].should be_false
      end
      JOSE::JWT.verify_strict(jwk, ["HS256"], jwk.sign(%({"iss":1})), iss: "x")[0].should be_false
      JOSE::JWT.verify_strict(jwk, ["HS256"], jwk.sign(%({"aud":[1]})), aud: "x")[0].should be_false
      JOSE::JWT.verify_strict(jwk, ["HS256"], jwk.sign("{}", {"typ" => json(1)}), typ: "JWT")[0].should be_false
    end

    it "rejects an audience the caller did not name (RFC 7519 §4.1.3)" do
      signed = jwk.sign(%({"aud":"other-service"}))
      JOSE::JWT.verify_strict(jwk, ["HS256"], signed)[0].should be_false
      JOSE::JWT.verify_strict(jwk, ["HS256"], signed, aud: "other-service")[0].should be_true
      JOSE::JWT.verify_strict(jwk, ["HS256"], signed, validate_aud: false)[0].should be_true
      JOSE::JWT.verify_strict(jwk, ["HS256"], signed, validate_claims: false)[0].should be_true
    end

    it "can require claims" do
      signed = jwk.sign(%({"sub":"alice"}))
      JOSE::JWT.verify_strict(jwk, ["HS256"], signed, required: ["sub"])[0].should be_true
      JOSE::JWT.verify_strict(jwk, ["HS256"], signed, required: ["sub", "exp"])[0].should be_false
    end

    it "tolerates clock differences up to leeway" do
      jwt = JOSE::JWT.new
      jwt.exp = Time.utc - 30.seconds
      late = JOSE::JWT.sign(jwk, jwt)
      jwt.exp = nil
      jwt.nbf = Time.utc + 30.seconds
      early = JOSE::JWT.sign(jwk, jwt)
      [late, early].each do |signed|
        JOSE::JWT.verify_strict(jwk, ["HS256"], signed)[0].should be_false
        JOSE::JWT.verify_strict(jwk, ["HS256"], signed, leeway: 10.seconds)[0].should be_false
        JOSE::JWT.verify_strict(jwk, ["HS256"], signed, leeway: 1.minute)[0].should be_true
      end
    end
  end

  describe "symmetric key sizes (RFC 7518 §4, §5)" do
    it "must match the algorithm" do
      {"A128KW" => 16, "A192KW" => 24, "A256KW" => 32, "A128GCMKW" => 16, "A192GCMKW" => 24, "A256GCMKW" => 32}.each do |alg, size|
        header = {"alg" => json(alg)}
        jwk = generate_oct_jwk(size)
        jwk.block_decrypt(jwk.block_encrypt("x", header)).should eq("x")
        wrong = generate_oct_jwk(size == 32 ? 16 : 32)
        expect_raises(ArgumentError, /requires a #{size}-byte key/) { wrong.block_encrypt("x", header) }
        expect_raises(JOSE::Error, /requires a #{size}-byte key/) { wrong.block_decrypt(jwk.block_encrypt("x", header)) }
      end
    end

    it "must match enc with dir, and choose it by default" do
      dir = {"alg" => json("dir")}
      {16 => "A128GCM", 24 => "A192GCM", 32 => "A256GCM", 48 => "A192CBC-HS384", 64 => "A256CBC-HS512"}.each do |size, enc|
        jwk = generate_oct_jwk(size)
        token = jwk.block_encrypt("x", dir)
        token.peek_protected["enc"].should eq(enc)
        jwk.block_decrypt(token).should eq("x")
      end
      generate_oct_jwk(64).block_encrypt("x").peek_protected["alg"].should eq("dir")
      expect_raises(ArgumentError, /requires a 16-byte key/) { generate_oct_jwk(32).block_encrypt("x", dir.merge({"enc" => json("A128GCM")})) }
      expect_raises(ArgumentError, /No JWE enc/) { generate_oct_jwk(20).block_encrypt("x") }
    end

    it "refuses an encrypted key of the wrong size before unwrapping it" do
      jwk = generate_oct_jwk(32)
      parts = jwk.block_encrypt("x").compact.split('.')
      parts[1] = b64(Bytes.new(8 * 1024))
      expect_raises(JOSE::Error, /encrypted key must be 40 bytes/) { jwk.block_decrypt(parts.join('.')) }
      direct = jwk.block_encrypt("x", {"alg" => json("dir")}).compact.split('.')
      direct[1] = "AAAA"
      expect_raises(JOSE::Error, /encrypted key must be 0 bytes/) { jwk.block_decrypt(direct.join('.')) }
    end
  end

  describe "printing" do
    it "interpolates tokens as their compact form" do
      jwk = generate_oct_jwk(32)
      signed = jwk.sign("x")
      "Bearer #{signed}".should eq("Bearer #{signed.compact}")
    end

    it "never shows key material" do
      [generate_oct_jwk(32), JOSE::JWK.generate_key_ec, generate_rsa_jwk, JOSE::JWK.generate_key_okp].each do |jwk|
        secret = jwk[jwk.kty == "oct" ? "k" : "d"].as_s
        [jwk.to_s, jwk.inspect, jwk.pretty_inspect, JOSE::JWKS.new([jwk]).inspect, {jwk => 1}.inspect].each do |text|
          text.should_not contain(secret)
          text.should contain("kty=#{jwk.kty}")
        end
        jwk.to_binary.should contain(secret)
      end
      JOSE::JWK.generate_key_ec.with(kid: "a").to_public.inspect.should eq("#<JOSE::JWK kty=EC crv=P-256 kid=a public>")
    end

    it "reports symmetric keys as private" do
      generate_oct_jwk(32).private?.should be_true
      generate_oct_jwk(32).public?.should be_false
    end
  end

  describe "base64url" do
    it "accepts one spelling per token" do
      jwk = generate_oct_jwk(32)
      signed = jwk.sign("x").compact
      last = "AEIMQUYcgkosw048".index!(signed[-1])
      swapped = signed.rchop + "BFJNRVZdhlptx159"[last]
      jwk.verify(signed)[0].should be_true
      ["#{signed}=", "#{signed}\n", swapped].each { |token| jwk.verify(token)[0].should be_false }

      ["+/+/", "AA==", "AA\n", "AB", "A", "A A"].each do |str|
        expect_raises(JOSE::Error) { JOSE::Base64Url.decode(str) }
      end
      JOSE::Base64Url.decode("-_-_").should eq(Base64.decode("+/+/"))
      JOSE::Base64Url.decode("").should be_empty
    end

    it "still tolerates padding in keys" do
      jwk = generate_oct_jwk(32)
      padded = JOSE::JWK.from_map(jwk.map, k: "#{jwk["k"].as_s}=")
      padded.verify(jwk.sign("x")).should eq({true, "x"})
      broken = JOSE::JWK.from_map(jwk.map, k: "!")
      expect_raises(ArgumentError, /"k"/) { broken.sign("x") }
    end
  end

  describe "bad entries among good ones" do
    it "are skipped by verify_json" do
      jwk = generate_oct_jwk(32)
      good = JSON.parse(JOSE::JWS.sign_json(jwk, "hello"))
      bad = [json(1), json({} of String => String), json({"protected" => "!!!", "signature" => "AA"}),
             json({"protected" => good["protected"].as_s, "signature" => "!!!"}),
             json({"protected" => b64(%({"alg":"nope"})), "signature" => "AA"})]
      signatures = bad + [json({"protected" => good["protected"].as_s, "signature" => good["signature"].as_s})]
      JOSE::JWS.verify_json(jwk, {"payload" => good["payload"], "signatures" => signatures}.to_json).should eq({true, "hello"})
      JOSE::JWS.verify_json(jwk, {"payload" => good["payload"], "signatures" => bad}.to_json).should eq({false, "hello"})
      ["", "[]", "{}", %({"payload":1}), %({"payload":"","signatures":1})].each do |text|
        expect_raises(JOSE::Error) { JOSE::JWS.verify_json(jwk, text) }
      end
    end

    it "are skipped by json_decrypt" do
      jwk = generate_oct_jwk(32)
      token = JSON.parse(JOSE::JWE.json_encrypt(jwk, "hello")).as_h
      token["recipients"] = json([1, {"encrypted_key" => "!"}, {"encrypted_key" => token.delete("encrypted_key")}])
      JOSE::JWE.json_decrypt(jwk, token.to_json).should eq("hello")
    end

    it "are skipped by JWKS" do
      jwks = JOSE::JWKS.from_binary(%({"keys":[1,null,{"kty":1},{"kty":"oct","k":"AA","kid":1},{"kty":"oct","k":"AQ","kid":"x"}]}))
      jwks.size.should eq(2)
      jwks["x"]["k"].should eq("AQ")
      jwks["y"]?.should be_nil
      jwks.remove("x").size.should eq(1)
    end
  end

  describe "key parameters" do
    it "does not count leading zeros of an RSA modulus" do
      jwk = generate_rsa_jwk
      half = JOSE::Base64Url.decode(jwk["n"].as_s)[0, 128]
      small = JOSE::JWK.from_map(jwk.to_public.map, n: b64(Bytes.new(128) + half))
      expect_raises(ArgumentError, /got 1024/) { small.verify(jwk.sign("x")) }
      padded = JOSE::JWK.from_map(jwk.map, n: b64(Bytes[0] + JOSE::Base64Url.decode(jwk["n"].as_s)))
      padded.verify(jwk.sign("x")).should eq({true, "x"})
    end

    it "rejects EC coordinates longer than the field" do
      jwk = JOSE::JWK.generate_key_ec
      x = JOSE::Base64Url.decode(jwk["x"].as_s)
      y = JOSE::Base64Url.decode(jwk["y"].as_s)
      [{b64(Bytes[4] + x), b64(y)}, {"", b64(Bytes[4] + x + y)}].each do |(long_x, long_y)|
        bad = JOSE::JWK.from_map(jwk.to_public.map, x: long_x, y: long_y)
        expect_raises(ArgumentError, /too long/) { bad.verify(jwk.sign("x")) }
      end
    end
  end

  it "requires crit for an unencoded payload (RFC 7797 §6)" do
    jwk = generate_oct_jwk(32)
    header = b64(%({"alg":"HS256","b64":false}))
    sig = b64(OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, jwk.key_bytes, "#{header}.raw"))
    jwk.verify("#{header}.raw.#{sig}").should eq({false, "raw"})
    JOSE::JWS.verify_json(jwk, {"payload" => "raw", "protected" => header, "signature" => sig}.to_json).should eq({false, "raw"})
  end

  describe "zip" do
    it "refuses unknown algorithms" do
      jwk = generate_oct_jwk(32)
      expect_raises(ArgumentError, /zip/) { jwk.block_encrypt("x", {"zip" => json("GZIP")}) }
    end

    it "must be integrity protected (RFC 7516 §4.1.3)" do
      jwk = generate_oct_jwk(32)
      token = JSON.parse(JOSE::JWE.json_encrypt(jwk, "x")).as_h
      expect_raises(JOSE::Error, /zip/) { JOSE::JWE.json_decrypt(jwk, token.merge({"unprotected" => json({"zip" => "DEF"})}).to_json) }
      expect_raises(JOSE::Error, /zip/) { JOSE::JWE.json_decrypt(jwk, token.merge({"header" => json({"zip" => "DEF"})}).to_json) }
    end
  end

  it "omits an empty encrypted_key from JSON (RFC 7516 §7.2.1)" do
    {generate_oct_jwk(32) => "dir", JOSE::JWK.generate_key_ec => "ECDH-ES"}.each do |jwk, alg|
      token = JOSE::JWE.json_encrypt(jwk, "x", {"alg" => json(alg)})
      JSON.parse(token).as_h.has_key?("encrypted_key").should be_false
      JOSE::JWE.json_decrypt(jwk, token).should eq("x")
    end
  end

  it "bounds the PBES2 parameters" do
    [-1, 0, 999, JOSE::JWE.max_p2c + 1].each do |p2c|
      expect_raises(ArgumentError, /iteration count/) { JOSE::JWE.block_encrypt("pw", "x", {"p2c" => json(p2c)}) }
    end
    [%("p2c":0,"p2s":"AAAAAAAAAAA"), %("p2c":99999999999,"p2s":"AAAAAAAAAAA"), %("p2c":1000,"p2s":"AAAA"), %("p2c":"x","p2s":"AAAAAAAAAAA")].each do |params|
      header = b64(%({"alg":"PBES2-HS256+A128KW","enc":"A128GCM",#{params}}))
      expect_raises(JOSE::Error, /PBES2|p2c/) { JOSE::JWE.block_decrypt("pw", "#{header}.#{b64(Bytes.new(24))}.AA.AA.AA") }
    end
  end

  it "reports every decryption problem as JOSE::Error" do
    jwk = generate_oct_jwk(32)
    parts = jwk.block_encrypt("x").compact.split('.')
    tampered = parts.dup.tap(&.[]=(4, b64(Bytes.new(16)))).join('.')
    ["", "a.b.c.d.e", "e30....", "#{b64(%({"alg":"nope","enc":"A256GCM"}))}....", "#{b64(%({"alg":"dir","enc":"nope"}))}....", tampered].each do |token|
      expect_raises(JOSE::Error) { jwk.block_decrypt(token) }
      expect_raises(JOSE::Error) { JOSE::JWE.block_decrypt("pw", token) }
    end
    ["", "[]", "{}", %({"iv":"","ciphertext":"","tag":"","recipients":1})].each do |text|
      expect_raises(JOSE::Error) { JOSE::JWE.json_decrypt(jwk, text) }
    end
    expect_raises(JOSE::Error) { JOSE::JWT.decrypt(jwk, jwk.block_encrypt("not json")) }
  end

  it "encrypts an empty plaintext" do
    jwk = generate_oct_jwk(32)
    %w[A256GCM A128CBC-HS256].each { |enc| jwk.block_decrypt(jwk.block_encrypt("", {"enc" => json(enc)})).should eq("") }
  end
end
