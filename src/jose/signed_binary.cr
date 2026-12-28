module JOSE
  # Wraps a compact JWS serialization; the three dot-separated parts are:
  # `protected_header.payload.signature`.
  struct SignedBinary
    # The raw compact JWS serialization (`header.payload.signature`).
    getter compact : String

    # Wraps the raw compact JWS string. Prefer `JWS.sign` or `JWK#sign`.
    def initialize(@compact : String)
    end

    # Writes the compact JWS serialization to *io*.
    def to_s(io : IO) : Nil
      io << @compact
    end

    # Returns the decoded protected header without verifying the signature.
    def peek_protected : Hash(String, JSON::Any)
      JWS.peek_protected(@compact)
    end

    # Returns the decoded payload string without verifying the signature.
    def peek_payload : String
      JWS.peek_payload(@compact)
    end

    # Returns the raw signature bytes without verifying.
    def peek_signature : Bytes
      JWS.peek_signature(@compact)
    end

    # Returns the compact JWS with the payload segment stripped for
    # out-of-band (detached) transmission per RFC 7515 §7.
    # Pass the original payload to `JOSE::JWS.verify_detached`.
    def detach : String
      header, _, signature = Header.split(@compact, 3, "JWS")
      "#{header}..#{signature}"
    end
  end
end
