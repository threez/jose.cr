module JOSE
  # Base64url encoding/decoding utilities (RFC 7515 §2).
  module Base64Url
    # Encodes *data* as a URL-safe base64 string without padding (RFC 7515 §2).
    def self.encode(data : Bytes) : String
      Base64.urlsafe_encode(data, padding: false)
    end

    # Decodes the URL-safe base64 string *str*.
    #
    # Only the canonical encoding is accepted: padding, line breaks, the standard
    # alphabet (`+`, `/`) and stray trailing bits raise `JOSE::Error`. Otherwise
    # one token would have many valid spellings.
    def self.decode(str : String) : Bytes
      bytes = begin
        decode_lenient(str)
      rescue ex : Base64::Error
        raise Error.new("Invalid base64url: #{ex.message}", cause: ex)
      end
      raise Error.new("Invalid base64url: not the canonical encoding") unless encode(bytes) == str
      bytes
    end

    # Like `decode`, but tolerates padding, line breaks and the standard alphabet.
    # Used for key material, which some issuers publish that way.
    def self.decode_lenient(str : String) : Bytes
      padded = str
      case str.size % 4
      when 2 then padded = str + "=="
      when 3 then padded = str + "="
      end
      Base64.decode(padded.tr("-_", "+/"))
    end
  end
end
