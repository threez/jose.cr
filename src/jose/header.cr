module JOSE
  # Parsing of the untrusted JSON objects that make up a token.
  # :nodoc:
  module Header
    # Decodes a base64url encoded JOSE header.
    def self.decode(encoded : String) : Hash(String, JSON::Any)
      parse_object(String.new(Base64Url.decode(encoded)), "JOSE header")
    end

    # Parses *json*, which must be an object. *what* names it in the error message.
    def self.parse_object(json : String, what : String) : Hash(String, JSON::Any)
      parsed = begin
        JSON.parse(json)
      rescue ex : JSON::ParseException | ArgumentError | OverflowError
        raise Error.new("#{what} is not valid JSON", cause: ex)
      end
      parsed.as_h? || raise Error.new("#{what} is not a JSON object")
    end

    # Returns the string member *name*, which must be present.
    def self.string(header : Hash(String, JSON::Any), name : String) : String
      header[name]?.try(&.as_s?) || raise Error.new("Missing or invalid #{name.inspect}")
    end

    # Splits a compact serialization, which must have *count* parts.
    def self.split(compact : String, count : Int32, what : String) : Array(String)
      parts = compact.split('.')
      raise Error.new("Invalid compact #{what}") unless parts.size == count
      parts
    end

    # Returns whether the payload is base64url encoded (RFC 7797 §3).
    def self.b64?(header : Hash(String, JSON::Any)) : Bool
      return true unless value = header["b64"]?
      encoded = value.as_bool?
      raise Error.new("\"b64\" must be a boolean") if encoded.nil?
      encoded
    end
  end
end
