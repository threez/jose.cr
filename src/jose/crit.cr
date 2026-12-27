module JOSE
  # Handling of the `"crit"` header parameter (RFC 7515 §4.1.11, RFC 7516 §4.1.13).
  # :nodoc:
  module Crit
    # Returns `true` when *header* has no `"crit"` member, or when it is a
    # non-empty list of header parameters that are all present and in *understood*.
    def self.understood?(header : Hash(String, JSON::Any), understood : Array(String)) : Bool
      return true unless crit = header["crit"]?
      names = crit.as_a?
      return false if names.nil? || names.empty?
      names.all? do |name|
        str = name.as_s?
        !str.nil? && understood.includes?(str) && header.has_key?(str)
      end
    end
  end
end
