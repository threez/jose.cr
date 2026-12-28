module JOSE
  # Raised when a token cannot be parsed, decrypted or is not acceptable.
  #
  # Problems with the arguments of the caller, such as a key that is too short
  # for the algorithm, raise a plain `ArgumentError`, the superclass of this type.
  class Error < ArgumentError
    def initialize(message : String? = nil, cause : Exception? = nil)
      super(message || "Invalid token")
      @cause = cause
    end
  end
end
