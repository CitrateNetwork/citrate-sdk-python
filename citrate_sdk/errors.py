"""
Exception classes for Citrate SDK
"""


class CitrateError(Exception):
    """Base exception for Citrate SDK errors"""

    def __init__(self, message: str, error_code: str | None = None, details: dict | None = None):
        super().__init__(message)
        self.error_code = error_code
        self.details = details or {}


class WrongNetworkError(CitrateError):
    """The RPC is on another network than the vendored address book is for, or cannot say."""

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message, "WRONG_NETWORK", details)


class NotOnThisNetworkError(CitrateError):
    """The vendored address book has no such contract: it is not on this network.

    Raised before any RPC call by helpers whose contract exists only on an earlier network.
    """

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message, "NOT_ON_THIS_NETWORK", details)


class NetworkError(CitrateError):
    """Network communication errors"""
    pass


class AuthenticationError(CitrateError):
    """Authentication and authorization errors"""
    pass


class ModelNotFoundError(CitrateError):
    """Model not found or doesn't exist"""
    pass


class InsufficientFundsError(CitrateError):
    """Insufficient funds for operation"""
    pass


class ModelDeploymentError(CitrateError):
    """Model deployment failed"""
    pass


class InferenceError(CitrateError):
    """Inference execution failed"""
    pass


class EncryptionError(CitrateError):
    """Encryption/decryption failed"""
    pass


class ValidationError(CitrateError):
    """Input validation failed"""
    pass


class TimeoutError(CitrateError):
    """Operation timed out"""
    pass


class PriceUnavailableError(CitrateError):
    """An oracle price is stale, was never set, or its freshness cannot be read.

    No price is returned; show "price unavailable", never a cached price (X21).
    """


class ConfigurationError(CitrateError):
    """SDK configuration error"""
    pass


class IPFSError(CitrateError):
    """IPFS storage error"""
    pass


class ContractError(CitrateError):
    """Smart contract execution error"""
    pass
