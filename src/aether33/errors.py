class Aether33Error(Exception):
    """Base error for AETHER-33."""


class NotFound(Aether33Error):
    pass


class TenantAccessDenied(Aether33Error):
    pass


class QuarantineError(Aether33Error):
    pass


class ValidationError(Aether33Error):
    pass


class CryptoError(Aether33Error):
    pass
