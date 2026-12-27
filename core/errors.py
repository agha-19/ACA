

class PlatformError(Exception):
    """Base class for all expected, user-presentable errors."""

    def __init__(self, user_message: str, detail: str = "") -> None:
        super().__init__(detail or user_message)
        self.user_message = user_message
        self.detail = detail or user_message


class FileValidationError(PlatformError):
    """Uploaded file is empty, too large, or otherwise unacceptable."""


class UnsupportedFormatError(PlatformError):
    """Log format could not be identified as one of the 7 supported formats."""


class ParseError(PlatformError):
    """The file matched a format but no records could be parsed."""


class ScenarioSchemaError(PlatformError):
    """A scenario JSON document does not follow the AttackScenario schema."""


class InsufficientChainError(PlatformError):
    """Not enough evidence to build an attack chain."""


class PredictionError(PlatformError):
    """The ML ensemble could not produce a prediction."""


class ReportGenerationError(PlatformError):
    """PDF generation failed."""
