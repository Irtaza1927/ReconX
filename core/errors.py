# custom exception definitions module
# this module defines custom exception classes that extend python's built-in base exception class.
# these custom exceptions (validationerror, authorizationerror, scanerror) are used for structured, 
# defensive error handling across target validation, user permission auditing, and scanner operations, 
# preventing system-wide application crashes by enabling localized try-except rescue blocks.
class ValidationError(Exception):
    # raised when target input is invalid or cannot be parsed
    pass

class AuthorizationError(Exception):
    # raised when target scan is attempted without authorization confirmation
    pass

class ScanError(Exception):
    # raised when an error occurs during the scan execution
    pass
