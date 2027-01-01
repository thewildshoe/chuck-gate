"""Errors used inside the gate. Callers only ever see the short code."""


class Refused(Exception):
    """A request the gate will not carry out. `code` is the short error code
    returned to the caller; `detail` goes to the log only. `answer` holds
    the few facts a refused caller is told besides the code; it stays empty
    unless the place that refuses fills it."""

    def __init__(self, code: str, **detail):
        super().__init__(code)
        self.code = code
        self.detail = detail
        self.answer = {}
        # True: this refusal gets its own log line whatever else was refused
        # in the same minute (set where a line already says "approved").
        self.always = False


class LogUnavailable(Exception):
    """The log cannot be written or does not verify. Nothing may be spent."""


class OperationListError(Exception):
    """The operation list is not acceptable. The gate does not start."""
