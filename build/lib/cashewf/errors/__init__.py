from enum import Enum

class ErrorCode(str, Enum):
    ENV = "CSH-ENV-001"
    SQLITE = "CSH-ENV-002"
    INPUT = "CSH-INPUT-001"
    INTERNAL = "CSH-CORE-001"
    INTERRUPTED = "CSH-CORE-002"

class CashewfError(Exception):
    def __init__(self, code: ErrorCode):
        self.code = code
        super().__init__(code.value)
