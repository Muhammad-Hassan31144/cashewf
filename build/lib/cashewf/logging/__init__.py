from cashewf.errors import ErrorCode

def debug_event(code: ErrorCode, stream) -> None:
    if not isinstance(code, ErrorCode):
        raise TypeError("Expected registered error code")
    print(f"DEBUG {code.value}", file=stream)
