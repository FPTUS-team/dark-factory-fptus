class ApiError(Exception):
    def __init__(self, status, code, message=None):
        super().__init__(code)
        self.status = status; self.code = code; self.message = message or code
