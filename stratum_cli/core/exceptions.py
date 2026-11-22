"""
Stratum CLI — Exception Hierarchy
==================================
This module defines the custom domain exceptions utilized across the Stratum CLI.
Using a structured exception hierarchy ensures clean error handling, detailed
traceback context for debugging, and friendly user-facing messages.

Educational note for junior engineers:
  Standardizing exceptions allows the CLI boundary to catch domain errors cleanly
  without swallowing unexpected system crashes (e.g., MemoryError, KeyboardInterrupt).
"""


from typing import List, Union


def _redact_command_secrets(command: Union[List[str], str]) -> str:
    """Redacts potential secret arguments before formatting exception text."""
    if isinstance(command, str):
        return command
    redacted: List[str] = []
    redact_next = False
    sensitive_tokens = ("PASS", "PASSWORD", "SECRET", "TOKEN", "KEY")
    for token in command:
        if redact_next:
            redacted.append("***")
            redact_next = False
            continue
        if token in ("-p", "--password"):
            redacted.append(token)
            redact_next = True
            continue
        if "=" in token:
            k, _ = token.split("=", 1)
            if any(s in k.upper() for s in sensitive_tokens):
                redacted.append(f"{k}=***")
                continue
        redacted.append(token)
    return " ".join(redacted)


class StratumError(Exception):
    """Base exception for all domain errors occurring within the Stratum CLI."""
    def __init__(self, message: str, exit_code: int = 1):
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code


class DockerExecutionError(StratumError):
    """Raised when a Docker command or container execution fails unexpectedly."""
    def __init__(self, command: Union[List[str], str], exit_code: int, stdout: str, stderr: str):
        safe_cmd = _redact_command_secrets(command)
        msg = f"Docker execution failed (Exit Code {exit_code}) while executing: {safe_cmd}\nDetails: {stderr or stdout}"
        super().__init__(msg, exit_code=exit_code)
        self.stdout = stdout
        self.stderr = stderr


class ConfigurationError(StratumError):
    """Raised when configuration files (.env, docker-compose.yml) are invalid or missing."""
    pass


class ProvisioningError(StratumError):
    """Raised when database or infrastructure tenant provisioning fails."""
    pass


class TenantValidationError(StratumError):
    """Raised when organization or service identifiers violate isolation naming conventions."""
    pass
