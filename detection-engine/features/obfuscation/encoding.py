"""
encoding.py

Encoding analysis for PowerShell command lines.

Responsibilities
----------------
1. Detect encoded execution switches
2. Detect Base64 payloads
3. Validate Base64 strings
4. Decode Base64 payloads
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any


class EncodingAnalyzer:
    """
    Performs encoding-related feature extraction.
    """

    #
    # Common PowerShell encoded execution switches.
    #
    ENCODED_SWITCHES = [
        "-enc",
        "-e",
        "-ec",
        "-encodedcommand"
    ]

    #
    # Generic Base64 pattern.
    #
    BASE64_PATTERN = re.compile(
        r"\b[A-Za-z0-9+/]{20,}={0,2}\b"
    )

    @classmethod
    def extract(cls, command_line: str) -> dict[str, Any]:

        if not command_line:
            return cls._empty_features()

        features = cls._empty_features()

        #
        # --------------------------------------------
        # Encoded switch detection
        # --------------------------------------------
        #

        lower = command_line.lower()

        for switch in cls.ENCODED_SWITCHES:

            if re.search(rf"(?<!\S){re.escape(switch)}(?!\S)", lower):
                features["encoded_switch"] = True
                features["matched_switch"] = switch
                break

        #
        # --------------------------------------------
        # Base64 detection
        # --------------------------------------------
        #

        match = cls.BASE64_PATTERN.search(command_line)

        if match:

            payload = match.group()

            features["base64_detected"] = True
            features["base64_payload"] = payload
            features["base64_length"] = len(payload)

            #
            # Validate Base64
            #

            if cls._is_valid_base64(payload):

                features["base64_valid"] = True

                decoded = cls._decode_base64(payload)

                if decoded is not None:

                    features["decoded_successfully"] = True
                    features["decoded_command"] = decoded

        return features

    @staticmethod
    def _is_valid_base64(value: str) -> bool:
        """
        Validate whether the supplied string is valid Base64.
        """

        try:
            base64.b64decode(value, validate=True)
            return True

        except (binascii.Error, ValueError):
            return False

    @staticmethod
    def _decode_base64(value: str) -> str | None:
        """
        Attempt to decode Base64.

        PowerShell EncodedCommand is typically UTF-16LE.
        """

        try:

            decoded = base64.b64decode(value)

            #
            # PowerShell uses UTF-16LE
            #

            try:
                return decoded.decode("utf-16-le")

            except UnicodeDecodeError:

                #
                # Fallback
                #

                return decoded.decode(
                    "utf-8",
                    errors="replace"
                )

        except Exception:
            return None

    @staticmethod
    def _empty_features() -> dict[str, Any]:

        return {

            "encoded_switch": False,

            "matched_switch": None,

            "base64_detected": False,

            "base64_payload": None,

            "base64_length": 0,

            "base64_valid": False,

            "decoded_successfully": False,

            "decoded_command": None

        }
