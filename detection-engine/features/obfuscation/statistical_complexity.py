"""
statistical_complexity.py

Statistical analysis of command-line strings.

This module extracts statistical features that help distinguish
normal commands from obfuscated payloads.

The module does NOT determine whether a command is malicious.
It only provides measurable features that are consumed by the
rule engine.
"""

from __future__ import annotations

import math
import string
from collections import Counter
from typing import Any


class ComplexityAnalyzer:
    """
    Performs statistical analysis of command lines.
    """

    BASE64_ALPHABET = set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789+/="
    )

    SYMBOLS = set(string.punctuation)

    #
    # Derived feature thresholds
    #
    HIGH_ENTROPY_THRESHOLD = 6.5
    LONG_COMMAND_THRESHOLD = 200
    LARGE_TOKEN_THRESHOLD = 100
    BASE64_RATIO_THRESHOLD = 0.90
    SYMBOL_RATIO_THRESHOLD = 0.15

    @classmethod
    def extract(cls, command: str) -> dict[str, Any]:

        if not command:
            return cls._empty_features()

        length = len(command)

        counter = Counter(command)

        entropy = cls._calculate_entropy(counter, length)

        tokens = command.split()

        token_lengths = [len(token) for token in tokens]

        longest_token = max(token_lengths, default=0)

        average_token_length = (
            sum(token_lengths) / len(token_lengths)
            if token_lengths else 0
        )

        digits = sum(ch.isdigit() for ch in command)
        uppercase = sum(ch.isupper() for ch in command)
        lowercase = sum(ch.islower() for ch in command)
        whitespace = sum(ch.isspace() for ch in command)
        printable = sum(ch.isprintable() for ch in command)
        symbols = sum(ch in cls.SYMBOLS for ch in command)

        base64_chars = sum(
            ch in cls.BASE64_ALPHABET
            for ch in command
        )

        #
        # Ratios
        #
        digit_ratio = digits / length
        uppercase_ratio = uppercase / length
        lowercase_ratio = lowercase / length
        whitespace_ratio = whitespace / length
        printable_ratio = printable / length
        symbol_ratio = symbols / length
        base64_ratio = base64_chars / length

        #
        # Raw Metrics
        #
        features = {

            "command_length": length,

            "entropy": round(entropy, 3),

            "token_count": len(tokens),

            "longest_token": longest_token,

            "average_token_length": round(
                average_token_length,
                2
            ),

            "digit_ratio": round(digit_ratio, 3),

            "uppercase_ratio": round(
                uppercase_ratio,
                3
            ),

            "lowercase_ratio": round(
                lowercase_ratio,
                3
            ),

            "symbol_ratio": round(
                symbol_ratio,
                3
            ),

            "whitespace_ratio": round(
                whitespace_ratio,
                3
            ),

            "printable_ratio": round(
                printable_ratio,
                3
            ),

            "base64_character_ratio": round(
                base64_ratio,
                3
            ),

            "unique_character_count": len(counter),

            "character_distribution": dict(counter)
        }

        #
        # Derived Features
        #
        features.update({

            "high_entropy":
                entropy >= cls.HIGH_ENTROPY_THRESHOLD,

            "long_command":
                length >= cls.LONG_COMMAND_THRESHOLD,

            "large_single_token":
                longest_token >= cls.LARGE_TOKEN_THRESHOLD,

            "base64_like":
                base64_ratio >= cls.BASE64_RATIO_THRESHOLD,

            "high_symbol_density":
                symbol_ratio >= cls.SYMBOL_RATIO_THRESHOLD

        })

        return features

    @staticmethod
    def _calculate_entropy(counter: Counter, length: int) -> float:

        entropy = 0.0

        for count in counter.values():

            probability = count / length

            entropy -= probability * math.log2(probability)

        return entropy

    @staticmethod
    def _empty_features() -> dict[str, Any]:

        return {

            #
            # Raw Metrics
            #
            "command_length": 0,
            "entropy": 0.0,
            "token_count": 0,
            "longest_token": 0,
            "average_token_length": 0.0,
            "digit_ratio": 0.0,
            "uppercase_ratio": 0.0,
            "lowercase_ratio": 0.0,
            "symbol_ratio": 0.0,
            "whitespace_ratio": 0.0,
            "printable_ratio": 0.0,
            "base64_character_ratio": 0.0,
            "unique_character_count": 0,
            "character_distribution": {},

            #
            # Derived Features
            #
            "high_entropy": False,
            "long_command": False,
            "large_single_token": False,
            "base64_like": False,
            "high_symbol_density": False
        }
