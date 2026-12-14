"""
extractor.py

Facade for the PowerShell obfuscation feature extraction pipeline.

This module orchestrates all feature analyzers and produces a
single feature object for the rule engine.
"""

from __future__ import annotations

from typing import Any

from .encoding import EncodingAnalyzer
from .statistical_complexity import ComplexityAnalyzer
from .powershell.semantic_analyser import (
    PowerShellSemanticAnalyzer
)


class ObfuscationFeatureExtractor:
    """
    Coordinates all feature extraction modules.
    """

    @classmethod
    def extract(cls, command: str) -> dict[str, Any]:
        """
        Extract all obfuscation-related features from
        a PowerShell command.

        Parameters
        ----------
        command : str

        Returns
        -------
        dict
            Complete feature object.
        """

        #
        # ----------------------------------------
        # Individual analyzers
        # ----------------------------------------
        #

        encoding_features = (
            EncodingAnalyzer.extract(command)
        )

        complexity_features = (
            ComplexityAnalyzer.extract(command)
        )

        powershell_features = (
            PowerShellSemanticAnalyzer.extract(command)
        )

        #
        # ----------------------------------------
        # Flattened feature object
        # ----------------------------------------
        #

        flattened = {}

        flattened.update(encoding_features)
        flattened.update(complexity_features)
        flattened.update(powershell_features)

        #
        # ----------------------------------------
        # Complete object
        # ----------------------------------------
        #

        return {

            #
            # Original command
            #
            "command": command,

            #
            # Categorized features
            #
            "encoding": encoding_features,

            "complexity": complexity_features,

            "powershell": powershell_features,

            #
            # Rule-engine friendly
            #
            "features": flattened

        }
