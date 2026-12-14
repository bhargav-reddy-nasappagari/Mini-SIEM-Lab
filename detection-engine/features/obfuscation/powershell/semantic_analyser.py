"""
semantic_analyser.py

Performs PowerShell semantic analysis using the knowledge base.
"""

from __future__ import annotations

import re
from typing import Any

from .powershell_techniques import TECHNIQUES


class PowerShellSemanticAnalyzer:

    @classmethod
    def extract(cls, command: str) -> dict[str, Any]:

        if not command:
            return cls._empty_features()

        matched_features = []
        matched_categories = set()

        feature_map = {}

        semantic_score = 0

        for technique in TECHNIQUES:

            detected = any(
                re.search(pattern, command, re.IGNORECASE)
                for pattern in technique.patterns
            )

            feature_map[technique.name] = detected

            if detected:

                semantic_score += technique.score

                matched_features.append(technique.name)

                matched_categories.add(technique.category)

        feature_map.update({

            "powershell_semantic_score": semantic_score,

            "matched_features": matched_features,

            "matched_categories": sorted(matched_categories),

            "feature_count": len(matched_features)

        })

        return feature_map

    @staticmethod
    def _empty_features():

        return {

            "powershell_semantic_score": 0,

            "matched_features": [],

            "matched_categories": [],

            "feature_count": 0

        }
