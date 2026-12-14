"""
powershell_techniques.py

Knowledge base of PowerShell techniques used by the semantic analyzer.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class PowerShellTechnique:
    """
    Represents a PowerShell technique.
    """

    name: str
    category: str
    score: int
    patterns: List[str]


TECHNIQUES: List[PowerShellTechnique] = [

    #
    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------
    #

    PowerShellTechnique(
        name="uses_iex",
        category="Execution",
        score=3,
        patterns=[
            r"\biex\b",
            r"\binvoke-expression\b"
        ]
    ),

    PowerShellTechnique(
        name="uses_scriptblock",
        category="Execution",
        score=3,
        patterns=[
            r"scriptblock::create"
        ]
    ),

    PowerShellTechnique(
        name="uses_call_operator",
        category="Execution",
        score=2,
        patterns=[
            r"&\s*\(",
            r"&\s*\$",
            r"\s&\s"
        ]
    ),

    PowerShellTechnique(
        name="uses_invoke_command",
        category="Execution",
        score=2,
        patterns=[
            r"invoke-command"
        ]
    ),

    #
    # ------------------------------------------------------------------
    # Download
    # ------------------------------------------------------------------
    #

    PowerShellTechnique(
        name="uses_downloadstring",
        category="Download",
        score=3,
        patterns=[
            r"downloadstring"
        ]
    ),

    PowerShellTechnique(
        name="uses_invoke_webrequest",
        category="Download",
        score=2,
        patterns=[
            r"invoke-webrequest",
            r"\biwr\b"
        ]
    ),

    PowerShellTechnique(
        name="uses_webclient",
        category="Download",
        score=3,
        patterns=[
            r"net\.webclient"
        ]
    ),

    PowerShellTechnique(
        name="uses_bits_transfer",
        category="Download",
        score=2,
        patterns=[
            r"start-bitstransfer"
        ]
    ),

    #
    # ------------------------------------------------------------------
    # Reflection
    # ------------------------------------------------------------------
    #

    PowerShellTechnique(
        name="uses_add_type",
        category="Reflection",
        score=2,
        patterns=[
            r"add-type"
        ]
    ),

    PowerShellTechnique(
        name="uses_reflection",
        category="Reflection",
        score=3,
        patterns=[
            r"reflection"
        ]
    ),

    PowerShellTechnique(
        name="uses_marshal",
        category="Reflection",
        score=3,
        patterns=[
            r"marshal"
        ]
    ),

    PowerShellTechnique(
        name="uses_virtualalloc",
        category="Reflection",
        score=4,
        patterns=[
            r"virtualalloc"
        ]
    ),

    PowerShellTechnique(
        name="uses_getprocaddress",
        category="Reflection",
        score=4,
        patterns=[
            r"getprocaddress"
        ]
    ),

    #
    # ------------------------------------------------------------------
    # Execution Context
    # ------------------------------------------------------------------
    #

    PowerShellTechnique(
        name="execution_policy_bypass",
        category="Execution Context",
        score=2,
        patterns=[
            r"-executionpolicy\s+bypass"
        ]
    ),

    PowerShellTechnique(
        name="hidden_window",
        category="Execution Context",
        score=2,
        patterns=[
            r"-windowstyle\s+hidden",
            r"-w\s+hidden"
        ]
    ),

    PowerShellTechnique(
        name="no_profile",
        category="Execution Context",
        score=1,
        patterns=[
            r"-noprofile"
        ]
    ),

    PowerShellTechnique(
        name="no_logo",
        category="Execution Context",
        score=1,
        patterns=[
            r"-nologo"
        ]
    ),

    PowerShellTechnique(
        name="non_interactive",
        category="Execution Context",
        score=1,
        patterns=[
            r"-noninteractive"
        ]
    ),

    #
    # ------------------------------------------------------------------
    # Obfuscation
    # ------------------------------------------------------------------
    #

    PowerShellTechnique(
        name="from_base64",
        category="Obfuscation",
        score=3,
        patterns=[
            r"frombase64string"
        ]
    ),

    PowerShellTechnique(
        name="char_cast",
        category="Obfuscation",
        score=2,
        patterns=[
            r"\[char\]"
        ]
    ),

    PowerShellTechnique(
        name="byte_array",
        category="Obfuscation",
        score=2,
        patterns=[
            r"\[byte\[\]\]"
        ]
    ),

    PowerShellTechnique(
        name="join_operation",
        category="Obfuscation",
        score=1,
        patterns=[
            r"-join"
        ]
    ),

    PowerShellTechnique(
        name="replace_operation",
        category="Obfuscation",
        score=1,
        patterns=[
            r"-replace"
        ]
    ),

    PowerShellTechnique(
        name="split_operation",
        category="Obfuscation",
        score=1,
        patterns=[
            r"-split"
        ]
    ),

    PowerShellTechnique(
        name="format_operator",
        category="Obfuscation",
        score=2,
        patterns=[
            r"\s-f\s"
        ]
    ),

    PowerShellTechnique(
        name="backtick_abuse",
        category="Stealth",
        score=2,
        patterns=[
            r"`"
        ]
    ),

    PowerShellTechnique(
        name="character_concatenation",
        category="Obfuscation",
        score=2,
        patterns=[
            r"['\"]\s*\+\s*['\"]"
        ]
    ),

    PowerShellTechnique(
        name="dynamic_subexpression",
        category="Dynamic Invocation",
        score=2,
        patterns=[
            r"\$\("
        ]
    )
]
