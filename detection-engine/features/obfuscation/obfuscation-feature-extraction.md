# Obfuscation Feature Extraction Module

## Overview

The **Obfuscation Feature Extraction Module** is the first analytical stage of the Detection Engine. It is responsible for transforming raw PowerShell process creation telemetry into a rich set of statistical, syntactic and semantic features that characterize how the command is constructed and executed.

Unlike traditional signature-based detection that relies on fixed keywords or regular expressions, this module performs **feature extraction**. It observes measurable characteristics of the command and forwards them to the Rule Engine, which makes the final detection decision.

Therefore, the module never determines whether a command is malicious. It only answers:

> **"What characteristics of obfuscation does this command exhibit?"**

The extracted features are later correlated with process behavior, temporal relationships, command-line entropy and other behavioral evidence to identify suspicious PowerShell execution.

---

# Position in the Detection Pipeline

```
Windows Endpoint
        │
        ▼
Winlogbeat
        │
        ▼
Elasticsearch
        │
        ▼
Telemetry Collector
        │
        ▼
Raw PowerShell Command
        │
        ▼
Obfuscation Feature Extractor
        │
        ▼
Feature Object
        │
        ▼
Rule Engine
        │
        ▼
Alert Generator
```

The feature extraction stage serves as the bridge between telemetry collection and rule evaluation.

---

# Why Feature Extraction Instead of Direct Detection?

PowerShell obfuscation is intentionally designed to evade signature-based detection.

For example, all of the following commands execute exactly the same instruction.

```powershell
Invoke-Expression
```

```powershell
IEX
```

```powershell
&("Invoke-Expression")
```

```powershell
('Inv'+'oke-Expression')
```

```powershell
[ScriptBlock]::Create(...)
```

A simple keyword search fails because attackers continuously alter the syntax without changing the behavior.

Instead of searching for exact strings, this module extracts **behavioral evidence** that collectively indicates obfuscation.

---

# Detection Philosophy

The module follows a layered feature extraction strategy.

```
Raw Command
      │
      ▼
Encoding Analysis
      │
      ▼
Statistical Analysis
      │
      ▼
PowerShell Semantic Analysis
      │
      ▼
Unified Feature Object
```

Each analyzer contributes evidence independently.

No analyzer determines maliciousness.

---

# Module Architecture

```
features/
└── obfuscation/
    ├── encoding.py
    ├── statistical_complexity.py
    ├── extractor.py
    └── powershell/
        ├── powershell_techniques.py
        └── semantic_analyser.py
```

---

# Module Responsibilities

| Module | Responsibility |
|---------|---------------|
| encoding.py | Detects encoded execution and Base64 payloads |
| complexity.py | Performs statistical analysis of the command |
| powershell_techniques.py | Knowledge base of PowerShell techniques |
| semantic_analyser.py | Performs semantic analysis using the knowledge base |
| extractor.py | Aggregates all extracted features into a unified object |

---

# Obfuscation Techniques Considered

The module is designed to identify multiple classes of PowerShell obfuscation.

---

## 1. Encoded Execution

Attackers frequently execute commands using Base64 encoding.

Example

```powershell
powershell.exe -EncodedCommand SQBFAFgA...
```

Observed Features

- EncodedCommand switch
- Base64 payload
- Payload validity
- Successful decoding
- Decoded command

Purpose

Determines whether PowerShell is executing encoded instructions.

---

## 2. Base64 Payloads

Attackers encode malicious payloads to conceal their contents.

Example

```powershell
SQBuAHYAbwBrAGUALQBFAHgAcAByAGUAcwBzAGkAbwBuAA==
```

Observed Features

- Base64 detection
- Payload length
- Base64 validation
- UTF-16LE decoding
- Decoded command

Significance

Base64 itself is not malicious.

However, encoded execution combined with high entropy and PowerShell execution is a strong indicator.

---

## 3. PowerShell Execution Semantics

The module identifies language constructs commonly abused by attackers.

Examples

```
Invoke-Expression
IEX
ScriptBlock::Create
Invoke-Command
DownloadString
Invoke-WebRequest
Add-Type
Reflection
Marshal
VirtualAlloc
GetProcAddress
```

Purpose

Identifies the capabilities being invoked by the script rather than its textual appearance.

---

## 4. Execution Context Manipulation

Attackers frequently modify the execution environment.

Examples

```
ExecutionPolicy Bypass
NoProfile
NoLogo
WindowStyle Hidden
NonInteractive
```

Purpose

These switches are commonly used to reduce visibility and bypass administrative restrictions.

---

## 5. String Reconstruction

Instead of directly writing malicious commands, attackers reconstruct them during execution.

Examples

```powershell
'Inv'+'oke'

"Pow"+"er"

[char]73

-join

-replace

-split

-f
```

Purpose

String reconstruction hides recognizable keywords from static analysis.

---

## 6. Dynamic Invocation

PowerShell supports dynamic execution.

Examples

```powershell
&()

$()

ScriptBlock::Create()

Invoke()
```

Purpose

Dynamic invocation prevents simple string matching.

---

## 7. Reflection and In-Memory Execution

PowerShell can interact directly with Windows APIs.

Examples

```
Reflection

Marshal

VirtualAlloc

GetProcAddress

Add-Type
```

Purpose

Frequently observed in malware that executes shellcode directly in memory.

---

# Feature Extraction Strategy

The feature extraction pipeline consists of three independent analyzers.

---

# Encoding Analyzer

Responsible for identifying encoded execution.

## Extracted Features

| Feature | Description |
|----------|-------------|
| encoded_switch | EncodedCommand switch detected |
| matched_switch | Exact switch used |
| base64_detected | Base64 payload exists |
| base64_payload | Extracted Base64 string |
| base64_length | Payload length |
| base64_valid | Valid Base64 encoding |
| decoded_successfully | Successfully decoded |
| decoded_command | Decoded PowerShell command |

Significance

Provides the first indication that PowerShell is attempting to conceal the executed command.

---

# Statistical Complexity Analyzer

Measures how statistically unusual a command appears.

## Raw Features

| Feature | Description |
|----------|-------------|
| command_length | Total characters |
| entropy | Shannon entropy |
| token_count | Number of whitespace-separated tokens |
| longest_token | Length of the largest token |
| average_token_length | Mean token length |
| digit_ratio | Ratio of numeric characters |
| uppercase_ratio | Ratio of uppercase characters |
| lowercase_ratio | Ratio of lowercase characters |
| symbol_ratio | Ratio of punctuation characters |
| whitespace_ratio | Ratio of whitespace |
| printable_ratio | Printable character ratio |
| base64_character_ratio | Percentage of Base64 alphabet |
| unique_character_count | Number of unique characters |
| character_distribution | Frequency distribution of characters |

---

# Derived Features

The analyzer also derives reusable indicators for the Rule Engine.

| Feature | Description |
|----------|-------------|
| high_entropy | Entropy exceeds configured threshold |
| long_command | Command exceeds configured length |
| large_single_token | Encoded payload appears as one large token |
| base64_like | Majority of characters belong to Base64 alphabet |
| high_symbol_density | Large proportion of punctuation characters |

These features simplify rule construction without embedding detection logic into the analyzer.

---

# PowerShell Semantic Analyzer

Unlike the previous analyzers, the semantic analyzer understands PowerShell language constructs.

Instead of measuring randomness, it determines **what PowerShell is attempting to do.**

---

## Knowledge Base

The analyzer loads techniques from

```
powershell_techniques.py
```

Each technique defines

- Name
- Category
- Detection patterns
- Semantic score

Example

```
Invoke-Expression

Category:
Execution

Score:
3

Patterns:
Invoke-Expression
IEX
```

The analyzer iterates over every technique and matches the corresponding patterns.

---

## Semantic Categories

### Execution

- Invoke-Expression
- IEX
- ScriptBlock::Create
- Invoke-Command
- Call Operator

---

### Download

- DownloadString
- Invoke-WebRequest
- Net.WebClient
- Start-BitsTransfer

---

### Reflection

- Reflection
- Add-Type
- Marshal
- VirtualAlloc
- GetProcAddress

---

### Execution Context

- ExecutionPolicy Bypass
- WindowStyle Hidden
- NoProfile
- NoLogo
- NonInteractive

---

### Obfuscation

- FromBase64String
- Character Casting
- Byte Arrays
- Join
- Replace
- Split
- Format Operator

---

### Dynamic Invocation

- $()
- &()

---

### Stealth

- Backtick abuse

---

# Semantic Score

Each PowerShell technique contributes a weighted score.

Example

| Technique | Score |
|-----------|------:|
| Invoke-Expression | 3 |
| DownloadString | 3 |
| ExecutionPolicy Bypass | 2 |
| WindowStyle Hidden | 2 |
| Add-Type | 2 |
| Reflection | 3 |
| VirtualAlloc | 4 |
| Character Concatenation | 2 |
| Backtick Abuse | 2 |

The cumulative score estimates how extensively the command uses suspicious PowerShell capabilities.

The score itself does **not** indicate maliciousness.

It is one feature consumed by the Rule Engine.

---

# Extractor

The extractor orchestrates all analyzers.

```
Command
      │
      ├──────── Encoding Analyzer
      │
      ├──────── Statistical Analyzer
      │
      └──────── Semantic Analyzer
               │
               ▼
Unified Feature Object
```

---

# Output Object

The extractor returns a structured object.

```python
{
    "command": "...",

    "encoding": {...},

    "complexity": {...},

    "powershell": {...},

    "features": {...}
}
```

The **features** section provides a flattened representation optimized for rule evaluation, while the grouped sections aid debugging, logging and future visualization.

---

# Significance to the Rule Engine

The Rule Engine does not inspect raw commands.

Instead, it consumes the extracted features.

Example

```
Encoded Switch
        AND

High Entropy
        AND

Base64 Successfully Decoded
        AND

PowerShell Semantic Score ≥ Threshold
```

↓

```
Suspicious Encoded PowerShell Execution
```

This separation ensures that feature extraction remains reusable while detection logic evolves independently.

---

# Design Principles

The module is built around the following principles:

- Separation of telemetry collection and detection.
- Separation of feature extraction and rule evaluation.
- Independent analyzers with single responsibilities.
- Knowledge-driven semantic analysis through an external technique database.
- Extensible architecture for incorporating future obfuscation techniques.
- Statistical, syntactic and semantic evidence are treated as complementary signals rather than standalone detections.

---

# Future Enhancements

The architecture is designed to support additional analyzers without modifying the Rule Engine.

Possible future extensions include:

- XOR encoded payload detection
- GZip compressed PowerShell payloads
- ScriptBlock AST analysis
- AMSI content analysis
- PowerShell version-specific behavior
- Variable renaming analysis
- Unicode and homoglyph obfuscation
- Token frequency analysis
- Entropy of decoded payloads
- Multi-stage encoded payload reconstruction

These enhancements can be integrated by adding new analyzers while preserving the existing feature extraction interface.
