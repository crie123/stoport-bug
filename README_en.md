# Windows Crash Dump (BSOD) Analysis — Script Collection

Overview

This repository contains a set of small Python scripts intended for quick, heuristic analysis of Windows minidump/dump files produced after a Blue Screen of Death (BSOD). These tools help extract candidate addresses, find module mentions, inspect binary context, and perform a lightweight pass over the dump when full symbolized debugging is not available.

Repository contents

- compute_rva.py — map candidate addresses to module base guesses and print RVAs and nearby context.
- stack_scan.py — scan regions for runs of 64-bit pointers (useful for stack-like areas).
- scan_dump.py — quick dump overview: signature, threads, strings, candidate addresses.
- modules_scan.py — search for module names (.sys/.dll/.exe) and attempt to extract environment information.
- map_pe.py — search for PE headers (MZ/PE) inside the file and guess image base/size/name.
- inspect_offsets.py — examine context around given offsets (dwords/qwords/strings).
- find_addr.py — find all occurrences of a 64-bit address and show surrounding context.
- test.py — best-effort minidump parser: try to read ExceptionStream, ModuleListStream, ThreadListStream and MemoryListStream; prints strings and possible addresses.
- *_output.txt — sample outputs from previous runs.

Requirements

- Python 3.8+. Scripts use only the standard library.

Security and privacy

- Dump files (.dmp) often contain sensitive information. Do not upload dumps to public repositories or public bug trackers.
- When opening issues, include only the minimal information necessary (key addresses, module names, reproduction steps).

Usage examples

1) Quick overview of a dump
   python scan_dump.py .dmp

2) Compute RVAs for candidate addresses and display file context
   python compute_rva.py .dmp

3) Scan a region for pointer runs (e.g., possible stacks)
   python stack_scan.py .dmp 0xd0 1024

4) Find all occurrences of an address and show context
   python find_addr.py .dmp 0xfffff8060d80bd4b

5) Inspect context around offsets (either embedded defaults or user-specified)
   python inspect_offsets.py .dmp 0x3d8 0x3c8

6) Try a best-effort parse of the minidump
   python test.py .dmp

Notes and recommendations

- These scripts are heuristic and give preliminary information only. For definitive root-cause analysis use WinDbg with proper symbol servers and perform a full kernel/user-mode analysis.
- Keep dump files private. Consider creating sanitized or truncated samples for sharing.

License

This project is released under the Beerware license. See LICENSE for details.
