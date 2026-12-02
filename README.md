# Trace Viewer

[![GitHub Stars](https://img.shields.io/github/stars/survivalizeed/TraceViewer?style=social)](https://github.com/survivalizeed/TraceViewer)
[![GitHub Issues](https://img.shields.io/github/issues/survivalizeed/TraceViewer)](https://github.com/survivalizeed/TraceViewer/issues)
[![GitHub Last Commit](https://img.shields.io/github/last-commit/survivalizeed/TraceViewer)](https://github.com/survivalizeed/TraceViewer/commits/main)
[![License](https://img.shields.io/github/license/survivalizeed/TraceViewer)](https://github.com/survivalizeed/TraceViewer/blob/master/LICENSE)

**Inspect, Live-Stream, Diff, Analyze, and Deobfuscate x64dbg Execution Traces at High Speed.**

Trace Viewer is a modern C# WPF reverse-engineering environment paired with a native C++/MASM **x64dbg In-Process JIT Tracing Plugin** (`TraceViewerPlugin.dp64` + `TraceAgent64.dll`). Whether you are analyzing VMProtect/virtualized binaries, unpacking malware, diffing execution paths and concrete register/memory values, or slicing complex data flows, Trace Viewer gives you a fast, monochrome, analyst-first workflow.

---

## Highlights & Features

### 1. Ultra-Fast Live Tracing from x64dbg (In-Process JIT)
- **Native In-Process JIT Agent (`TraceAgent64.dll`):** Relocates and executes x64 instructions natively inside the debuggee via a 32 MB lock-free shared-memory ring buffer — achieving **multi-million steps/sec** without debugger single-step overhead.
- **Engine-Agnostic Support:** Works seamlessly with both **GleeBug** and **TitanEngine** in x64dbg (plus a Safe Debugger fallback mode).
- **Smart System-DLL Skipping:** Skips system DLL internals natively while logging API calls, arguments (including ASCII/UTF-16 string previews), and `RAX` return values directly onto the calling instruction.
- **No 100k Step Limit:** Stream unlimited trace lengths directly over a one-way Named Pipe (`\\.\pipe\TraceViewerBridge`) into Trace Viewer with **~1M+ rows/sec** lock-free lazy-disassembly ingestion and parallel Capstone finalization.
- **Standalone Export:** Export any live-streamed trace directly to standard `.trace64` via `FILE → Export Trace (.trace64)...` or save it inside a `.tvproj` archive.

### 2. Trace Diff & Concrete Value Diffing
- **Branch Divergence Analysis:** Automatically aligns two traces (with ASLR & stack normalization), highlights every conditional branch divergence, identifies flag/register causes, and tracks reconvergence points.
- **Concrete Value Diff Toggle (`VALUE DIFF: OFF/ON`):** Switch on concrete register & memory value diffing to catch exact value differences even when both traces follow the exact same control-flow path — with automatic filtering of pure ASLR/stack-pointer shifts.
- **Differential Backward Slicing (`F9`):** Isolate the causal instruction chains that produced a differing branch or register value between Trace A and Trace B.

### 3. Advanced Deobfuscation & Program Analysis
- **Multi-Pass Deobfuscation Pipeline:**
  - Runtime No-Op & State-Cycle elimination
  - Dead Memory Store detection
  - Indirect Control-Flow resolution
  - Mixed Boolean-Arithmetic (MBA) simplification
  - Move-Chain & Stack-Spill folding
  - Loop collapsing
  - String & Crypto constant detection (e.g. SHA-256, AES)
  - Anti-Debug, PEB/TEB, Syscall & External-Call annotation
- **Backward Slicing & Forward Taint Analysis:** Track register and memory dependencies backward from a target instruction or taint-propagate forward across registers, flags, and memory.
- **Dumpulator Integration:** Emulate and inspect memory/register states directly inside the workspace.

### 4. Built-in VMProtect Devirtualizer (Trace-Based & Trace-Free Static PE)
- **Full VMProtect Lifting & Devirtualization:** Automatically lifts virtualized VMProtect x64 functions out of obfuscated VM handler dispatch loops back into clean, human-readable control flow and semantics.
- **Two Modes — Static PE & Trace-Driven:**
  - **Trace-Free Static PE Devirtualizer:** Load a protected `.exe`/`.dll` directly — auto-discovers candidate virtualized functions, reconstructs complete CFGs including **loops** and **`if`/`else` branches**, and resolves terminators without even needing a recorded trace.
  - **Trace-Based Devirtualization & ASLR RVA Resolution:** Jump straight from any trace row (even under ASLR) to the exact underlying function RVA and devirtualize directly from execution traces.
- **Differential Equivalence Verification:** Automatically validates devirtualized output against the original VM execution oracle (`0` mismatches) so you can trust the lifted logic before patching or rewriting.

### 5. Multi-Tab Workspace & Project Persistence
- **Multi-Tab Traces:** Open multiple `.trace64` files and live-streamed sessions simultaneously with independent scroll state, bookmarks, notes, and analysis state.
- **`.tvproj` v3 Archives:** Save and reload entire multi-trace workspaces (including live traces without an external `.trace64` file), comments, basic blocks, hidden rows, and alignment settings.
- **Trace Renew Engine:** Automatically transfer comments, blocks, bookmarks, and hidden rows from an older trace onto a newly recorded trace across ASLR base shifts and shifted row IDs.

### 6. High-Performance Inspection UI
- **Memory-Efficient Storage:** Checkpoint + copy-on-write delta `TraceRegisterStore` and snapshot-indexed `TraceMemoryState` for instant Stack & Heap inspection at any step.
- **Multiple Views:** Disassembly view, interactive Control-Flow Graph view, Basic Blocks view, Diff view, Notes, Bookmarks, and QWORD/XMM/YMM register visualizers.
- **Built-in x86/x64 Reference:** Inline mnemonic briefs and full instruction documentation.

---

## Screenshots (old)

### Trace View & Inspection
![Trace](.github/res/Trace.png)

### Automatic Deobfuscation & Useless Assignment Detection
![Deobfuscation](.github/res/DeOb.png)

### Syntax & Register Highlighting
![Highlighting](.github/res/Highlighting.png)

### Built-in Mnemonic Help
![Mnemonic Brief](.github/res/MnemonicBrief.png)
![Mnemonic Reference](.github/res/Mnemonic.png)

### Register & Data Visualization (QWORD / XMM / YMM)
![QWORD](.github/res/QWORD.png)
![YMM](.github/res/YMM.png)

---

## Quick Start (x64dbg Live Tracing)

1. Download the latest release archives from **GitHub Releases**:
   - `TraceViewer-<version>-win-x64.zip` (requires [.NET 9 Desktop Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/9.0))
   - `TraceViewerPlugin-<version>-x64dbg.zip`
2. Extract **`TraceViewerPlugin.dp64`** and **`TraceAgent64.dll`** into your x64dbg x64 plugins folder:
   ```text
   <x64dbg>\release\x64\plugins\
   ```
3. Launch **TraceViewer.exe** and **x64dbg** (the status badge in TraceViewer will switch to `x64dbg: connected`).
4. Pause your target in x64dbg and start tracing via:
   - Menu: `Plugins → TraceViewer Bridge → Start Ultra-Fast Trace (In-Process JIT)`
   - Command bar: `tvtrace [maxSteps] [skipSystemDlls] [stopAddress]` (or `tvto <addr>`, `tvstop`, `tvstatus`).

---

## Building from Source

### Requirements
- Windows 10/11 (x64)
- [.NET 9 SDK](https://dotnet.microsoft.com/en-us/download/dotnet/9.0)
- Visual Studio 2022/2026 with **Desktop development with C++** + **CMake** (for `TraceViewerPlugin` & `TraceAgent64`)
- x64dbg `pluginsdk` directory

### Build TraceViewer (C# WPF)
```powershell
dotnet build TraceViewer.sln -c Release
```

### Build x64dbg Plugin (C++ / MASM)
```powershell
cmake -S TraceViewerPlugin -B TraceViewerPlugin/build -A x64 `
  -DX64DBG_SDK_DIR="C:/path/to/x64dbg/pluginsdk" `
  -DX64DBG_PLUGIN_DEPLOY_DIR="C:/path/to/x64dbg/release/x64/plugins"

cmake --build TraceViewerPlugin/build --config Release
```
---

## Contributing

Contributions are welcome! Feel free to fork the repository, open an issue, or submit a pull request.

## License

This project is licensed under the [GPL-3.0 license](LICENSE).

## Credits

- [x64dbg](https://x64dbg.com/) and its plugin SDK & documentation
- Execution Trace Viewer for original inspiration

## Author

[survivalizeed](https://github.com/survivalizeed)
