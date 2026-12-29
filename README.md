# Trace Viewer

[![GitHub Stars](https://img.shields.io/github/stars/survivalizeed/TraceViewer?style=social)](https://github.com/survivalizeed/TraceViewer)
[![GitHub Issues](https://img.shields.io/github/issues/survivalizeed/TraceViewer)](https://github.com/survivalizeed/TraceViewer/issues)
[![GitHub Last Commit](https://img.shields.io/github/last-commit/survivalizeed/TraceViewer)](https://github.com/survivalizeed/TraceViewer/commits/main)
[![License](https://img.shields.io/github/license/survivalizeed/TraceViewer)](https://github.com/survivalizeed/TraceViewer/blob/master/LICENSE)

**Inspect, Live-Stream, Diff, Analyze, and Deobfuscate x64dbg Execution Traces at High Speed.**

Trace Viewer is a modern C# WPF reverse-engineering environment paired with a native C++/MASM **x64dbg In-Process JIT Tracing Plugin** (`TraceViewerPlugin.dp64` + `TraceAgent64.dll`). Whether you are analyzing VMProtect/virtualized binaries, unpacking malware, diffing execution paths and concrete register/memory values, or slicing complex data flows, Trace Viewer gives you a fast, monochrome, analyst-first workflow.

---

## Highlights & Features

### 1. Live Tracing from x64dbg (Fast Debugger, Frida Stalker, Intel PT & Legacy JIT)
- **Fast Debugger Trace (`tvtrace`, Default):** Safe TitanEngine/GleeBug callback stepping with full register & memory deltas, smart system-DLL skipping (logs API calls, string previews, and `RAX` return values), and unlimited streaming over `\\.\pipe\TraceViewerBridge`.
- **Frida Stalker Single-Thread Trace (`tvfs`, No Admin / No BSOD):** Runs an isolated static native host (`TraceStalkerHost.exe`, built against `frida-core-devkit`) that attaches `Stalker.follow(tid)` to **only the paused target thread** — safe even on 170+ thread processes with zero kernel-driver involvement and zero ring-buffer wrap. Streams compact `(srcRip, dstRip)` edges and executable snapshots over `\\.\pipe\TraceViewerBridge` (`FS LIVE:` badge, `[LIVE FS]` tab). Respects `Skip System DLLs` via `Stalker.exclude`.
  - Modes: **`block`** (default for `tvfs`, full dynamic execution order & hit counts) and **`compile`** (fast unique basic-block coverage, toggled via `Plugins → TraceViewer Bridge → Frida Stalker Mode: ...` or optional CLI arg).
- **Multi-Sample Frida Stalker Set Diff (`tvfsset`, `.ptset`):** Same A/B auto-restart workflow and `.ptset` output as `tviptset`, using `<<FSSTART>>` and `<<FSEND>>` x64dbg comments. Defaults to **`block`** mode with **in-host C++ `(src, dst) -> hitCount` aggregation** inside `TraceStalkerHost.exe`, transferring only unique edges + exact hit counts (catching early loop exits without streaming millions of raw events). Pass `compile` optionally for ultra-fast unique block coverage.
- **Intel PT Branch-Only Realtime Trace (`tvipt`, Admin):** Hardware-assisted control-flow tracing via Windows `ipt.sys` + statically linked `libipt` across all user modules. Streams compact `(srcRip, dstRip)` edges and executable code snapshots (`BranchBatch` / `ModuleSnapshot`), reconstructing basic blocks lazily in Trace Viewer without fabricating register/memory values.
  - Per-thread ToPA buffer sizing is configurable (`0` = Auto, `1..16` MB) with safety caps against kernel-pool exhaustion and explicit ring-buffer wrap warnings.
- **Multi-Sample Intel PT Set Diff (`tviptset`, `.ptset`):** Records two groups of ASLR-normalized samples (`A` vs `B`) with automatic process restarts between `<<PTSTART>>` and `<<PTEND>>` x64dbg comments. Temporarily disables existing breakpoints during capture and restores them afterward. Saves a compact `.ptset` file (auto-opened in Trace Viewer's `DIFF` tab via `PtSetReady`).
- **Legacy In-Process JIT Agent (`tvjit`, Experimental):** Retained in the build via `TraceAgent64.dll` for opt-in experimental use.
- **Standalone Export:** Export any live-streamed trace directly to standard `.trace64` via `FILE → Export Trace (.trace64)...` or save it inside a `.tvproj` archive.

### 2. Trace Diff, PT-Set Noise Filtering & Duo Navigation
- **Branch Divergence Analysis:** Automatically aligns two traces (with ASLR & stack normalization), highlights every conditional branch divergence, identifies flag/register causes, and tracks reconvergence points.
- **PT-Set Noise-Filtered Diff (`PT SET...`):** Load any `.ptset` archive (or auto-open after `tviptset` / `tvfsset`) to filter out run-to-run noise across samples and isolate reproducible `FLIPS` (default), `ONLY A`, `ONLY B`, and `COUNT` (cleanly separated hit-count ranges, e.g., early loop exits `3×` vs. `10×`) with a `MIN:` consistency threshold (`100%`–`70%`).
- **Go to in x64dbg:** Jump directly from any row in the `DIFF` view (ASLR-safe `module + RVA` in PT-Set mode or resolved `module+RVA` / address in 1:1 mode) or `DISASM` context menu into x64dbg over the `\\.\pipe\TraceViewerCmd` command pipe (accessible from non-elevated Trace Viewer to elevated x64dbg).
- **Smart Copy (`DISASM` & `DIFF`):** Right-click context menus (grouped with dividers) provide `Copy address`, ASLR-safe `Copy module+RVA`, `Copy register value` (from `RegistersView` or clicked register tokens in `DISASM`), and `Go to in x64dbg` / `Diff Slice (F9)` in both `DIFF` lists. Quick feedback appears briefly in the status badge toast.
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
- **Live x64dbg Status Badge:** Displays explicit bridge state (`x64dbg: waiting`, `x64dbg: connected (no target)`, `x64dbg: paused · <module>`, `x64dbg: running · <module> (pid <pid>)`, `LIVE:` / `PT LIVE:` row/edge counts and rates, `PT-SET: A 3/5` progress, and clickable `PT-SET ready — click to open` when a capture completes outside the `DIFF` tab). Includes a rich tooltip/click popover (`PID`, `TID`, `RIP`, module, last plugin `StatusLog` warning such as Intel PT ring-buffer wraps, `TraceViewerCmd` status, and last update age) plus temporary 2–3s action toasts (`jumped → ...`, `copied: ...`, `exported: ...`, errors).
- **Mini-Timeline Overview Strip:** A narrow vertical overview strip beside `TraceScrollBar` in `DISASM` renders throttled, monochrome/muted ticks for bookmarks, active Backward Slice / Forward Taint hits, and non-empty comments. Click or drag to jump directly to that position in the trace.
- **Auto String Comments (Virtual Gray Hints):** Automatically resolves likely ASCII & UTF-16LE string literals (min length 4) from trace memory accesses, step-accurate reconstructed **stack & heap** (`TraceMemoryState`, including multi-write stack strings), disassembly immediates, register changes, optional loaded PE/dump files, and live x64dbg memory reads (`ReadMemory` command over `\\.\pipe\TraceViewerCmd`). Displayed as non-intrusive gray overlays in empty `COMMENTS` cells with full tooltips (encoding, source, address) without modifying user comments; enabled by default and toggleable under `EDITOR → Settings`.
- **Memory-Efficient Storage, ASCII Dump Column & Follow Deref in Stack/Heap:** Checkpoint + copy-on-write delta `TraceRegisterStore` and snapshot-indexed `TraceMemoryState` for instant Stack & Heap inspection at any step, with a muted gray ASCII sidebar (`| Hello...`) rendered in ascending byte order alongside every Stack and Heap line. Right-click any instruction referencing a pointer (supports single & multi-level **double derefs**, skipping the already-auto-scrolled raw slot) or right-click a register token and select **`Follow in Stack/Heap (0x... ← *0x...)`** (plus optional intermediate **`Follow ptr in ...`**) to jump straight to the target data.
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
3. Launch **TraceViewer.exe** and **x64dbg** (the status badge in TraceViewer will switch from `x64dbg: waiting` to `x64dbg: connected (no target)` and update live on attach, pause, resume, step, and detach).
4. Pause your target in x64dbg and start tracing via:
   - Menu: `Plugins → TraceViewer Bridge → Start Fast Trace (Safe Debugger)` (default), `Start Frida Stalker Trace (Single-Thread)` (no Admin/no BSOD), or `Start Intel PT Trace (Branch-Only, Realtime)` (requires Admin)
   - Multi-sample Set Diff: place `<<FSSTART>>` / `<<FSEND>>` comments for Frida Stalker (`Start Frida Stalker Set Diff (A/B Auto-Restart)...` or `tvfsset [count] [block|compile]`), or `<<PTSTART>>` / `<<PTEND>>` comments for Intel PT (`Start Intel PT Set Diff (A/B Auto-Restart)...` or `tviptset [count]`)
   - Command bar: `tvtrace [maxSteps] [skipSystemDlls] [stopAddress]`, `tvfs [stopAddr] [block|compile]`, `tvfsset [count] [block|compile]`, `tvipt [stopAddr] [bufferMb]`, `tviptset [count]`, `tvto <addr>`, `tvsafe`, `tvjit` (legacy), `tvstop`, `tvstatus`.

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

### Build x64dbg Plugin (C++ / MASM, static `libipt`)
```powershell
cmake -S TraceViewerPlugin -B TraceViewerPlugin/build -A x64 `
  -DX64DBG_SDK_DIR="C:/path/to/x64dbg/pluginsdk" `
  -DX64DBG_PLUGIN_DEPLOY_DIR="C:/path/to/x64dbg/release/x64/plugins"

cmake --build TraceViewerPlugin/build --config Release
```
Note: `libipt` is fetched and linked statically via CMake `FetchContent` (`/MT`). For `TraceStalkerHost.exe`, place the extracted official `frida-core-devkit-<ver>-windows-x86_64` package at `TraceViewerPlugin/build/_deps/frida-core-devkit` (or pass `-DFRIDA_CORE_DEVKIT_DIR=...`).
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
