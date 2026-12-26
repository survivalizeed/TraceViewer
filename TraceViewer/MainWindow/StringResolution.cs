using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using TraceViewer.Core;
using TraceViewer.Core.Analysis.Devirtualizer.Static;
using TraceViewer.Core.Bridge;

namespace TraceViewer
{
    public partial class MainWindow : Window
    {
        private readonly StringLiteralResolver _stringResolver = new();
        private string? _cachedDocumentId;
        private string? _cachedPeReaderPath;
        private IStringMemoryReader? _cachedPeReader;
        private IStepStringMemoryReader? _cachedStepReader;
        private readonly ConcurrentQueue<(int RowId, ulong Address)> _liveStringQueue = new();
        private readonly ConcurrentDictionary<ulong, byte> _liveStringInFlight = new();
        private int _liveStringWorkerRunning;

        internal bool IsX64DbgDebuggingForStrings =>
            _bridgeServer?.IsConnected == true && _lastX64DbgState?.IsDebugging == true;

        private void EnsureStringCacheMatchesActiveTab()
        {
            string? docId = ActiveTrace?.Id;
            if (!string.Equals(_cachedDocumentId, docId, StringComparison.Ordinal))
            {
                _cachedDocumentId = docId;
                _cachedPeReaderPath = null;
                _cachedPeReader = null;
                _cachedStepReader = ActiveTrace?.MemoryState != null
                    ? new TraceMemoryStringReader(ActiveTrace.MemoryState)
                    : null;
                _stringResolver.Clear();
            }
        }

        internal IStepStringMemoryReader? GetActiveStepStringMemoryReader()
        {
            EnsureStringCacheMatchesActiveTab();
            if (_cachedStepReader == null && ActiveTrace?.MemoryState != null)
                _cachedStepReader = new TraceMemoryStringReader(ActiveTrace.MemoryState);
            return _cachedStepReader;
        }

        internal IStringMemoryReader? GetActiveStringMemoryReader()
        {
            EnsureStringCacheMatchesActiveTab();
            string? dumpPath = ActiveTrace?.DumpFilePath;
            if (string.IsNullOrWhiteSpace(dumpPath))
                return null;

            if (!string.Equals(_cachedPeReaderPath, dumpPath, StringComparison.OrdinalIgnoreCase))
            {
                _cachedPeReaderPath = dumpPath;
                _cachedPeReader = null;
                _stringResolver.Clear();

                if (File.Exists(dumpPath))
                {
                    try
                    {
                        var pe = PeImage.Load(dumpPath);
                        _cachedPeReader = new PeStringMemoryReader(pe);
                    }
                    catch
                    {
                        // Non-PE or unreadable dump file; silently fall back to trace-only + live x64dbg.
                        _cachedPeReader = null;
                    }
                }
            }

            return _cachedPeReader;
        }

        internal ResolvedString? ResolveAutoStringForRow(TraceRow row)
        {
            if (row == null || !showAutoStringComments)
                return null;

            var peReader = GetActiveStringMemoryReader();
            var stepReader = GetActiveStepStringMemoryReader();
            var resolved = _stringResolver.ResolveRow(row, peReader, stepReader);
            if (resolved != null)
                return resolved;

            // If connected to an active x64dbg debug session, queue uncached pointer addresses asynchronously.
            if (IsX64DbgDebuggingForStrings)
            {
                var candidates = _stringResolver.ExtractCandidatePointers(row);
                for (int i = 0; i < candidates.Count; i++)
                {
                    ulong addr = candidates[i];
                    if (_stringResolver.TryGetCachedAddress(addr, out var cached))
                    {
                        if (cached != null)
                            return cached;
                        continue;
                    }

                    if (_stringResolver.IsKnownNegative(addr))
                        continue;

                    if (_liveStringInFlight.TryAdd(addr, 1))
                    {
                        _liveStringQueue.Enqueue((row.Id, addr));
                        EnsureLiveStringWorker();
                    }
                }
            }

            return null;
        }

        private void EnsureLiveStringWorker()
        {
            if (Interlocked.CompareExchange(ref _liveStringWorkerRunning, 1, 0) != 0)
                return;

            Task.Run(() =>
            {
                try
                {
                    int processed = 0;
                    var resolvedRows = new HashSet<int>();

                    while (processed < 64 && _liveStringQueue.TryDequeue(out var item))
                    {
                        processed++;
                        ulong addr = item.Address;
                        try
                        {
                            if (!IsX64DbgDebuggingForStrings)
                                continue;

                            if (_stringResolver.TryGetCachedAddress(addr, out _))
                                continue;

                            if (X64DbgCmdClient.TryReadMemory(addr, StringLiteralResolver.DefaultMaxScanLength, out byte[] data, timeoutMs: 80) && data.Length >= 2)
                            {
                                var decoded = _stringResolver.DecodeBuffer(data, _stringResolver.MinLength, "x64dbg", addr);
                                _stringResolver.CacheAddressResult(addr, decoded);
                                if (decoded != null)
                                {
                                    _stringResolver.InvalidateRow(item.RowId);
                                    resolvedRows.Add(item.RowId);
                                }
                            }
                            else
                            {
                                _stringResolver.CacheAddressResult(addr, null);
                            }
                        }
                        finally
                        {
                            _liveStringInFlight.TryRemove(addr, out _);
                        }
                    }

                    if (resolvedRows.Count > 0)
                    {
                        Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
                        {
                            if (!showAutoStringComments)
                                return;
                            foreach (var rowControl in InstructionViewItems)
                            {
                                if (rowControl.CurrentTraceRow != null && resolvedRows.Contains(rowControl.CurrentTraceRow.Id))
                                {
                                    rowControl.UpdateAutoStringComment();
                                }
                            }
                        }));
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _liveStringWorkerRunning, 0);
                    if (!_liveStringQueue.IsEmpty && IsX64DbgDebuggingForStrings)
                        EnsureLiveStringWorker();
                }
            });
        }

        internal void RefreshAutoStringComments()
        {
            if (!showAutoStringComments)
            {
                foreach (var row in InstructionViewItems)
                    row.UpdateAutoStringComment();
                return;
            }

            _stringResolver.Clear();
            foreach (var row in InstructionViewItems)
                row.UpdateAutoStringComment();
        }
    }
}
