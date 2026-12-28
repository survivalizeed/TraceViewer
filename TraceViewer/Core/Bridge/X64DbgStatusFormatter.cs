using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace TraceViewer.Core.Bridge
{
    public enum X64DbgBadgeKind
    {
        Waiting,
        ConnectedNoTarget,
        Paused,
        Running,
        Tracing,
        PtSetCapturing,
        PtSetReady,
        Toast,
        ToastError
    }

    public sealed record X64DbgBadgeSnapshot(
        bool IsConnected,
        DebugStateInfo? State,
        bool IsSessionTracing,
        bool IsIntelPt,
        int LiveRows,
        double LiveStepsPerSec,
        PtSetProgressInfo? PtSetProgress,
        string? PendingPtSetPath,
        string? LastStatusLog,
        DateTimeOffset? LastStatusLogTime,
        string? LastCmdError,
        DateTimeOffset? LastStateUpdateUtc,
        string? ToastText,
        bool ToastIsError,
        DateTimeOffset? ToastExpiresUtc,
        bool IsFridaStalker = false);

    public sealed record X64DbgBadgeView(
        string Text,
        X64DbgBadgeKind Kind,
        string Tooltip,
        string DetailsText,
        bool IsClickable,
        bool HasPendingPtSet);

    /// <summary>
    /// Formats live x64dbg bridge status badge text, tooltips, popovers, and temporary action toasts.
    /// </summary>
    public static class X64DbgStatusFormatter
    {
        public static readonly TimeSpan StaleThreshold = TimeSpan.FromSeconds(15);

        public static bool IsToastActive(X64DbgBadgeSnapshot snap, DateTimeOffset now)
            => !string.IsNullOrEmpty(snap.ToastText) && snap.ToastExpiresUtc.HasValue && snap.ToastExpiresUtc.Value > now;

        public static bool IsWarningStatusLog(string? message)
        {
            if (string.IsNullOrWhiteSpace(message))
                return false;
            return message.Contains("[WARN]", StringComparison.OrdinalIgnoreCase) ||
                   message.Contains("wrapped", StringComparison.OrdinalIgnoreCase) ||
                   message.Contains("error", StringComparison.OrdinalIgnoreCase) ||
                   message.Contains("failed", StringComparison.OrdinalIgnoreCase);
        }

        public static X64DbgBadgeView FormatBadge(X64DbgBadgeSnapshot snap, DateTimeOffset now)
        {
            bool hasPendingPtSet = !string.IsNullOrWhiteSpace(snap.PendingPtSetPath);
            string baseText;
            X64DbgBadgeKind baseKind;

            if (!snap.IsConnected)
            {
                baseText = "x64dbg: waiting";
                baseKind = X64DbgBadgeKind.Waiting;
            }
            else if (hasPendingPtSet)
            {
                baseText = "PT-SET ready \u2014 click to open";
                baseKind = X64DbgBadgeKind.PtSetReady;
            }
            else if (snap.PtSetProgress is { Active: true } prog)
            {
                string groupLabel = prog.Group == 0 ? "A" : "B";
                baseText = prog.Total > 0
                    ? $"PT-SET: {groupLabel} {prog.Current}/{prog.Total}"
                    : $"PT-SET: {groupLabel} {prog.Current}";
                baseKind = X64DbgBadgeKind.PtSetCapturing;
            }
            else if (snap.IsSessionTracing || snap.State?.IsTracing == true)
            {
                bool isFs = snap.IsFridaStalker || snap.State?.IsFridaStalkerActive == true;
                bool isPt = !isFs && (snap.IsIntelPt || snap.State?.IsIntelPtActive == true);
                string prefix = isFs ? "FS LIVE" : (isPt ? "PT LIVE" : "LIVE");
                string unit = (isFs || isPt) ? "edges" : "rows";
                double rateK = snap.LiveStepsPerSec / 1000.0;
                baseText = rateK > 0.1
                    ? string.Format(CultureInfo.InvariantCulture, "{0}: {1:N0} {2} ({3:0.0}k/s)", prefix, snap.LiveRows, unit, rateK)
                    : string.Format(CultureInfo.InvariantCulture, "{0}: {1:N0} {2}", prefix, snap.LiveRows, unit);
                baseKind = X64DbgBadgeKind.Tracing;
            }
            else if (snap.State is { IsDebugging: true } st)
            {
                string mod = string.IsNullOrWhiteSpace(st.ModuleName) ? $"pid {st.Pid}" : st.ModuleName;
                if (st.IsRunning)
                {
                    baseText = $"x64dbg: running \u00B7 {mod} (pid {st.Pid})";
                    baseKind = X64DbgBadgeKind.Running;
                }
                else
                {
                    baseText = $"x64dbg: paused \u00B7 {mod}";
                    baseKind = X64DbgBadgeKind.Paused;
                }
            }
            else
            {
                baseText = "x64dbg: connected (no target)";
                baseKind = X64DbgBadgeKind.ConnectedNoTarget;
            }

            string text = baseText;
            X64DbgBadgeKind kind = baseKind;
            if (IsToastActive(snap, now))
            {
                text = snap.ToastText!;
                kind = snap.ToastIsError ? X64DbgBadgeKind.ToastError : X64DbgBadgeKind.Toast;
            }

            string details = BuildDetailsText(snap, baseText, now);
            string tooltip = hasPendingPtSet
                ? $"{details}\n\nClick to open PT-SET in DIFF tab."
                : $"{details}\n\nClick for live bridge details.";

            return new X64DbgBadgeView(
                text,
                kind,
                tooltip,
                details,
                IsClickable: true,
                HasPendingPtSet: hasPendingPtSet);
        }

        private static string BuildDetailsText(X64DbgBadgeSnapshot snap, string stateLine, DateTimeOffset now)
        {
            var sb = new StringBuilder(256);
            sb.AppendLine(stateLine);

            if (snap.State is { } st && st.IsDebugging)
            {
                string mod = string.IsNullOrWhiteSpace(st.ModuleName) ? "-" : st.ModuleName;
                sb.AppendLine($"PID: {st.Pid}  TID: {st.Tid}");
                sb.AppendLine($"RIP: 0x{st.Rip:X}");
                sb.AppendLine($"Module: {mod}");
            }
            else
            {
                sb.AppendLine("PID: -  TID: -");
                sb.AppendLine("RIP: -");
                sb.AppendLine("Module: -");
            }

            if (!string.IsNullOrWhiteSpace(snap.PendingPtSetPath))
            {
                sb.AppendLine($"Pending PT-Set: {Path.GetFileName(snap.PendingPtSetPath)}");
            }

            string cmdLine = string.IsNullOrWhiteSpace(snap.LastCmdError)
                ? "TraceViewerCmd: ready"
                : $"TraceViewerCmd: error ({snap.LastCmdError})";
            sb.AppendLine(cmdLine);

            if (!string.IsNullOrWhiteSpace(snap.LastStatusLog))
            {
                string prefix = IsWarningStatusLog(snap.LastStatusLog) ? "Warning" : "Last log";
                string logAge = snap.LastStatusLogTime.HasValue
                    ? $" ({FormatAge(now - snap.LastStatusLogTime.Value)})"
                    : "";
                sb.AppendLine($"{prefix}{logAge}: {snap.LastStatusLog}");
            }

            if (snap.LastStateUpdateUtc.HasValue)
            {
                TimeSpan age = now - snap.LastStateUpdateUtc.Value;
                if (age < TimeSpan.Zero) age = TimeSpan.Zero;
                string staleTag = snap.IsConnected && age >= StaleThreshold ? " \u00B7 stale" : "";
                sb.Append($"Updated: {snap.LastStateUpdateUtc.Value.ToLocalTime():HH:mm:ss} ({FormatAge(age)}{staleTag})");
            }
            else
            {
                sb.Append("Updated: never");
            }

            return sb.ToString();
        }

        private static string FormatAge(TimeSpan age)
        {
            if (age < TimeSpan.Zero) age = TimeSpan.Zero;
            if (age.TotalSeconds < 60)
                return $"{(int)age.TotalSeconds}s ago";
            if (age.TotalMinutes < 60)
                return $"{(int)age.TotalMinutes}m {age.Seconds}s ago";
            return $"{(int)age.TotalHours}h {age.Minutes}m ago";
        }
    }
}
