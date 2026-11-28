using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;
using TraceViewer.UserControls;
using TraceViewer.UserWindows;

namespace TraceViewer
{
    public partial class MainWindow : Window
    {
        private async void Drop(object sender, DragEventArgs e)
        {
            try
            {
                if (e.Data.GetDataPresent(DataFormats.FileDrop))
                {
                    string[] files = (string[])e.Data.GetData(DataFormats.FileDrop);
                    if (files != null && files.Length > 0)
                    {
                        foreach (string filePath in files)
                        {
                            string ext = Path.GetExtension(filePath);
                            if (ext.Equals(".trace64", StringComparison.OrdinalIgnoreCase))
                            {
                                await OpenTraceInNewTabAsync(filePath);
                            }
                            else if (ext.Equals(".tvproj", StringComparison.OrdinalIgnoreCase))
                            {
                                await OpenProjectAsync(filePath);
                                break;
                            }
                            else
                            {
                                var messageDialog = new MessageDialog("Invalid file type. Use a .trace64 or .tvproj file!");
                                messageDialog.ShowDialog();
                                break;
                            }
                        }
                    }
                }
            }
            finally
            {
                DragLeave(null, null);
            }
        }

        private void DragEnter(object sender, DragEventArgs e)
        {
            MainView.Opacity = 0;
            DropZone.Visibility = Visibility.Visible;
        }

        private void DragLeave(object? sender, DragEventArgs? e)
        {
            MainView.Opacity = 1;
            DropZone.Visibility = Visibility.Hidden;
        }

        public void Unload()
        {
            foreach (var doc in OpenTraces)
            {
                doc.TraceData.Trace.Clear();
                doc.TraceData.RegisterStore = null;
                doc.MemoryState.Clear();
                doc.GraphState.Clear();
            }
            OpenTraces.Clear();
            _current_project_path = "";

            ActiveTrace = null;
            SwitchToTrace(null);

            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
        }

        private async void OpenTrace_Click(object sender, RoutedEventArgs e)
        {
            var openFileDialog = new OpenFileDialog
            {
                Filter = "Trace Files (*.trace64)|*.trace64",
                FilterIndex = 1,
                Multiselect = true
            };
            if (openFileDialog.ShowDialog() == true)
            {
                foreach (string file in openFileDialog.FileNames)
                {
                    await OpenTraceInNewTabAsync(file);
                }
            }
        }

        private async void OpenProject_Click(object sender, RoutedEventArgs e)
        {
            var openFileDialog = new OpenFileDialog
            {
                Filter = "Trace Viewer Project (.tvproj)|*.tvproj",
                FilterIndex = 1,
                Multiselect = false
            };
            if (openFileDialog.ShowDialog() == true)
            {
                await OpenProjectAsync(openFileDialog.FileName);
            }
        }

        public void OpenProject(string filename)
        {
            _ = OpenProjectAsync(filename);
        }

        public async Task OpenProjectAsync(string filename)
        {
            if (_isLoadingTraceOrProject) return;
            _isLoadingTraceOrProject = true;

            Unload();
            _current_project_path = filename;
            Stats.Content = $"Loading project {Path.GetFileName(filename)}...";
            UpdateWindowTitle();

            try
            {
                var loadedDocs = await Task.Run(() =>
                {
                    TraceHandler.EnsureMnemonicsLoaded();
                    Project project = ProjectLoader.OpenProject(filename);

                    var docs = new List<TraceDocument>(project.Traces.Count);
                    foreach (var entry in project.Traces)
                    {
                        var trace = entry.TraceData;

                        if (entry.Comments != null)
                        {
                            foreach (var item in entry.Comments)
                            {
                                if (item.Id >= 0 && item.Id < trace.Trace.Count)
                                    trace.Trace[item.Id].comments = item.Text;
                            }
                        }

                        if (entry.Blocks != null)
                        {
                            foreach (var block in entry.Blocks)
                            {
                                if (block.Id >= 0 && block.Id < trace.Trace.Count)
                                {
                                    var row = trace.Trace[block.Id];
                                    if (row != null)
                                    {
                                        row.block = string.IsNullOrWhiteSpace(block.Name) ? $"Block_{block.Id}" : block.Name;
                                        row.isBlockStart = true;
                                    }
                                }
                            }
                        }

                        var memState = TraceMemoryState.Compose(trace);
                        var graphState = TraceGraphState.BuildFromTrace(trace);

                        docs.Add(new TraceDocument
                        {
                            Id = entry.Id,
                            DisplayName = string.IsNullOrWhiteSpace(entry.DisplayName)
                                ? TraceDocument.DeriveDisplayName(trace.Filename)
                                : entry.DisplayName,
                            FilePath = trace.Filename,
                            TraceData = trace,
                            MemoryState = memState,
                            GraphState = graphState,
                            HiddenRows = entry.HiddenRows ?? [],
                            DeObHiddenRows = entry.DeObHiddenRows ?? [],
                            Bookmarks = entry.Bookmarks ?? [],
                            BookmarkSet = new HashSet<int>(entry.Bookmarks ?? []),
                            Notes = entry.Notes ?? "",
                            ScrollTopIndex = entry.ScrollTopIndex,
                            StackAlignmentBase = entry.StackAlignmentBase,
                            StackAlignment = entry.StackAlignment > 0 ? entry.StackAlignment : 8,
                            HeapAlignmentBase = entry.HeapAlignmentBase,
                            HeapAlignment = entry.HeapAlignment > 0 ? entry.HeapAlignment : 8,
                            DumpulatorScript = entry.DumpulatorScript,
                            DumpFilePath = entry.DumpFilePath,
                            DumpFileName = entry.DumpFileName,
                            BlocksDirty = true
                        });
                    }

                    return (docs, project.ActiveTraceIndex);
                });

                foreach (var doc in loadedDocs.docs)
                    OpenTraces.Add(doc);

                if (OpenTraces.Count > 0)
                {
                    int activeIdx = Math.Clamp(loadedDocs.ActiveTraceIndex, 0, OpenTraces.Count - 1);
                    SwitchToTrace(OpenTraces[activeIdx]);
                }
                else
                {
                    Stats.Content = "";
                    UpdateWindowTitle();
                }
            }
            catch (Exception ex)
            {
                Stats.Content = "";
                var msg = new MessageDialog($"Failed to open project:\r\n{ex.Message}");
                msg.ShowDialog();
            }
            finally
            {
                _isLoadingTraceOrProject = false;
            }
        }

        private void SaveProject_Click(object sender, RoutedEventArgs e)
        {
            if (OpenTraces.Count == 0 && TraceHandler.Trace == null)
                return;

            string filename = _current_project_path;
            if (string.IsNullOrEmpty(filename))
            {
                var saveFileDialog = CreateSaveFileDialog();
                if (saveFileDialog.ShowDialog() == true)
                    filename = saveFileDialog.FileName;
                else
                    return;
            }

            _current_project_path = filename;
            UpdateWindowTitle();
            SaveProjectToFile(filename);
        }

        private void SaveProjectAs_Click(object sender, RoutedEventArgs e)
        {
            if (OpenTraces.Count == 0 && TraceHandler.Trace == null)
                return;

            var saveFileDialog = CreateSaveFileDialog();
            if (saveFileDialog.ShowDialog() == true)
            {
                _current_project_path = saveFileDialog.FileName;
                UpdateWindowTitle();
                SaveProjectToFile(saveFileDialog.FileName);
            }
        }

        private SaveFileDialog CreateSaveFileDialog()
        {
            return new SaveFileDialog
            {
                DefaultExt = ".tvproj",
                Filter = "Trace Viewer Project (.tvproj)|*.tvproj",
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Title = "Save as"
            };
        }

        private void SaveProjectToFile(string filename)
        {
            if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished)
                return;

            var project = Dispatcher.Invoke(() =>
            {
                SaveActiveTraceUiState();

                var proj = new Project
                {
                    Version = 3,
                    ActiveTraceIndex = ActiveTrace != null ? Math.Max(0, OpenTraces.IndexOf(ActiveTrace)) : 0
                };

                foreach (var doc in OpenTraces)
                {
                    var comments = new List<(int Id, string Text)>();
                    var blocks = new List<(int Id, string Name)>();
                    foreach (var row in doc.TraceData.Trace)
                    {
                        if (!string.IsNullOrEmpty(row.comments))
                            comments.Add((row.Id, row.comments));
                        if (row.isBlockStart)
                            blocks.Add((row.Id, row.block));
                    }

                    proj.Traces.Add(new ProjectTraceEntry
                    {
                        Id = doc.Id,
                        DisplayName = doc.DisplayName,
                        TraceData = doc.TraceData,
                        Comments = comments,
                        HiddenRows = new HashSet<int>(doc.HiddenRows),
                        DeObHiddenRows = new HashSet<int>(doc.DeObHiddenRows),
                        Blocks = blocks,
                        Bookmarks = new List<int>(doc.Bookmarks),
                        Notes = doc.Notes ?? "",
                        ScrollTopIndex = doc.ScrollTopIndex,
                        StackAlignmentBase = doc.StackAlignmentBase,
                        StackAlignment = doc.StackAlignment,
                        HeapAlignmentBase = doc.HeapAlignmentBase,
                        HeapAlignment = doc.HeapAlignment,
                        DumpulatorScript = doc.DumpulatorScript,
                        DumpFilePath = doc.DumpFilePath,
                        DumpFileName = doc.DumpFileName
                    });
                }

                if (proj.Traces.Count > 0)
                {
                    var active = proj.Traces[Math.Clamp(proj.ActiveTraceIndex, 0, proj.Traces.Count - 1)];
                    proj.TraceData = active.TraceData;
                    proj.Comments = active.Comments;
                    proj.HiddenRows = active.HiddenRows;
                    proj.DeObHiddenRows = active.DeObHiddenRows;
                    proj.Blocks = active.Blocks;
                    proj.Bookmarks = active.Bookmarks;
                    proj.Notes = active.Notes;
                    proj.DumpulatorScript = active.DumpulatorScript;
                    proj.DumpFilePath = active.DumpFilePath;
                    proj.DumpFileName = active.DumpFileName;
                }

                return proj;
            });

            lock (_saveLock)
            {
                ProjectWriter.SaveProject(project, filename);
            }
        }

        private async void RenewTrace_Click(object sender, RoutedEventArgs e)
        {
            if (ActiveTrace == null || TraceHandler.Trace == null)
                return;

            if (string.IsNullOrEmpty(_current_project_path))
            {
                var con = new ConfirmDialog("You need to save your project first.\r\nWould you like to do this now?");
                con.ShowDialog();
                if (con.GetResult())
                    SaveProject_Click(sender, e);
                else
                    return;
            }
            else
            {
                SaveProject_Click(sender, e);
            }

            var infoDialog = new MessageDialog(
                "Smart Trace Renew will load a new trace and automatically detect ASLR base shifts,\r\n" +
                "relocated addresses, and instruction context to re-apply your comments, blocks, bookmarks, and hidden rows.\r\n\r\n" +
                "A backup of your project will be created before renewing.", 900, 210);
            infoDialog.ShowDialog();

            var openFileDialog = new OpenFileDialog
            {
                Filter = "Trace Files (*.trace64)|*.trace64",
                FilterIndex = 1,
                Multiselect = false
            };
            if (openFileDialog.ShowDialog() != true)
                return;

            CreateBackUp("before_renew", true);

            SaveActiveTraceUiState();
            var oldDoc = ActiveTrace;
            var oldTrace = oldDoc.TraceData;
            var oldHidden = new HashSet<int>(oldDoc.HiddenRows);
            var oldBookmarks = new List<int>(oldDoc.Bookmarks);

            string newPath = openFileDialog.FileName;
            Stats.Content = $"Renewing {Path.GetFileName(newPath)}...";

            try
            {
                var renewed = await Task.Run(() =>
                {
                    var newTrace = TraceLoader.OpenX64dbgTrace(newPath);
                    if (newTrace.Trace.Count == 0)
                        return (newTrace, renewResult: (TraceRenewResult?)null, mem: new TraceMemoryState(), graph: new TraceGraphState());

                    var renewResult = TraceRenewEngine.Renew(new TraceRenewInput
                    {
                        OldTrace = oldTrace,
                        NewTrace = newTrace,
                        OldHiddenRows = oldHidden,
                        OldBookmarks = oldBookmarks
                    });

                    var mem = TraceMemoryState.Compose(newTrace);
                    var graph = TraceGraphState.BuildFromTrace(newTrace);
                    return (newTrace, renewResult: (TraceRenewResult?)renewResult, mem, graph);
                });

                if (renewed.renewResult == null)
                {
                    Stats.Content = "";
                    var err = new MessageDialog("The selected trace file was empty.");
                    err.ShowDialog();
                    return;
                }

                var renewResult = renewed.renewResult;

                oldDoc.TraceData.Trace.Clear();
                oldDoc.TraceData.RegisterStore = null;
                oldDoc.MemoryState.Clear();
                oldDoc.GraphState.Clear();

                oldDoc.TraceData = renewed.newTrace;
                oldDoc.MemoryState = renewed.mem;
                oldDoc.GraphState = renewed.graph;
                oldDoc.HiddenRows = renewResult.NewHiddenRows;
                oldDoc.Bookmarks = renewResult.NewBookmarks;
                oldDoc.BookmarkSet = new HashSet<int>(renewResult.NewBookmarks);
                oldDoc.FilePath = newPath;
                oldDoc.DisplayName = TraceDocument.DeriveDisplayName(newPath);
                oldDoc.ScrollTopIndex = 0;
                oldDoc.BlocksDirty = true;

                ActiveTrace = null;
                SwitchToTrace(oldDoc);

                var summaryDialog = new MessageDialog(renewResult.FormatSummary(), 720, 260);
                summaryDialog.ShowDialog();
            }
            catch (Exception ex)
            {
                Stats.Content = "";
                var err = new MessageDialog($"Failed to renew trace:\r\n{ex.Message}");
                err.ShowDialog();
            }
        }

        public void CreateBackUp(string message = "", bool timestamp = true)
        {
            if (string.IsNullOrEmpty(_current_project_path))
                return;
            string projectName = Path.GetFileNameWithoutExtension(_current_project_path);
            string projectDir = Path.GetDirectoryName(_current_project_path) ?? "";
            string backupPath = Path.Combine(projectDir, projectName + "_backup");
            Directory.CreateDirectory(backupPath);
            string backupFilename = timestamp
                ? $"{projectName}_{DateTime.Now:dd.MM.yy_HH.mm.ss}{message}.tvproj"
                : $"{projectName}{message}.tvproj";
            string backupFullPath = Path.Combine(backupPath, backupFilename);
            SaveProjectToFile(backupFullPath);
        }

        private void CloseCurrentTrace_Click(object sender, RoutedEventArgs e)
        {
            if (ActiveTrace != null)
                CloseTraceTab(ActiveTrace);
        }

        private void CloseProject_Click(object sender, RoutedEventArgs e)
        {
            Unload();
        }
    }
}
