using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using TraceViewer.Core;

namespace TraceViewer
{
    public partial class MainWindow : Window
    {
        public bool IsBookmarked(int rowId)
        {
            if (ActiveTrace != null)
                return ActiveTrace.BookmarkSet.Contains(rowId);

            foreach (var bm in BookmarkViewItems)
            {
                if (bm.RowId == rowId)
                    return true;
            }
            return false;
        }

        public void AddOrRemoveBookmark(TraceRow row)
        {
            if (row == null) return;
            int targetId = row.Id;

            if (ActiveTrace != null && ActiveTrace.BookmarkSet.Contains(targetId))
            {
                for (int i = 0; i < BookmarkViewItems.Count; i++)
                {
                    if (BookmarkViewItems[i].RowId == targetId)
                    {
                        BookmarkViewItems.RemoveAt(i);
                        break;
                    }
                }
                ActiveTrace.BookmarkSet.Remove(targetId);
                ActiveTrace.Bookmarks.Remove(targetId);
                TraceMiniTimeline?.InvalidateMarkers();
                return;
            }

            if (ActiveTrace == null)
            {
                for (int i = 0; i < BookmarkViewItems.Count; i++)
                {
                    if (BookmarkViewItems[i].RowId == targetId)
                    {
                        BookmarkViewItems.RemoveAt(i);
                        TraceMiniTimeline?.InvalidateMarkers();
                        return;
                    }
                }
            }

            var item = new BookmarkItem(targetId, row.Ip, row.Disasm ?? "", row.comments ?? "");
            BookmarkViewItems.Add(item);
            if (ActiveTrace != null)
            {
                ActiveTrace.BookmarkSet.Add(targetId);
                ActiveTrace.Bookmarks.Add(targetId);
            }
            TraceMiniTimeline?.InvalidateMarkers();
        }

        public void RemoveBookmarkItem(BookmarkItem item)
        {
            if (item == null) return;
            BookmarkViewItems.Remove(item);
            if (ActiveTrace != null)
            {
                ActiveTrace.BookmarkSet.Remove(item.RowId);
                ActiveTrace.Bookmarks.Remove(item.RowId);
            }
            TraceMiniTimeline?.InvalidateMarkers();
        }

        public void SyncBookmarkComment(int rowId, string comment)
        {
            if (!IsBookmarked(rowId)) return;
            for (int i = 0; i < BookmarkViewItems.Count; i++)
            {
                if (BookmarkViewItems[i].RowId == rowId)
                {
                    BookmarkViewItems[i].SyncCommentFromTrace(comment);
                    break;
                }
            }
        }

        private void BookmarkItem_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            if (sender is FrameworkElement fe && fe.DataContext is BookmarkItem item)
            {
                DisasmViewButton_MouseDown(null, null);
                ScrollTo(item.RowId);
            }
        }

        private void BookmarkJumpToDisasm_Click(object sender, RoutedEventArgs e)
        {
            if (sender is MenuItem mi && mi.DataContext is BookmarkItem item)
            {
                DisasmViewButton_MouseDown(null, null);
                ScrollTo(item.RowId);
            }
        }

        private void BookmarkRemove_Click(object sender, RoutedEventArgs e)
        {
            if (sender is MenuItem mi && mi.DataContext is BookmarkItem item)
            {
                RemoveBookmarkItem(item);
            }
        }

        private void BookmarkComment_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                Keyboard.ClearFocus();
                e.Handled = true;
            }
        }
    }
}
