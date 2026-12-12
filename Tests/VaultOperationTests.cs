using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Data.Common;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Crypture;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

internal static partial class RegressionTests
{
    private static void TestVaultOperations(string sDirectory)
    {
        // Closing a busy dialog must abandon both successful and failed directory lookups.
        foreach (bool bFail in new[] { false, true })
        {
            SqlServerVaultDialog oDialog = new SqlServerVaultDialog
            {
                Left = -20000, Top = -20000, ShowActivated = false, ShowInTaskbar = false,
                WindowStartupLocation = WindowStartupLocation.Manual
            };
            using ManualResetEventSlim oStarted = new ManualResetEventSlim();
            using ManualResetEventSlim oRelease = new ManualResetEventSlim();
            oDialog.Show();
            Action oWork = () =>
            {
                oStarted.Set();
                oRelease.Wait();
                if (bFail) throw new IOException("Directory server disconnected.");
            };
            Task oLookup = (Task)typeof(SqlServerVaultDialog).GetMethod("RunBusyAsync",
                System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)
                .Invoke(oDialog, new object[] { oWork });
            try
            {
                PumpUntil(() => oStarted.IsSet);
                Check(!oDialog.IsEnabled && !oLookup.IsCompleted,
                    "Escrow lookup keeps the dialog busy while directory work is pending");
            }
            finally
            {
                oDialog.Close();
                oRelease.Set();
                PumpUntil(() => oLookup.IsCompleted);
            }
            Check(oLookup.IsCanceled, bFail ? "Closing escrow selection discards a delayed directory error" :
                "Closing escrow selection prevents a delayed certificate picker");
        }

        IVaultStorage oPreviousStorage = CryptureEntities.Storage;
        var oSettings = Crypture.Properties.Settings.Default;
        string sLastVault = oSettings.LastVault;
        StringCollection oRecent = oSettings.RecentVaults;
        using RSA oKey = RSA.Create(2048);
        using X509Certificate2 oCert = Certificate(oKey, "Vault operations", DateTimeOffset.Now.AddDays(-1),
            DateTimeOffset.Now.AddDays(1));
        ItemBrowser oBrowser = null;
        try
        {
            SqliteVaultStorage oStorageA = new SqliteVaultStorage(Path.Combine(sDirectory, "switch-a.cryptdb"));
            SqliteVaultStorage oStorageB = new SqliteVaultStorage(Path.Combine(sDirectory, "switch-b.cryptdb"));
            foreach (var (oStorage, sLabel) in new[] { (oStorageA, "Vault A"), (oStorageB, "Vault B") })
            {
                oStorage.Create();
                CryptureEntities.Storage = oStorage;
                User oUser = new User { Certificate = oCert.RawData, Sid = "S-1-5-21-101-202-303-404" };
                using (CryptureEntities oContent = new CryptureEntities())
                {
                    oContent.Users.Add(oUser);
                    oContent.SaveChanges();
                }
                DatabaseOperations.SaveItem(new Item { Label = sLabel, ItemType = "text" },
                    Encoding.Unicode.GetBytes(sLabel), new[] { oUser });
            }

            foreach (SqliteVaultStorage oStorage in new[] { oStorageA, oStorageB })
            {
                using SqliteConnection oConnection = new SqliteConnection(oStorage.ConnectionString);
                oConnection.Open();
                using SqliteCommand oCommand = new SqliteCommand(
                    "CREATE TABLE CompactTest (Payload BLOB); " +
                    "INSERT INTO CompactTest VALUES (zeroblob(1048576)); DROP TABLE CompactTest;", oConnection);
                oCommand.ExecuteNonQuery();
            }
            byte[] oActiveBeforeCompact = File.ReadAllBytes(oStorageB.DisplayName);
            oStorageA.Compact();
            using (SqliteConnection oConnection = new SqliteConnection(oStorageA.ConnectionString))
            {
                oConnection.Open();
                using SqliteCommand oCommand = new SqliteCommand("PRAGMA freelist_count", oConnection);
                Check((long)oCommand.ExecuteScalar() == 0,
                    "Compaction reclaims pages in the storage instance's Vault");
            }
            Check(oActiveBeforeCompact.SequenceEqual(File.ReadAllBytes(oStorageB.DisplayName)),
                "Compacting another storage instance leaves the active Vault unchanged");

            // Capture the actual list query so attachments cannot accidentally be materialized during a refresh.
            List<string> oCommands = [];
            var oLoggedStorage = new FaultingVaultStorage(oStorageA, false) { CommandLog = oCommands.Add };
            var oListed = ItemBrowser.ReadVaultDataAsync(oLoggedStorage, default).GetAwaiter().GetResult();
            string sCipherQuery = oCommands.Single(s => s.Contains("FROM \"Cipher\""));
            Check(oListed.Items.Count == 1 && !sCipherQuery.Contains("CipherText") &&
                !sCipherQuery.Contains("ProtectedKey"),
                "The SQLite browser reads protection metadata without fetching any encrypted attachment");

            // Cancel a backup after its worker opens the temporary file and before releasing the source lock.
            string sCancelledBackup = Path.Combine(sDirectory, "cancelled-backup.cryptdb");
            using (SqliteConnection oLock = new SqliteConnection(oStorageA.ConnectionString))
            using (CancellationTokenSource oCancelBackup = new CancellationTokenSource())
            {
                oLock.Open();
                using SqliteCommand oCommand = oLock.CreateCommand();
                oCommand.CommandText = "CREATE TABLE BackupSample AS SELECT randomblob(2097152) AS Payload";
                oCommand.ExecuteNonQuery();
                oCommand.CommandText = "BEGIN EXCLUSIVE";
                oCommand.ExecuteNonQuery();
                Task oBackup = oStorageA.BackupAsync(sCancelledBackup, oCancelBackup.Token);
                try
                {
                    PumpUntil(() => Directory.GetFiles(sDirectory, "cancelled-backup.cryptdb.*.tmp").Length != 0);
                    oCancelBackup.Cancel();
                    PumpUntil(() => oBackup.IsCompleted);
                }
                finally
                {
                    oCommand.CommandText = "ROLLBACK";
                    oCommand.ExecuteNonQuery();
                }
                Check(oBackup.IsCanceled && !File.Exists(sCancelledBackup) &&
                    Directory.GetFiles(sDirectory, "cancelled-backup.cryptdb.*.tmp").Length == 0,
                    "Canceling a running file backup discards the temporary copy without publishing it");

                // A retry copies every page of a payload larger than a single backup batch.
                oStorageA.BackupAsync(sCancelledBackup, default).GetAwaiter().GetResult();
                using var oCopy = new SqliteConnection(new SqliteVaultStorage(sCancelledBackup).ConnectionString);
                oCopy.Open();
                oCommand.CommandText = "SELECT Payload FROM BackupSample";
                using var oReadCopy = new SqliteCommand(oCommand.CommandText, oCopy);
                Check(((byte[])oReadCopy.ExecuteScalar()).SequenceEqual((byte[])oCommand.ExecuteScalar()),
                    "Retrying a canceled backup preserves a multi-page attachment-sized payload");
                oCommand.CommandText = "DROP TABLE BackupSample";
                oCommand.ExecuteNonQuery();
            }

            // A failure after reading the candidate's rows must retain the original data and write target.
            oBrowser = new ItemBrowser
            {
                Width = 850, Left = -20000, Top = -20000, ShowActivated = false, ShowInTaskbar = false,
                WindowStartupLocation = WindowStartupLocation.Manual
            };
            ((CheckBox)oBrowser.FindName("oHideAccessible")).IsChecked = false;
            Task<bool> oInitialLoad = oBrowser.LoadVaultAsync(oStorageA, false);
            PumpUntil(() => oInitialLoad.IsCompleted);
            Check(oInitialLoad.Result, "SQLite opens through the asynchronous Vault operation");
            DataGrid oGrid = (DataGrid)oBrowser.FindName("oItemDataGrid");
            Item oOriginal = (Item)oGrid.Items[0];
            TextBox oSearch = (TextBox)oBrowser.FindName("oSearchTextBox");
            oSearch.Text = "Vault operations";
            Check(oGrid.Items.Count == 1 && ReferenceEquals(oGrid.Items[0], oOriginal),
                "Item search matches a recipient certificate's name");
            oSearch.Text = "S-1-5-21-101-202-303-404";
            Check(oGrid.Items.Count == 1 && ReferenceEquals(oGrid.Items[0], oOriginal),
                "Item search matches a recipient certificate's SID");
            oSearch.Text = "No matching certificate";
            Check(oGrid.Items.Count == 0, "Item search excludes unmatched recipient certificates");
            oSearch.Clear();
            oGrid.SelectedItem = oOriginal;
            FaultingVaultStorage oFailing = new FaultingVaultStorage(oStorageB, true);
            Task oFailed = ItemBrowser.PrepareVaultAsync(oFailing, false, CancellationToken.None);
            PumpUntil(() => oFailed.IsCompleted);
            Reject(() => oFailed.GetAwaiter().GetResult(), "A late Vault permission failure aborts the switch");
            Check(oFailing.RowsRead && ReferenceEquals(CryptureEntities.Storage, oStorageA) &&
                ReferenceEquals(oGrid.Items[0], oOriginal) && ReferenceEquals(oGrid.SelectedItem, oOriginal) &&
                oSettings.LastVault == oStorageA.DisplayName,
                "A failed switch preserves the active Vault, displayed rows, selection, and history");
            Check(LoadItem(oOriginal.ItemId).Label == oOriginal.Label,
                "The retained displayed row still addresses its original Vault");

            // Cancellation after fetching candidate data must keep actions disabled until loading has stopped.
            oBrowser.Show();
            foreach (double nFont in new[] { 12d, 18d })
            {
                oBrowser.FontSize = nFont;
                ((TextBlock)oBrowser.FindName("oDatabaseStatus")).FontSize = nFont;
                ((TextBlock)oBrowser.FindName("oCountStatus")).FontSize = nFont;
                ((Button)oBrowser.FindName("oCancelVaultOperationButton")).FontSize = nFont;
                oBrowser.UpdateLayout();
                Size oGridSize = oGrid.RenderSize;
                FrameworkElement oRoot = (FrameworkElement)oBrowser.Content;
                Point oCountPosition = ((TextBlock)oBrowser.FindName("oCountStatus"))
                    .TranslatePoint(new Point(), oRoot);
                FaultingVaultStorage oDelayed = new FaultingVaultStorage(oStorageB, false);
                Task<bool> oLoading = oBrowser.Dispatcher.InvokeAsync(() =>
                    oBrowser.LoadVaultAsync(oDelayed, false)).Task.Unwrap();
                PumpUntil(() => oDelayed.RowsRead);
                bool bRepainted = false;
                oBrowser.Dispatcher.BeginInvoke(new Action(() => bRepainted = true));
                PumpUntil(() => bRepainted);
                Button oCancel = (Button)oBrowser.FindName("oCancelVaultOperationButton");
                oBrowser.UpdateLayout();
                Rect oBounds = oCancel.TransformToAncestor(oRoot).TransformBounds(new Rect(oCancel.RenderSize));
                Check(!oLoading.IsCompleted && !oGrid.IsEnabled && oCancel.IsVisible &&
                    oBounds.Right <= oRoot.ActualWidth && oBounds.Bottom <= oRoot.ActualHeight,
                    "Loading repaints and keeps cancellation visible at minimum width, font " + nFont);
                Check(oGrid.RenderSize == oGridSize &&
                    (((TextBlock)oBrowser.FindName("oCountStatus")).TranslatePoint(new Point(), oRoot) -
                        oCountPosition).Length < 0.1,
                    "Busy feedback preserves the item list and status positions, font " + nFont);
                Task<bool> oSecondLoad = oBrowser.LoadVaultAsync(oStorageB, false);
                Check(oSecondLoad.IsCompletedSuccessfully && !oSecondLoad.Result,
                    "A second Vault switch cannot race an in-flight load");
                oCancel.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => oLoading.IsCompleted);
                Check(!oLoading.Result && oGrid.IsEnabled && !oCancel.IsVisible &&
                    ReferenceEquals(CryptureEntities.Storage, oStorageA) &&
                    ((Item)oGrid.Items[0]).Label == "Vault A" && oSettings.LastVault == oStorageA.DisplayName,
                    "Cancelled loading restores controls and retains the original Vault, font " + nFont);
                oBrowser.UpdateLayout();
                Check(oGrid.RenderSize == oGridSize,
                    "Cancelling a Vault operation preserves the item list size, font " + nFont);
            }
            // A real SQLite lock must not freeze either item opening or new-item recipient loading.
            foreach (Item oSelected in new Item[] { oOriginal, null })
            foreach (bool bCancel in new[] { false, true })
            {
                using SqliteConnection oBlocker = new SqliteConnection(oStorageA.ConnectionString);
                oBlocker.Open();
                using SqliteCommand oLock = new SqliteCommand("BEGIN EXCLUSIVE", oBlocker);
                oLock.ExecuteNonQuery();
                bool bOpened = false;
                bool bDataLoaded = false;
                DispatcherTimer oDismiss = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(25) };
                oDismiss.Tick += (s, e) =>
                {
                    ItemEditor oEditor = Application.Current.Windows.OfType<ItemEditor>()
                        .FirstOrDefault(w => w.Owner == oBrowser && w.IsVisible);
                    if (oEditor == null) return;
                    bOpened = true;
                    bDataLoaded = oEditor.UserList.Count == 1 && (oSelected == null
                        ? oEditor.ThisItem.ItemId == 0
                        : oEditor.ThisItem.ItemId == oOriginal.ItemId &&
                            oEditor.ThisItem.Cipher.CipherText?.Length > 0 && oEditor.UserListSelected.Count == 1);
                    oEditor.Close();
                };
                oDismiss.Start();
                Task oOpening = oBrowser.Dispatcher.InvokeAsync(() =>
                    oBrowser.OpenEditorAsync(oSelected)).Task.Unwrap();
                try
                {
                    Stopwatch oWatch = Stopwatch.StartNew();
                    PumpUntil(() => oWatch.ElapsedMilliseconds >= 300);
                    Check(!oOpening.IsCompleted && !bOpened && !oGrid.IsEnabled &&
                        ((ProgressBar)oBrowser.FindName("oVaultProgress")).IsVisible &&
                        ((TextBlock)oBrowser.FindName("oDatabaseStatus")).Text == "Loading item...",
                        "A locked Vault keeps the dispatcher and item-loading feedback responsive");
                    if (bCancel)
                        ((Button)oBrowser.FindName("oCancelVaultOperationButton"))
                            .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                }
                finally
                {
                    oLock.CommandText = "ROLLBACK";
                    oLock.ExecuteNonQuery();
                }
                try
                {
                    PumpUntil(() => oOpening.IsCompleted);
                    oOpening.GetAwaiter().GetResult();
                    PumpUntil(() => !((ProgressBar)oBrowser.FindName("oVaultProgress")).IsVisible);
                    Check(oGrid.IsEnabled && (bCancel ? !bOpened : bOpened && bDataLoaded),
                        bCancel ? "Cancelling item loading prevents a delayed editor from opening" :
                            "Item loading supplies the full encrypted item and recipients before showing the editor");
                }
                finally { oDismiss.Stop(); }
            }
            TestBlockedSqlCancellation(oBrowser, oCert);
            TestCertificateWriteResponsiveness(oBrowser, oStorageA);

            // Slow file creation must leave progress visible and the dispatcher responsive.
            using (ManualResetEventSlim oCreateGate = new ManualResetEventSlim())
            {
                SqliteVaultStorage oNewStorage = new SqliteVaultStorage(Path.Combine(sDirectory, "created.cryptdb"));
                FaultingVaultStorage oDelayedCreation = new FaultingVaultStorage(oNewStorage, false, oCreateGate);
                Task<bool> oCreating = oBrowser.LoadVaultAsync(oDelayedCreation, true);
                try
                {
                    PumpUntil(() => oDelayedCreation.CreationStarted);
                    bool bRepainted = false;
                    oBrowser.Dispatcher.BeginInvoke(new Action(() => bRepainted = true));
                    PumpUntil(() => bRepainted);
                    Check(!oCreating.IsCompleted && !oGrid.IsEnabled &&
                        ((ProgressBar)oBrowser.FindName("oVaultProgress")).IsVisible &&
                        ((TextBlock)oBrowser.FindName("oDatabaseStatus")).Text == "Creating Vault..." &&
                        oDelayedCreation.CreationThreadId != Environment.CurrentManagedThreadId,
                        "SQLite creation displays progress and runs off the UI thread");
                }
                finally { oCreateGate.Set(); }
                PumpUntil(() => oCreating.IsCompleted);
                Check(oCreating.Result && File.Exists(oNewStorage.DisplayName) && oGrid.IsEnabled &&
                    !((ProgressBar)oBrowser.FindName("oVaultProgress")).IsVisible &&
                    CryptureEntities.Storage.DisplayName == oNewStorage.DisplayName &&
                    oSettings.LastVault == oNewStorage.DisplayName,
                    "Successful SQLite creation publishes the new Vault and restores controls");
            }

            // A stale deletion must not remove another process's committed revision.
            CryptureEntities.Storage = oStorageB;
            Item oStale = ItemBrowser.ReadVaultDataAsync(oStorageB, default).GetAwaiter().GetResult().Items.Single();
            User oRecipient;
            using (CryptureEntities oContent = new CryptureEntities()) oRecipient = oContent.Users.Single();
            DatabaseOperations.SaveItem(LoadItem(1), Encoding.Unicode.GetBytes("New revision"),
                new[] { oRecipient });
            Reject(() => DatabaseOperations.DeleteItem(oStale), "SQLite rejects a stale item deletion");

            // Different writers can stamp two revisions with the same time.
            using (CryptureEntities oContent = new CryptureEntities())
            {
                oContent.Items.Single().ModifiedDate = oStale.ModifiedDate;
                oContent.SaveChanges();
            }
            Reject(() => DatabaseOperations.DeleteItem(oStale),
                "A matching timestamp alone cannot delete a newer SQLite revision");
            Item oCurrent = LoadItem(1);
            Check(Encoding.Unicode.GetString(ItemCryptography.Decrypt(oCurrent, oCurrent.Instances.Single(), oCert))
                == "New revision", "A rejected SQLite deletion preserves the newer encrypted content");
            Task<Exception>[] oDeletes = Enumerable.Range(0, 2).Select(_ => Task.Run(() =>
            {
                try { DatabaseOperations.DeleteItem(oCurrent); return null; }
                catch (Exception oError) { return oError; }
            })).ToArray();
            Task.WaitAll(oDeletes);
            Check(oDeletes.Count(t => t.Result == null) == 1 &&
                oDeletes.Count(t => t.Result is InvalidOperationException) == 1,
                "Concurrent SQLite deletions accept one displayed revision and reject the other");

            // Released timestamp encodings must remain deletable after parsing the displayed revision.
            CryptureEntities.Storage = oStorageA;
            using (SqliteConnection oConnection = new SqliteConnection(oStorageA.ConnectionString))
            {
                oConnection.Open();
                using SqliteCommand oCommand = new SqliteCommand(
                    "UPDATE Item SET ModifiedDate = '2020-04-05 12:13:14.123' WHERE ItemId = 1", oConnection);
                oCommand.ExecuteNonQuery();
            }
            DatabaseOperations.DeleteItem(ItemBrowser.ReadVaultDataAsync(oStorageA, default)
                .GetAwaiter().GetResult().Items.Single());
            using (CryptureEntities oContent = new CryptureEntities())
                Check(!oContent.Items.Any(), "SQLite revision checks accept released timestamp encodings");
        }
        finally
        {
            if (oBrowser != null)
            {
                oBrowser.Closing -= (CancelEventHandler)Delegate.CreateDelegate(
                    typeof(CancelEventHandler), oBrowser, "oItemBrowser_Closing");
                oBrowser.Close();
            }
            CryptureEntities.Storage = oPreviousStorage;
            oSettings.LastVault = sLastVault;
            oSettings.RecentVaults = oRecent;
            oSettings.Save();
        }
    }

    private static void TestCertificateWriteResponsiveness(ItemBrowser oBrowser, IVaultStorage oStorage)
    {
        var oSettings = Crypture.Properties.Settings.Default;
        bool bSelfSigned = oSettings.AllowSelfSignedCertificates;
        bool bRevocation = oSettings.PerformCertificateRevocationCheck;
        using RSA oKey = RSA.Create(2048);
        using X509Certificate2 oCert = Certificate(oKey, "Certificate writer", DateTimeOffset.Now.AddDays(-1),
            DateTimeOffset.Now.AddDays(1));
        try
        {
            oSettings.AllowSelfSignedCertificates = true;
            oSettings.PerformCertificateRevocationCheck = false;
            using SqliteConnection oBlocker = new(oStorage.ConnectionString);
            oBlocker.Open();
            using SqliteTransaction oTransaction = oBlocker.BeginTransaction();
            using ManualResetEventSlim oRelease = new();

            // A fallback release also lets a blocked dispatcher fail the test without hanging the test process.
            Task oUnlock = Task.Run(() =>
            {
                oRelease.Wait(TimeSpan.FromSeconds(10));
                oTransaction.Commit();
            });
            var oAdd = (Func<X509Certificate2, string, bool, Task<bool>>)Delegate.CreateDelegate(
                typeof(Func<X509Certificate2, string, bool, Task<bool>>), oBrowser, "AddCertificateAsync");
            Task<bool> oAdding = oBrowser.Dispatcher.InvokeAsync(() =>
                oAdd(oCert, CertificateOperations.CurrentUserSid, false)).Task.Unwrap();
            try
            {
                TextBlock oStatus = (TextBlock)oBrowser.FindName("oDatabaseStatus");
                PumpUntil(() => oAdding.IsCompleted || oStatus.Text == "Adding certificate...");
                Stopwatch oWatch = Stopwatch.StartNew();
                PumpUntil(() => oWatch.ElapsedMilliseconds >= 250);
                Check(!oAdding.IsCompleted && !oUnlock.IsCompleted &&
                    ((ProgressBar)oBrowser.FindName("oVaultProgress")).IsVisible &&
                    !((DataGrid)oBrowser.FindName("oItemDataGrid")).IsEnabled,
                    "Certificate enrollment keeps the dispatcher responsive while waiting for a SQLite writer");
            }
            finally
            {
                oRelease.Set();
                oUnlock.GetAwaiter().GetResult();
                PumpUntil(() => oAdding.IsCompleted);
            }
            Check(oAdding.GetAwaiter().GetResult(), "Certificate enrollment completes after the writer releases");
            using CryptureEntities oContent = new(oStorage);
            User oEnrolled = oContent.Users.Single(u => u.Certificate == oCert.RawData);
            Check(oEnrolled.Sid == null && ((DataGrid)oBrowser.FindName("oItemDataGrid")).IsEnabled,
                "Background enrollment preserves certificate ownership rules and restores Vault controls");
            oContent.Users.Remove(oEnrolled);
            oContent.SaveChanges();
        }
        finally
        {
            oSettings.AllowSelfSignedCertificates = bSelfSigned;
            oSettings.PerformCertificateRevocationCheck = bRevocation;
        }
    }

    private static void TestBlockedSqlCancellation(ItemBrowser oBrowser, X509Certificate2 oCert)
    {
        string sServer = Environment.GetEnvironmentVariable("CRYPTURE_TEST_SQLSERVER");
        if (String.IsNullOrWhiteSpace(sServer)) return;
        SqlConnectionStringBuilder oBuilder = new SqlConnectionStringBuilder(sServer)
        {
            InitialCatalog = "CryptureCancellationTest_" + Guid.NewGuid().ToString("N"), Pooling = false
        };
        SqlServerVaultStorage oStorage = new SqlServerVaultStorage(oBuilder.ConnectionString)
        {
            EscrowChoice = SqlServerEscrowChoice.ForCertificate(oCert.RawData,
                WindowsIdentity.GetCurrent().User.Value, "Cancellation test escrow")
        };
        IVaultStorage oPrevious = CryptureEntities.Storage;
        try
        {
            CreateVault(oStorage);
            using SqlConnection oConnection = new SqlConnection(oStorage.ConnectionString);
            oConnection.Open();
            using SqlTransaction oLock = oConnection.BeginTransaction();
            using (SqlCommand oCommand = new SqlCommand("SELECT * FROM Item WITH (TABLOCKX, HOLDLOCK)",
                oConnection, oLock)) oCommand.ExecuteNonQuery();
            Task<bool> oLoading = oBrowser.Dispatcher.InvokeAsync(() =>
                (Task<bool>)oBrowser.LoadVaultAsync(oStorage, false)).Task.Unwrap();
            bool bRepainted = false;
            oBrowser.Dispatcher.BeginInvoke(new Action(() => bRepainted = true));
            PumpUntil(() => bRepainted);
            using SqlCommand oBlocked = new SqlCommand("SELECT COUNT(*) FROM sys.dm_exec_requests " +
                "WHERE blocking_session_id = @@SPID", oConnection, oLock);
            PumpUntil(() => (int)oBlocked.ExecuteScalar() > 0);
            Check(!oLoading.IsCompleted, "SQL loading leaves the dispatcher responsive while server work is pending");
            ((Button)oBrowser.FindName("oCancelVaultOperationButton"))
                .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => oLoading.IsCompleted);
            Check(!oLoading.Result && ReferenceEquals(CryptureEntities.Storage, oPrevious),
                "SQL cancellation ends pending I/O without switching the active Vault");
            oLock.Rollback();
        }
        finally
        {
            SqlConnectionStringBuilder oMaster = new SqlConnectionStringBuilder(sServer) { InitialCatalog = "master" };
            using SqlConnection oConnection = new SqlConnection(oMaster.ConnectionString);
            oConnection.Open();
            using SqlCommand oDrop = new SqlCommand("DROP DATABASE [" + oBuilder.InitialCatalog + "]", oConnection);
            oDrop.ExecuteNonQuery();
        }
    }

    private sealed class FaultingVaultStorage(IVaultStorage oInner, bool bFailPermissions,
        ManualResetEventSlim oCreateGate = null) : IVaultStorage
    {
        internal volatile bool RowsRead;
        internal volatile bool CreationStarted;
        internal int CreationThreadId;
        public string ConnectionString => oInner.ConnectionString;
        public string DisplayName => oInner.DisplayName;
        public bool IsSqlServer => oInner.IsSqlServer;
        public bool SupportsCompact => oInner.SupportsCompact;
        internal Action<string> CommandLog { get; init; }
        public void Configure(DbContextOptionsBuilder oOptions)
        {
            oInner.Configure(oOptions);
            if (CommandLog != null)
                oOptions.LogTo(CommandLog, [RelationalEventId.CommandExecuted]);
        }
        public async Task CreateAsync(CancellationToken oCancellation)
        {
            if (oCreateGate != null)
            {
                CreationThreadId = Environment.CurrentManagedThreadId;
                CreationStarted = true;
                oCreateGate.Wait();
            }
            await oInner.CreateAsync(oCancellation);
        }
        public Task ValidateAsync(CancellationToken oCancellation) => oInner.ValidateAsync(oCancellation);
        public Task ReadSnapshotAsync(CryptureEntities oContent, Func<Task> oRead, CancellationToken oCancellation) =>
            oInner.ReadSnapshotAsync(oContent, oRead, oCancellation);
        public DbConnection OpenHealthConnection() => oInner.OpenHealthConnection();
        public DbTransaction BeginHealthSnapshot(DbConnection oConnection) => oInner.BeginHealthSnapshot(oConnection);
        public Task BackupAsync(string sDestination, CancellationToken oCancellation) =>
            oInner.BackupAsync(sDestination, oCancellation);
        public void Compact() => oInner.Compact();

        public async Task<(bool CanEnroll, bool CanBackup)> ReadPermissionsAsync(CancellationToken oCancellation)
        {
            RowsRead = true;
            if (bFailPermissions) throw new IOException("The server disconnected during permission checks.");
            if (oCreateGate != null) return (true, true);
            await Task.Delay(Timeout.Infinite, oCancellation);
            return (true, true);
        }
    }
}
