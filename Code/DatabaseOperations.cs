using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using SQLitePCL;
using System.IO;
using System.Threading;
using System.Linq;
using System.Security.Principal;
using System.Security.Cryptography.X509Certificates;

namespace Crypture
{
    internal static class DatabaseOperations
    {
        // Shown when a save or removal loses a race with another Vault user.
        internal const string ChangedBeforeSave = "This item changed or was removed by another user. " +
            "Your edits have been kept open. Copy them before reopening the item.";
        internal const string ChangedBeforeRemoval = "This item changed or was removed by another user. " +
            "Refresh the list before removing it.";
        internal const string RecipientChanged = "A recipient certificate changed or was removed. " +
            "Copy your edits before reopening the item to review the recipients.";

        internal static void DeleteItem(Item oItem)
        {
            if (CryptureEntities.Storage is SqlServerVaultStorage oSqlServer)
            {
                SqlServerItemOperations.Delete(oSqlServer, oItem);
                return;
            }
            using CryptureEntities oContent = new CryptureEntities();

            // Each save creates a fresh vector even when two writers record the same timestamp.
            using var oTransaction = oContent.Database.BeginTransaction();
            var oStored = oContent.Items.Where(i => i.ItemId == oItem.ItemId)
                .Select(i => new { Item = i, i.Cipher.CipherVector }).SingleOrDefault();
            if (oStored == null || oStored.Item.ModifiedDate != oItem.ModifiedDate ||
                !oStored.CipherVector.AsSpan().SequenceEqual(oItem.Cipher?.CipherVector))
                throw new InvalidOperationException(ChangedBeforeRemoval);
            oContent.Items.Remove(oStored.Item);
            oContent.SaveChanges();
            oTransaction.Commit();
        }

        internal static void SaveItem(Item oItem, byte[] oPlainText, IEnumerable<User> oRecipients,
            string sProtectionDescriptor = null, FidoKeyAccess oFidoKey = null)
        {
            IVaultStorage oStorage = CryptureEntities.Storage;
            if (oFidoKey != null && oStorage.IsSqlServer)
                throw new InvalidOperationException("FIDO2 encryption is available for file Vaults. " +
                    "SQL Server Vaults require Windows or certificate recipients.");
            ContentEncryptionSuite nContentSuite = ItemCryptography.ReadContentEncryptionSuite();
            RecoveryPolicy oRecovery = RecoveryPolicy.ReadForStorage(oStorage, true);

            // Deduplicate enrolled recipients before adding a recovery certificate with no assigned ID.
            List<User> oUsers = sProtectionDescriptor == null && oRecipients != null
                ? oRecipients.DistinctBy(u => u.UserId).ToList() : [];
            User oRecoveryUser = null, oRecoveryOnly = null;

            // Prepare all recipient and recovery envelopes before taking the Vault's write lock.
            if (oRecovery.Certificate != null)
            {
                using (X509Certificate2 oCert = X509CertificateLoader.LoadCertificate(oRecovery.Certificate))
                    if (!CertificateOperations.CheckCertificateStatus(oCert))
                        throw new InvalidOperationException("The emergency recovery certificate is not valid for " +
                            "encryption. Check its expiry, trust, and certificate validation settings.");
                if (oStorage.IsSqlServer)
                {
                    using CryptureEntities oDirectory = new CryptureEntities(oStorage);
                    oRecoveryUser = oDirectory.Users.FirstOrDefault(u =>
                        u.IsEscrow && u.Certificate == oRecovery.Certificate) ??
                        throw new InvalidOperationException("The SQL Server recovery certificate must be " +
                            "enrolled by the Vault owner and designated as escrow for its verified " +
                            "Active Directory identity before saving.");
                }
                else oRecoveryUser = new User { Certificate = oRecovery.Certificate };
                if (oUsers.RemoveAll(u => u.Certificate.SequenceEqual(oRecovery.Certificate)) == 0)
                    oRecoveryOnly = oRecoveryUser;
            }
            Item oEncrypted = new Item { Label = oItem.Label, ItemType = oItem.ItemType };
            ItemCryptography.Encrypt(oEncrypted, oPlainText,
                oRecoveryUser == null ? oUsers : oUsers.Append(oRecoveryUser), sProtectionDescriptor,
                oRecovery.Descriptor, nContentSuite, oFidoKey, oRecoveryOnly);
            if (oStorage is SqlServerVaultStorage oSqlServer)
            {
                // SQL Server saves encrypted rows through a recipient-checked procedure.
                SqlServerItemOperations.Save(oSqlServer, oItem, oEncrypted);
                return;
            }
            using (CryptureEntities oContent = new CryptureEntities(oStorage))
            using (var oTransaction = oContent.Database.BeginTransaction())
            {
                // A restored Vault can assign a different certificate to a recipient ID from an open editor.
                if (oUsers.Count != 0)
                {
                    long[] oIds = oUsers.Select(u => u.UserId).ToArray();
                    var oCertificates = oContent.Users.Where(u => oIds.Contains(u.UserId))
                        .Select(u => new { u.UserId, u.Certificate }).ToDictionary(u => u.UserId, u => u.Certificate);
                    if (oUsers.Any(u => !oCertificates.TryGetValue(u.UserId, out byte[] oData) ||
                        !oData.AsSpan().SequenceEqual(u.Certificate)))
                        throw new InvalidOperationException(RecipientChanged);
                }

                // Resolve the recovery row atomically; its signature binds the certificate, not the row ID.
                if (oRecoveryUser != null)
                {
                    User oStoredRecovery = oContent.Users.FirstOrDefault(u => u.Certificate == oRecovery.Certificate);
                    if (oStoredRecovery == null)
                    {
                        oStoredRecovery = new User { Certificate = oRecovery.Certificate };
                        oContent.Users.Add(oStoredRecovery);
                        oContent.SaveChanges();
                    }
                    oEncrypted.Instances.Single(i => i.User == oRecoveryUser).UserId = oStoredRecovery.UserId;
                }
                Item oStored = null;
                if (oItem.ItemId != 0)
                {
                    oStored = oContent.Items.Include(i => i.Cipher).Include(i => i.Instances).AsSplitQuery()
                        .SingleOrDefault(i => i.ItemId == oItem.ItemId);
                    if (oStored == null || oStored.ModifiedDate != oItem.ModifiedDate ||
                        oStored.Cipher == null || oItem.Cipher == null ||
                        oStored.Cipher.CipherParams != oItem.Cipher.CipherParams ||
                        oStored.Cipher.ContentSuite != oItem.Cipher.ContentSuite ||
                        !oStored.Cipher.AuthenticationTag.AsSpan().SequenceEqual(oItem.Cipher.AuthenticationTag) ||
                        oStored.Cipher.ProtectionDescriptor != oItem.Cipher.ProtectionDescriptor ||
                        !oStored.Cipher.CipherVector.SequenceEqual(oItem.Cipher.CipherVector) ||
                        !oStored.Cipher.CipherText.SequenceEqual(oItem.Cipher.CipherText))
                        throw new InvalidOperationException(ChangedBeforeSave);
                }
                else
                {
                    oStored = new Item { CreatedDate = DateTime.UtcNow };
                    oContent.Items.Add(oStored);
                }

                oStored.Label = oItem.Label;
                oStored.ItemType = oItem.ItemType;
                oStored.ModifiedDate = DateTime.UtcNow;
                oStored.ModifiedBy = sProtectionDescriptor == null && oFidoKey == null ? oItem.ModifiedBy : null;
                using (WindowsIdentity oIdentity = WindowsIdentity.GetCurrent())
                    oStored.ModifiedByIdentity = oIdentity.Name;
                oStored.Cipher = oEncrypted.Cipher;
                oContent.Instances.RemoveRange(oStored.Instances.ToList());
                oStored.Instances.Clear();
                foreach (Instance oInstance in oEncrypted.Instances)
                {
                    // Save recipients by key; their certificate entities belong to the caller.
                    oInstance.User = null;
                    oStored.Instances.Add(oInstance);
                }
                try { oContent.SaveChanges(); }
                catch (DbUpdateConcurrencyException)
                {
                    throw new InvalidOperationException(ChangedBeforeSave);
                }
                oTransaction.Commit();
            }
        }

        internal static void ClaimCertificate(IVaultStorage oStorage, User oSelected)
        {
            // Match the certificate checked before confirmation even if the Vault was restored in the meantime.
            using CryptureEntities oContent = new CryptureEntities(oStorage);
            string sSid = CertificateOperations.CurrentUserSid;
            if (oContent.Users.Where(u => u.UserId == oSelected.UserId && u.Certificate == oSelected.Certificate)
                .ExecuteUpdate(oUpdate => oUpdate.SetProperty(u => u.Sid, sSid)) == 0)
                throw new InvalidOperationException("This certificate changed or was removed. Refresh the list.");
        }

        internal static void RemoveCertificate(User oSelected)
        {
            RecoveryPolicy oRecovery = RecoveryPolicy.ReadForStorage(CryptureEntities.Storage);
            using CryptureEntities oContent = new CryptureEntities();

            // SQL Server checks remaining recipients in its own procedure; SQLite holds the writer lock here.
            using var oTransaction = CryptureEntities.Storage.IsSqlServer ? null : oContent.Database.BeginTransaction();
            long nUserId = oSelected.UserId;
            User oUser = oContent.Users.Find(nUserId);
            if (oUser == null) return;
            if (!oUser.Certificate.AsSpan().SequenceEqual(oSelected.Certificate))
                throw new InvalidOperationException("This certificate changed. Refresh the list before removing it.");
            if (oRecovery.Certificate != null && oUser.Certificate.SequenceEqual(oRecovery.Certificate))
                throw new InvalidOperationException(
                    "The configured emergency recovery certificate cannot be removed.");
            if (CryptureEntities.Storage is SqlServerVaultStorage oSqlServer)
            {
                SqlServerItemOperations.RemoveCertificate(oSqlServer, nUserId);
                return;
            }
            if (oContent.Items.Any(i => i.Instances.Any(j => j.UserId == nUserId) &&
                !i.Instances.Any(j => j.UserId != nUserId) && (i.Cipher == null ||
                i.Cipher.CipherParams != ItemCryptography.FidoFormat &&
                (i.Cipher.CipherParams != ItemCryptography.RecoveryFormat ||
                    i.Cipher.ProtectionDescriptor == null))))
                throw new InvalidOperationException("This certificate is the only recipient " +
                    "for one or more items. Share those items with another certificate before removing it.");
            oContent.Users.Remove(oUser);
            oContent.SaveChanges();
            oTransaction.Commit();
        }

        internal static void CreateDatabase(string sPath, string sSchema)
        {
            using (FileStream oFile = new FileStream(sPath, FileMode.CreateNew, FileAccess.Write)) { }
            try
            {
                using (SqliteConnection oConnection = new SqliteConnection(new SqliteConnectionStringBuilder
                {
                    DataSource = sPath, ForeignKeys = true, Mode = SqliteOpenMode.ReadWrite, Pooling = false
                }.ConnectionString))
                {
                    oConnection.Open();
                    using (SqliteTransaction oTransaction = oConnection.BeginTransaction())
                    using (SqliteCommand oCommand = new SqliteCommand(sSchema, oConnection, oTransaction))
                    {
                        oCommand.ExecuteNonQuery();
                        oTransaction.Commit();
                    }
                }
            }
            catch
            {
                File.Delete(sPath);
                throw;
            }
        }

        internal static void BackupDatabase(string sSource, string sDestination,
            CancellationToken oCancellation = default)
        {
            oCancellation.ThrowIfCancellationRequested();
            if (File.Exists(sDestination))
                throw new IOException("Choose a new backup filename so an existing Vault is not overwritten.");

            string sTemporary = sDestination + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (SqliteConnection oSource = new SqliteConnection(new SqliteConnectionStringBuilder
                {
                    DataSource = sSource, Mode = SqliteOpenMode.ReadOnly, Pooling = false
                }.ConnectionString))
                using (SqliteConnection oDestination = new SqliteConnection(new SqliteConnectionStringBuilder
                {
                    DataSource = sTemporary, Pooling = false
                }.ConnectionString))
                {
                    oSource.Open();
                    oDestination.Open();

                    // Pin a single read snapshot while allowing cancellation during lock waits and copying.
                    using SqliteTransaction oSnapshot = oSource.BeginTransaction(deferred: true);
                    const int LockRetryMilliseconds = 100;
                    const int PagesPerBatch = 256;
                    long nStarted = Environment.TickCount64;
                    int nResult;
                    while (true)
                    {
                        oCancellation.ThrowIfCancellationRequested();
                        nResult = raw.sqlite3_exec(oSource.Handle, "SELECT 1 FROM sqlite_schema LIMIT 1");
                        if (nResult is not (raw.SQLITE_BUSY or raw.SQLITE_LOCKED) ||
                            Environment.TickCount64 - nStarted >= oSource.DefaultTimeout * 1000L) break;
                        oCancellation.WaitHandle.WaitOne(LockRetryMilliseconds);
                    }
                    oCancellation.ThrowIfCancellationRequested();
                    SqliteException.ThrowExceptionForRC(nResult, oSource.Handle);

                    using (var oBackup = raw.sqlite3_backup_init(oDestination.Handle, "main", oSource.Handle, "main"))
                    {
                        if (oBackup.IsInvalid)
                            SqliteException.ThrowExceptionForRC(raw.sqlite3_errcode(oDestination.Handle),
                                oDestination.Handle);
                        do
                        {
                            oCancellation.ThrowIfCancellationRequested();
                            nResult = raw.sqlite3_backup_step(oBackup, PagesPerBatch);
                        } while (nResult == raw.SQLITE_OK);
                        SqliteException.ThrowExceptionForRC(nResult, oDestination.Handle);
                    }
                    oSnapshot.Commit();
                }
                oCancellation.ThrowIfCancellationRequested();
                File.Move(sTemporary, sDestination);
            }
            finally
            {
                if (File.Exists(sTemporary)) File.Delete(sTemporary);
            }
        }
    }
}
