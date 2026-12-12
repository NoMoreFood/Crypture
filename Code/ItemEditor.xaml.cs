using System.Windows.Controls.Ribbon;
using Microsoft.EntityFrameworkCore;
using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Configuration;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Interop;

namespace Crypture
{
    public partial class ItemEditor : ThemedWindow
    {
        // Item format selector positions.
        private const int PlainTextTypeIndex = 0;
        private const int RichTextTypeIndex = 1;
        private const int TotpTypeIndex = 2;
        private const int FileTypeIndex = 3;

        // Encryption method selector positions.
        private const int UserProtectionIndex = 0;
        private const int CertificateProtectionIndex = 1;
        private const int FidoProtectionIndex = 2;

        // Windows principal scope selector positions.
        private const int DomainScopeIndex = 0;
        private const int LocalUserScopeIndex = 1;
        private const int LocalMachineScopeIndex = 2;

        // Principal matching selector positions.
        private const int AnyPrincipalIndex = 0;
        private const int AllPrincipalsIndex = 1;

        public Item ThisItem { get; set; }
        public ObservableCollection<User> UserList { get; set; }
        public ObservableCollection<User> UserListSelected { get; } = new ObservableCollection<User>();
        public byte[] BinaryItemData { get; set; }
        private bool bLoading = true;
        internal bool bHasChanges;
        internal bool bCompleted;
        internal bool bBusy;
        private bool bEditing;
        private bool bLoadingCertificates;
        private bool bClosed;
        private string sRecoveryDetails;
        private bool bRecoveryInvalid;
        private readonly CancellationTokenSource oCertificateCancellation = new CancellationTokenSource();
        internal Task CertificateLoading { get; private set; } = Task.CompletedTask;
        private readonly bool bDpapiNgEnabled = Properties.Settings.Default.EnableDpapiNgProtection;
        private readonly bool bCertificatesEnabled = Properties.Settings.Default.EnableCertificateProtection;
        private readonly bool bFidoEnabled = FidoKeyProtection.IsEnabled(CryptureEntities.Storage);
        private readonly FidoKeyEnvelope oSavedFido;
        private byte[] oFidoCredentialId;
        private readonly bool bDomainJoined = PrincipalProtection.IsDomainJoined;
        private readonly ObservableCollection<ProtectionPrincipal> PrincipalList =
            new ObservableCollection<ProtectionPrincipal>();
        private readonly string sStoredLabel;
        private readonly string sStoredItemType;
        private readonly long? nStoredModifiedBy;
        private readonly bool bIncludeOwnCertificates = true;
        private readonly List<byte[]> oRequiredCertificates = CertificateOperations.GetAutomaticCertificates();
        private readonly List<ProtectionPrincipal> oStoredPrincipals;
        private readonly bool bStoredRequireAll;

        internal static async Task<ItemEditor> CreateAsync(Item oItem = null,
            CancellationToken oCancellation = default)
        {
            // Read the saved item, its recipient choices, and its principal names before creating the window
            // on the dispatcher; each name can require a directory lookup.
            IVaultStorage oStorage = CryptureEntities.Storage;
            bool bLoadUsers = oItem != null || Properties.Settings.Default.EnableCertificateProtection ||
                CertificateOperations.GetAutomaticCertificates().Count != 0;
            var oData = await Task.Run(async () =>
            {
                using CryptureEntities oContent = new CryptureEntities(oStorage);
                Item oStored = null;
                List<User> oUsers = [];
                if (oItem != null || bLoadUsers)
                    await oStorage.ReadSnapshotAsync(oContent, async () =>
                    {
                        oStored = oItem == null ? null : await oContent.Items.Include(i => i.User)
                            .Include(i => i.Cipher).Include(i => i.Instances).ThenInclude(j => j.User).AsSplitQuery()
                            .SingleOrDefaultAsync(i => i.ItemId == oItem.ItemId, oCancellation);
                        if (bLoadUsers) oUsers = await oContent.Users.ToListAsync(oCancellation);
                    }, oCancellation);
                if (oItem != null && oStored == null)
                    throw new InvalidOperationException("This item has been removed. Refresh the list.");
                bool bRequireAll = false;
                List<ProtectionPrincipal> oPrincipals = ItemCryptography.UsesWindowsProtection(oStored?.Cipher)
                    ? PrincipalProtection.ParseDescriptor(oStored.Cipher.ProtectionDescriptor, out bRequireAll) : [];
                return (Item: oStored, Users: oUsers,
                    Principals: oPrincipals, RequireAll: bRequireAll);
            }, oCancellation);
            oCancellation.ThrowIfCancellationRequested();
            return new ItemEditor(oData.Item, oData.Users, oData.Principals, oData.RequireAll);
        }

        private ItemEditor(Item oItem, List<User> oUsers, List<ProtectionPrincipal> oSavedPrincipals,
            bool bSavedRequireAll)
        {
            // Apply configured choices only to new items; saved items supply their own settings.
            bool bNewItem = oItem == null;
            ThisItem = oItem ?? new Item();
            if (oItem?.Cipher?.CipherParams == ItemCryptography.FidoFormat)
                oSavedFido = FidoKeyProtection.Read(oItem.Cipher);
            UserList = new ObservableCollection<User>(oUsers);
            oStoredPrincipals = oSavedPrincipals;
            bStoredRequireAll = bSavedRequireAll;
            ConfigurationDefaults oDefaults = bNewItem ? new ConfigurationDefaults("NewItem") : null;
            if (bNewItem)
            {
                string sType = oDefaults.Choice("Type", "Text", "Text", "RichText", "Totp", "File");
                ThisItem.Label = oDefaults.Text("Label", "My New Item");
                ThisItem.ItemType = sType == "RichText" ? "richtext" : sType == "Totp" ? "totp" : sType == "File" &&
                    Properties.Settings.Default.ShowItemFileUpload ? "" : "text";
            }
            sStoredLabel = ThisItem.Label;
            sStoredItemType = ThisItem.ItemType;
            nStoredModifiedBy = ThisItem.ModifiedBy;
            string sProtection = oDefaults?.Choice("ProtectionMode", "Automatic",
                "Automatic", "UserBased", "CertificateBased", "Fido2") ?? "Automatic";
            string sScope = oDefaults?.Choice("WindowsScope", "Automatic",
                "Automatic", "Domain", "LocalUser", "LocalMachine") ?? "Automatic";
            bool bRequireAll = oDefaults?.Flag("RequireAllPrincipals", false) ?? false;
            bool bIncludeCurrentUser = oDefaults?.Flag("IncludeCurrentUser", true) ?? true;
            bIncludeOwnCertificates = oDefaults?.Flag("IncludeOwnCertificates", true) ?? true;
            DataContext = ThisItem;
            InitializeComponent();

            // Cancel pending certificate lookups when the editor closes.
            Closed += (s, e) =>
            {
                bClosed = true;
                oCertificateCancellation.Cancel();
                oCertificateCancellation.Dispose();
            };
            Utilities.EnableClipboardTimeout(oItemData);
            Utilities.EnableClipboardTimeout(oRichItemData);
            Utilities.EnableClipboardTimeout(oItemLabel);
            oTotpPanel.SettingsChanged += (s, e) =>
            {
                if (!bLoading && bEditing) bHasChanges = true;
            };
            oTotpPanel.ImportStateChanged += (s, e) => UpdateProtectionControls();

            // Sort recipient displays by the certificate name, including the templated list.
            oItemSharedWith.Items.IsLiveSorting = true;
            oItemSharedWith.Items.SortDescriptions.Add(
                new SortDescription(nameof(User.Name), ListSortDirection.Ascending));

            oAddCertDropDown.Items.IsLiveSorting = true;
            oAddCertDropDown.Items.SortDescriptions.Add(
                new SortDescription(nameof(User.Name), ListSortDirection.Ascending));

            // Load required certificate recipients even when certificate-based encryption is disabled.
            if (!bNewItem || bCertificatesEnabled || oRequiredCertificates.Count != 0) LoadUsers(bNewItem);
            bool bSqlWindowsProtection = !CryptureEntities.Storage.IsSqlServer || bDomainJoined;
            oDpapiNgProtection.IsEnabled = bDpapiNgEnabled && bSqlWindowsProtection;
            oDpapiNgProtection.Visibility = oDpapiNgProtection.IsEnabled
                ? Visibility.Visible : Visibility.Collapsed;
            oCertificateProtection.IsEnabled = bCertificatesEnabled;
            oCertificateProtection.Visibility = bCertificatesEnabled ? Visibility.Visible : Visibility.Collapsed;

            oFidoProtection.IsEnabled = bFidoEnabled;
            oPrincipalList.ItemsSource = PrincipalList;
            oDomainScope.IsEnabled = bDomainJoined;
            oDomainScope.Visibility = bDomainJoined ? Visibility.Visible : Visibility.Collapsed;
            oPrincipalScope.SelectedIndex = !bDomainJoined || String.Equals(Environment.UserDomainName,
                Environment.MachineName, StringComparison.OrdinalIgnoreCase) ? LocalUserScopeIndex : DomainScopeIndex;
            if (bNewItem)
            {
                if (sScope != "Automatic") oPrincipalScope.SelectedIndex = sScope == "LocalMachine"
                    ? LocalMachineScopeIndex : sScope == "Domain" && bDomainJoined ? DomainScopeIndex
                    : LocalUserScopeIndex;
                oPrincipalMatch.SelectedIndex = bRequireAll ? AllPrincipalsIndex : AnyPrincipalIndex;
                if (bIncludeCurrentUser)
                    PrincipalList.Add(new ProtectionPrincipal(CertificateOperations.CurrentUserSid));
                oProtectionMode.SelectedIndex = bCertificatesEnabled &&
                    (!bDpapiNgEnabled || oRequiredCertificates.Count != 0)
                    ? CertificateProtectionIndex : bDpapiNgEnabled ? UserProtectionIndex :
                    bFidoEnabled ? FidoProtectionIndex : -1;
                if (sProtection == "CertificateBased" && bCertificatesEnabled)
                    oProtectionMode.SelectedIndex = CertificateProtectionIndex;
                else if (sProtection == "UserBased" && bDpapiNgEnabled && oRequiredCertificates.Count == 0)
                    oProtectionMode.SelectedIndex = UserProtectionIndex;
                else if (sProtection == "Fido2" && bFidoEnabled)
                    oProtectionMode.SelectedIndex = FidoProtectionIndex;
            }
            if (CryptureEntities.Storage.IsSqlServer)
            {
                oLocalUserScope.IsEnabled = false;
                oLocalMachineScope.IsEnabled = false;
                oLocalUserScope.Visibility = Visibility.Collapsed;
                oLocalMachineScope.Visibility = Visibility.Collapsed;
                oPrincipalScope.SelectedIndex = bDomainJoined ? DomainScopeIndex : -1;
                if (!bDomainJoined && oProtectionMode.SelectedIndex == UserProtectionIndex)
                    oProtectionMode.SelectedIndex = bCertificatesEnabled ? CertificateProtectionIndex : -1;
            }

            // Keep the stored type visible when an attachment can only be downloaded.
            oUploadAFile.Visibility = Properties.Settings.Default.ShowItemFileUpload
                ? Visibility.Visible : Visibility.Collapsed;
            oFileAttachmentType.Visibility = ThisItem.IsFile ? Visibility.Visible : oUploadAFile.Visibility;

            // set editing controls
            if (!bNewItem) LoadProtection();
            SetEditingControls(bNewItem);
            bLoading = false;
        }

        private bool IsRequired(User oUser) =>
            oRequiredCertificates.Any(c => c.SequenceEqual(oUser.Certificate));

        private void LoadUsers(bool bNewItem)
        {
            // Filter new choices while retaining saved and administrator-required recipients.
            RestoreSelectedRecipients(bNewItem);
            oItemSharedWith.ItemsSource = UserListSelected;
            oAddCertDropDown.ItemsSource = UserListSelected.ToList();
            if (!bCertificatesEnabled) return;
            bLoadingCertificates = true;
            oCertificateUsageNotice.Text = "Checking recipient certificates...";
            oCertificateUsageNotice.Visibility = Visibility.Visible;
            CertificateLoading = Dispatcher.InvokeAsync(() => LoadCertificateChoices(bNewItem)).Task.Unwrap();
        }

        private void RestoreSelectedRecipients(bool bNewItem)
        {
            UserListSelected.Clear();
            foreach (User oUser in UserList.Where(u => IsRequired(u) || !bNewItem && ThisItem.Instances.Any(i =>
                i.UserId == u.UserId && i.RecipientRole != CertificateRecipientRole.RecoveryOnly)))
                UserListSelected.Add(oUser);
        }

        private async Task LoadCertificateChoices(bool bNewItem)
        {
            if (bClosed) return;
            CancellationToken oToken = oCertificateCancellation.Token;
            try
            {
                CertificateUsageFilter oUsageFilter = null;
                string sNotice = null;
                try
                {
                    oUsageFilter = CertificateUsageFilter.Read();
                }
                catch (ConfigurationErrorsException oError)
                {
                    sNotice = oError.Message;
                }
                List<User> oUsers = UserList.ToList();

                // Chain building may fetch issuers and revocation data; keep it off the dispatcher.
                var (oAvailable, oPrivateCertificates) = await Task.Run(() =>
                {
                    HashSet<string> oPrivate = CertificateOperations.GetPrivateCertificateData();
                    HashSet<long> oChoices = new HashSet<long>();
                    foreach (User oUser in oUsers)
                    {
                        oToken.ThrowIfCancellationRequested();
                        if (IsRequired(oUser) ||
                            CertificateOperations.CanSelectCertificate(oUser.Certificate, oUsageFilter))
                            oChoices.Add(oUser.UserId);
                    }
                    return (oChoices, oPrivate);
                }, oToken);
                if (bClosed) return;
                if (bNewItem)
                {
                    foreach (User oUser in oUsers.Where(u => bIncludeOwnCertificates && oAvailable.Contains(u.UserId) &&
                        oPrivateCertificates.Contains(Convert.ToBase64String(u.Certificate))))
                        if (!UserListSelected.Contains(oUser)) UserListSelected.Add(oUser);
                    ThisItem.ModifiedBy = UserListSelected.FirstOrDefault(u =>
                        oPrivateCertificates.Contains(Convert.ToBase64String(u.Certificate)))?.UserId;
                }
                oAddCertDropDown.ItemsSource = oUsers.Where(u => oAvailable.Contains(u.UserId) ||
                    UserListSelected.Contains(u)).ToList();
                oCertificateUsageNotice.Text = sNotice;
                oCertificateUsageNotice.Visibility = sNotice == null ? Visibility.Collapsed : Visibility.Visible;
            }
            catch (OperationCanceledException) when (oToken.IsCancellationRequested) { }
            catch (Exception oError)
            {
                if (bClosed) return;
                oCertificateUsageNotice.Text = "Certificate choices could not be loaded. " +
                    oError.GetBaseException().Message;
                oCertificateUsageNotice.Visibility = Visibility.Visible;
            }
            finally
            {
                bLoadingCertificates = false;
                if (!bClosed)
                {
                    oAddCertDropDown.IsEnabled = bEditing && bCertificatesEnabled;
                    UpdateProtectionControls();
                }
            }
        }

        public void SetEditingControls(bool bEnabled)
        {
            // toggle what controls are available based on whether item item is decoded
            bEditing = bEnabled;
            bool bPlainText = ThisItem.ItemType == "text";
            bool bRichText = ThisItem.ItemType == "richtext";
            oAddCertDropDown.IsEnabled = bEnabled && bCertificatesEnabled && !bLoadingCertificates;
            oProtectionMode.IsEnabled = bEnabled && (bDpapiNgEnabled || bCertificatesEnabled || bFidoEnabled);
            oPrincipalScope.IsEnabled = bEnabled && bDpapiNgEnabled;
            oPrincipalControls.IsEnabled = bEnabled && bDpapiNgEnabled && bDomainJoined;
            oPrincipalMatch.IsEnabled = bEnabled && bDpapiNgEnabled && bDomainJoined;
            bool bCanUseFido = ThisItem.Cipher?.CipherParams != ItemCryptography.FidoFormat || FidoNative.IsAvailable;
            oLoadItemButton.IsEnabled = !bEnabled && bCanUseFido;
            oLoadItemButton.Visibility = !bEnabled && bCanUseFido ? Visibility.Visible : Visibility.Collapsed;
            oSaveItemButton.Visibility = bEnabled ? Visibility.Visible : Visibility.Collapsed;
            oItemData.IsEnabled = bEnabled && bPlainText;
            oRichItemData.IsEnabled = bEnabled && bRichText;
            oItemTypeSelector.IsEnabled = bEnabled && (!ThisItem.IsFile ||
                ThisItem.ItemId == 0 && BinaryItemData == null);
            bool bWasLoading = bLoading;
            bLoading = true;
            oItemTypeSelector.SelectedIndex = bPlainText ? PlainTextTypeIndex : bRichText ? RichTextTypeIndex
                : ThisItem.ItemType == "totp" ? TotpTypeIndex : FileTypeIndex;
            bLoading = bWasLoading;
            oItemLabel.IsReadOnly = !bEnabled;
            oUploadAFile.IsEnabled = bEnabled;
            oGeneratePasswordButton.IsEnabled = bEnabled && (bPlainText || bRichText);
            oRemoveItemButton.IsEnabled = ThisItem.ItemId != 0;
            oRemoveItemButton.Visibility = oRemoveItemButton.IsEnabled ? Visibility.Visible : Visibility.Collapsed;
            oLockItemButton.IsEnabled = bEnabled && ThisItem.ItemId != 0;
            oPrivacyGroup.Visibility = oLockItemButton.IsEnabled ? Visibility.Visible : Visibility.Collapsed;

            // control panel display
            oTextLockImage.Visibility = bEnabled ? Visibility.Collapsed : Visibility.Visible;
            oTextContentPanel.Visibility = bEnabled && (bPlainText || bRichText)
                ? Visibility.Visible : Visibility.Collapsed;
            oItemData.Visibility = bEnabled && bPlainText ? Visibility.Visible : Visibility.Collapsed;
            oRichItemData.Visibility = bEnabled && bRichText ? Visibility.Visible : Visibility.Collapsed;
            oRichTextToolbar.Visibility = bEnabled && bRichText ? Visibility.Visible : Visibility.Collapsed;
            oCopyContentButton.Visibility = oTextContentPanel.Visibility;
            oCopyContentButton.CommandTarget = bRichText ? oRichItemData : oItemData;
            oDownloadPanel.Visibility = bEnabled && ThisItem.IsFile
                ? Visibility.Visible : Visibility.Collapsed;
            oDownloadTextBox.Content = BinaryItemData == null && ThisItem.ItemId == 0
                ? "Choose File Attachment..." : "Save Decrypted File...";
            System.Windows.Automation.AutomationProperties.SetName(oDownloadPanel, (string)oDownloadTextBox.Content);
            oTotpPanel.Visibility = bEnabled && ThisItem.ItemType == "totp" ? Visibility.Visible : Visibility.Collapsed;
            oTotpPanel.SetActive(bEnabled && ThisItem.ItemType == "totp");
            oContentTitle.Content = ThisItem.ItemType == "totp" ? "TOTP Authenticator" : "Protected Item Content";
            oItemStatus.Text = !bEnabled ? "Locked - decrypt to view or edit this item."
                : "Unlocked - content is visible.";
            UpdateProtectionControls();
        }

        internal async void oSaveItemButton_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy || !oSaveItemButton.IsEnabled) return;
            // Ask once when the saved envelopes do not identify which recipients were added by policy.
            if (oProtectionMode.SelectedIndex == CertificateProtectionIndex && ThisItem.Instances.Any(i =>
                i.RecipientRole == CertificateRecipientRole.Unspecified &&
                UserListSelected.Any(u => u.UserId == i.UserId)) && Popup.Show(this,
                    "These certificates will keep access after recovery policy changes:" + Environment.NewLine +
                    String.Join(Environment.NewLine, UserListSelected.Select(u => u.Name)) + Environment.NewLine +
                    "Keep these recipients? Choose No to edit the sharing list.", "Review Certificate Recipients",
                    MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;

            // A session lock can clear the editor while the confirmation dialog is open.
            if (!bEditing) return;
            bool bSaved = false;
            SetBusy(true, "Encrypting and saving...");
            try
            {
                bSaved = await Utilities.TryOperationAsync(this, async () =>
                {
                    if (String.IsNullOrWhiteSpace(ThisItem.Label))
                        throw new InvalidOperationException("Enter an item label before saving.");

                    // Apply the text filter to visible content in either secret-text format.
                    if (ThisItem.ItemType is "text" or "richtext" &&
                        !String.IsNullOrWhiteSpace(Properties.Settings.Default.ItemTextExpressionFilter) &&
                        !Regex.IsMatch(ThisItem.ItemType == "richtext"
                            ? Utilities.GetRichText(oRichItemData) : oItemData.Text,
                            Properties.Settings.Default.ItemTextExpressionFilter,
                            RegexOptions.None, TimeSpan.FromSeconds(2)))
                        throw new InvalidOperationException(
                            "The item text provided does not satisfy the content filter.");

                    string sDescriptor = null;
                    bool bFido = oProtectionMode.SelectedIndex == FidoProtectionIndex;
                    if (oProtectionMode.SelectedIndex == UserProtectionIndex)
                    {
                        if (oRequiredCertificates.Count != 0)
                            throw new InvalidOperationException(
                                "Required recipient certificates are configured. Use Certificate Based" +
                                (bFidoEnabled ? " or FIDO2" : "") + " encryption or ask the administrator " +
                                "to update that configuration.");
                        if (oPrincipalScope.SelectedIndex == DomainScopeIndex &&
                            !String.IsNullOrWhiteSpace(oPrincipalName.Text))
                            throw new InvalidOperationException("Add the entered account to the recipient list, " +
                                "or clear the account field before saving.");
                        sDescriptor = oPrincipalScope.SelectedIndex == LocalUserScopeIndex
                            ? PrincipalProtection.LocalUserDescriptor
                            : oPrincipalScope.SelectedIndex == LocalMachineScopeIndex
                            ? PrincipalProtection.LocalMachineDescriptor
                            : PrincipalProtection.CreateDescriptor(PrincipalList,
                                oPrincipalMatch.SelectedIndex == AllPrincipalsIndex);
                    }
                    else
                    {
                        foreach (byte[] oRequired in oRequiredCertificates)
                        {
                            User oUser = UserList.FirstOrDefault(u => u.Certificate.SequenceEqual(oRequired));
                            if (oUser == null)
                                throw new InvalidOperationException(
                                    "A required certificate is missing. Reopen the Vault.");
                            if (!UserListSelected.Contains(oUser)) UserListSelected.Add(oUser);
                        }

                        // error if there are no selected users
                        if (!bFido && UserListSelected.Count == 0 &&
                            RecoveryPolicy.ReadForStorage(CryptureEntities.Storage).Certificate == null)
                            throw new InvalidOperationException(
                                "Select at least one recipient using Choose Recipients.");
                    }
                    List<User> oRecipients = UserListSelected.Where(u => !bFido || IsRequired(u)).ToList();
                    IntPtr hOwner = bFido ? new WindowInteropHelper(this).EnsureHandle() : IntPtr.Zero;
                    if (bFido) oItemStatus.Text = "Complete the security key PIN and touch prompts...";
                    byte[] oPlainText = ThisItem.ItemType switch
                    {
                        "text" => Encoding.Unicode.GetBytes(oItemData.Text),
                        "richtext" => SaveRichText(),
                        "totp" => Encoding.UTF8.GetBytes(oTotpPanel.ReadUri()),
                        _ => BinaryItemData
                    };
                    try
                    {
                        // verify the selected users
                        await Task.Run(() =>
                        {
                            if (sDescriptor == null)
                            {
                                foreach (User oUser in oRecipients)
                                {
                                    using (X509Certificate2 oCert = X509CertificateLoader.LoadCertificate(
                                        oUser.Certificate))
                                    {
                                        if (!CertificateOperations.CheckCertificateStatus(oCert))
                                            throw new InvalidOperationException("The certificate for '" + oUser.Name +
                                                "' is not valid for encryption. Review the sharing list " +
                                                "and certificate settings.");
                                    }
                                }
                            }

                            // Complete hardware prompts before taking the Vault's write lock.
                            if (bFido && oFidoCredentialId == null)
                                oFidoCredentialId = FidoNative.CreateCredential(hOwner);
                            using FidoKeyAccess oFidoKey = bFido ? FidoNative.Open(hOwner, oFidoCredentialId,
                                RandomNumberGenerator.GetBytes(FidoKeyProtection.SaltBytes)) : null;
                            DatabaseOperations.SaveItem(ThisItem, oPlainText, oRecipients, sDescriptor, oFidoKey);
                        });
                    }
                    finally
                    {
                        if (!ThisItem.IsFile && oPlainText != null)
                            Array.Clear(oPlainText, 0, oPlainText.Length);
                    }
                });
            }
            finally
            {
                // A successful save closes the editor without refreshing its draft model.
                if (bSaved) bBusy = false;
                else SetBusy(false);
            }
            if (!bSaved) return;

            // close and return to calling dialog
            bCompleted = true;
            Close();
        }

        internal byte[] SaveRichText()
        {
            using (MemoryStream oStream = new MemoryStream())
            {
                new TextRange(oRichItemData.Document.ContentStart, oRichItemData.Document.ContentEnd)
                    .Save(oStream, DataFormats.Rtf);
                return oStream.ToArray();
            }
        }

        private X509Certificate2 GetUserKey()
        {
            // Open the user and computer personal certificate stores.
            X509Certificate2Collection oStoreCertificates = CertificateOperations.GetPersonalCertificates();
            try
            {
                // collate the database certificates to those locally available
                X509Certificate2Collection oMyCertCollection = new X509Certificate2Collection();
                foreach (X509Certificate2 oStoreUser in oStoreCertificates)
                {
                    if (oStoreUser.HasPrivateKey && ThisItem.Instances.Any(i =>
                        i.User?.Certificate?.SequenceEqual(oStoreUser.RawData) == true))
                        oMyCertCollection.Add(oStoreUser);
                }

                // Report when neither store contains a matching private key.
                if (oMyCertCollection.Count == 0)
                    throw new InvalidOperationException("No matching private key was found in the user or " +
                        "computer personal certificate stores.");

                // allow the certificate
                X509Certificate2Collection oCollection = X509Certificate2UI.SelectFromCollection(oMyCertCollection,
                    "Select Certificate", "Select Certificate To Decode", X509SelectionFlag.SingleSelection,
                    new WindowInteropHelper(this).Handle);
                return oCollection.Count == 0 ? null : new X509Certificate2(oCollection[0]);
            }
            finally
            {
                foreach (X509Certificate2 oStoreUser in oStoreCertificates) oStoreUser.Dispose();
            }
        }

        internal async void oLoadItemButton_Click(object sender, RoutedEventArgs e)
        {
            await LoadItem(false);
        }

        private async void oFidoRecovery_Click(object sender, RoutedEventArgs e)
        {
            await LoadItem(true);
        }

        private async Task LoadItem(bool bRecoveryOnly)
        {
            if (bBusy) return;
            await RunBusyAsync("Checking access and decrypting...", async () =>
            {
                if (ThisItem.Cipher == null)
                    throw new CryptographicException("The encrypted item is damaged or uses an unsupported format.");
                byte[] oPlainText = null;
                long? nModifier = null;
                bool bFido = ThisItem.Cipher.CipherParams == ItemCryptography.FidoFormat;
                if (bFido && !bRecoveryOnly)
                {
                    IntPtr hOwner = new WindowInteropHelper(this).EnsureHandle();
                    oItemStatus.Text = "Complete the security key PIN and touch prompts...";
                    oPlainText = await Task.Run(() =>
                    {
                        using FidoKeyAccess oAccess = FidoNative.Open(hOwner,
                            oSavedFido.CredentialId, oSavedFido.Salt);
                        return ItemCryptography.Decrypt(ThisItem, oFidoKey: oAccess);
                    });
                }
                else if (bFido || ThisItem.Cipher.CipherParams == ItemCryptography.PrincipalFormat ||
                    ThisItem.Cipher.CipherParams == ItemCryptography.RecoveryFormat)
                {
                    try
                    {
                        oPlainText = await Task.Run(() => ItemCryptography.Decrypt(ThisItem));
                    }
                    catch (CryptographicException) when (ThisItem.Instances.Count != 0)
                    {
                        // A recovery certificate remains available when Windows cannot grant access.
                    }
                }
                if (oPlainText == null)
                {
                    // Cancellation codes from the smart card, cryptography, and Windows APIs.
                    const uint SmartCardUserCancelledHResult = 0x8010006E;
                    const uint CryptographyUserCancelledHResult = 0x80090036;
                    const uint WindowsUserCancelledHResult = 0x800704C7;

                    // select all the certs associated with this user
                    using (X509Certificate2 oCert = GetUserKey())
                    {
                        if (oCert == null) return;
                        Instance oInstance = ThisItem.Instances.FirstOrDefault(
                            i => i.User.Certificate.SequenceEqual(oCert.RawData));
                        try
                        {
                            oPlainText = await Task.Run(() => ItemCryptography.Decrypt(ThisItem, oInstance, oCert));
                        }
                        catch (CryptographicException oError) when (
                            (uint)oError.HResult == SmartCardUserCancelledHResult ||
                            (uint)oError.HResult == CryptographyUserCancelledHResult ||
                            (uint)oError.HResult == WindowsUserCancelledHResult)
                        {
                            return;
                        }
                        nModifier = oInstance.UserId;
                    }
                }
                bLoading = true;
                try
                {
                    // process text item
                    if (ThisItem.ItemType == "text") oItemData.Text = Encoding.Unicode.GetString(oPlainText);
                    else if (ThisItem.ItemType == "richtext")
                    {
                        using (MemoryStream oStream = new MemoryStream(oPlainText, false))
                            new TextRange(oRichItemData.Document.ContentStart, oRichItemData.Document.ContentEnd)
                                .Load(oStream, DataFormats.Rtf);
                        oRichItemData.Document.PagePadding = new Thickness(0);
                        Utilities.NormalizeRichTextAppearance(oRichItemData);
                    }
                    else if (ThisItem.ItemType == "totp")
                        oTotpPanel.LoadUri(new UTF8Encoding(false, true).GetString(oPlainText));
                    // text binary item
                    else BinaryItemData = oPlainText;
                    ThisItem.ModifiedBy = nModifier;
                    SetEditingControls(true);
                }
                finally
                {
                    if (!ThisItem.IsFile) Array.Clear(oPlainText, 0, oPlainText.Length);
                    bLoading = false;
                }
            });
        }

        private async Task RunBusyAsync(string sStatus, Func<Task> oOperation)
        {
            // Restore controls and apply deferred concealment after every outcome.
            SetBusy(true, sStatus);
            try { await Utilities.TryOperationAsync(this, oOperation); }
            finally { SetBusy(false); }
        }

        private void SetBusy(bool bEnabled, string sStatus = null)
        {
            bBusy = bEnabled;
            bool bConcealed = oPrivacyShield.Visibility == Visibility.Visible;
            oRevealButton.IsEnabled = !bEnabled;
            ribbon.IsEnabled = !bEnabled && !bConcealed;
            oEditorPanels.IsEnabled = !bEnabled && !bConcealed;
            Cursor = bEnabled ? Cursors.Wait : null;
            if (bEnabled) oItemStatus.Text = sStatus;
            else
            {
                SetEditingControls(bEditing);
                if (bConcealed && !bHasChanges && ThisItem.ItemId != 0 && bEditing)
                {
                    LockItem();
                    oPrivacyMessage.Text = "This saved item was locked. Choose Reveal to return to the editor.";
                }
                else if (bConcealed) oPrivacyMessage.Text = bEditing
                    ? "This editor is concealed. Unsaved edits remain here. Choose Reveal to continue."
                    : "This item is locked. Choose Reveal to return to the editor.";
                if (bConcealed) oRevealButton.Focus();
            }
        }

        private void LoadProtection()
        {
            bool bWasLoading = bLoading;
            bLoading = true;
            try
            {
                bool bPrincipals = ItemCryptography.UsesWindowsProtection(ThisItem.Cipher);
                bool bFido = ThisItem.Cipher?.CipherParams == ItemCryptography.FidoFormat;
                oProtectionMode.SelectedIndex = bFido ? FidoProtectionIndex :
                    bPrincipals ? UserProtectionIndex : CertificateProtectionIndex;
                oFidoCredentialId = oSavedFido?.CredentialId;
                PrincipalList.Clear();
                if (!bPrincipals) return;
                string sDescriptor = ThisItem.Cipher.ProtectionDescriptor;
                foreach (ProtectionPrincipal oPrincipal in oStoredPrincipals) PrincipalList.Add(oPrincipal);
                oPrincipalScope.SelectedIndex = sDescriptor == PrincipalProtection.LocalUserDescriptor
                    ? LocalUserScopeIndex : sDescriptor == PrincipalProtection.LocalMachineDescriptor
                    ? LocalMachineScopeIndex : DomainScopeIndex;
                oPrincipalMatch.SelectedIndex = bStoredRequireAll ? AllPrincipalsIndex : AnyPrincipalIndex;
            }
            finally
            {
                bLoading = bWasLoading;
                UpdateProtectionControls();
            }
        }

        private void UpdateProtectionControls()
        {
            if (oPrincipalPanel == null || oPrincipalHint == null || oCertificatePanel == null || oFidoPanel == null)
                return;
            bool bPrincipals = oProtectionMode.SelectedIndex == UserProtectionIndex;
            bool bCertificates = oProtectionMode.SelectedIndex == CertificateProtectionIndex;
            bool bFido = oProtectionMode.SelectedIndex == FidoProtectionIndex;
            oFidoProtection.Visibility = bFidoEnabled || bFido ? Visibility.Visible : Visibility.Collapsed;
            bool bProtectionEnabled = bPrincipals && oDpapiNgProtection.IsEnabled ||
                bCertificates && bCertificatesEnabled || bFido && bFidoEnabled;
            oSaveItemButton.IsEnabled = bEditing && bProtectionEnabled &&
                (!bCertificates || !bLoadingCertificates) &&
                (ThisItem.ItemType != "totp" || !oTotpPanel.IsImporting) &&
                (!ThisItem.IsFile || BinaryItemData != null);
            oProtectionDisabledNotice.Visibility = bProtectionEnabled ? Visibility.Collapsed : Visibility.Visible;
            oProtectionDisabledNotice.Text = bFido && !FidoNative.IsAvailable
                ? "FIDO2 encryption is unavailable in this Windows session. Use saved recovery access, " +
                    "or open this Vault on a computer supporting FIDO2 hmac-secret."
                : !bDpapiNgEnabled && !bCertificatesEnabled && !bFidoEnabled
                ? "Encryption methods are disabled in Crypture.exe.config. Existing items can still be decrypted."
                : "This encryption method is disabled in Crypture.exe.config. " +
                    "Decrypt the item, then select an enabled encryption method before saving.";
            bool bLocal = oPrincipalScope.SelectedIndex != DomainScopeIndex;
            oRequiredCertificateNotice.Visibility = oRequiredCertificates.Count != 0
                ? Visibility.Visible : Visibility.Collapsed;
            oRequiredCertificateNotice.Text = bPrincipals
                ? "Required recipient certificates are configured. Use Certificate Based" +
                    (bFidoEnabled ? " or FIDO2" : "") + " encryption."
                : "Required recipient certificates are included on every save and can decrypt independently.";
            UpdateRecoveryNotice();
            oPrincipalPanel.Visibility = bPrincipals && bDpapiNgEnabled ? Visibility.Visible : Visibility.Collapsed;
            oCertificatePanel.Visibility = bCertificates && bCertificatesEnabled
                ? Visibility.Visible : Visibility.Collapsed;
            oFidoPanel.Visibility = bFido ? Visibility.Visible : Visibility.Collapsed;
            oFidoKeyStatus.Text = oFidoCredentialId == null ? "A security key will be set up when you save."
                : "Use the security key that protected this item.";
            oChangeFidoKeyButton.Visibility = bEditing && bFidoEnabled && oFidoCredentialId != null
                ? Visibility.Visible : Visibility.Collapsed;
            bool bFidoRecovery = ThisItem.Cipher?.CipherParams == ItemCryptography.FidoFormat &&
                (ThisItem.Instances.Count != 0 || oSavedFido.WindowsKeys.Count != 0);
            oFidoRecoveryButton.Visibility = !bEditing && bFidoRecovery ? Visibility.Visible : Visibility.Collapsed;
            oPrincipalTargets.Visibility = bLocal ? Visibility.Collapsed : Visibility.Visible;
            oDomainNotice.Visibility = bDomainJoined ? Visibility.Collapsed : Visibility.Visible;
            oPrincipalHint.Text = oPrincipalScope.SelectedIndex == LocalMachineScopeIndex
                ? "Every user on the computer used to encrypt this item can decrypt it " +
                    "if they can read the Vault. This grants access to all local users, " +
                    "not a selected group. Copying it to another computer does not grant access."
                : bLocal ? "Only the Windows profile used to encrypt this item can decrypt it. " +
                    "Copying the Vault does not transfer access."
                : "Domain users and security groups require Active Directory key distribution. " +
                    "Local accounts and groups are not supported in this scope. " +
                    "Include yourself or a recovery group if you need access after saving.";
        }

        private void UpdateRecoveryNotice()
        {
            if (oRecoveryNotice == null) return;
            List<string> oDetails = new List<string>();
            bRecoveryInvalid = false;
            try
            {
                RecoveryPolicy oPolicy = RecoveryPolicy.ReadForStorage(CryptureEntities.Storage);
                string sEscrowLabel = (CryptureEntities.Storage as SqlServerVaultStorage)?.Escrow?.Label;
                if (sEscrowLabel != null) oDetails.Add("Vault recovery: " + sEscrowLabel);
                else if (oPolicy.Descriptor != null)
                    oDetails.Add("Windows: " + oPolicy.Descriptor);
                if (oPolicy.Certificate != null)
                {
                    using (X509Certificate2 oCert = X509CertificateLoader.LoadCertificate(oPolicy.Certificate))
                        if (sEscrowLabel == null) oDetails.Add("Certificate: " +
                            oCert.GetNameInfo(X509NameType.SimpleName, false));
                }
                if (oDetails.Count != 0) oDetails.Add(Environment.NewLine + "Saving applies configured recovery. " +
                    "Recipients can decrypt independently." + Environment.NewLine);
                if (!String.IsNullOrWhiteSpace(ThisItem.Cipher?.EscrowLabel))
                    oDetails.Add("Saved vault recovery: " + ThisItem.Cipher.EscrowLabel);
                if (ThisItem.Cipher?.CipherParams is ItemCryptography.RecoveryFormat or ItemCryptography.FidoFormat)
                {
                    var oEntries = oSavedFido?.WindowsKeys ?? RecoveryProtection.ReadWindowsKeys(ThisItem.Cipher);
                    foreach (var oEntry in oEntries)
                        if (oEntry.Key != ThisItem.Cipher.ProtectionDescriptor)
                            oDetails.Add("Saved Windows: " + oEntry.Key);
                }
                var oSavedRecovery = ThisItem.Instances.Where(i =>
                    i.RecipientRole == CertificateRecipientRole.RecoveryOnly ||
                    ThisItem.Cipher?.CipherParams == ItemCryptography.FidoFormat ||
                    ItemCryptography.UsesWindowsProtection(ThisItem.Cipher)).Select(i => i.User.Name).ToList();
                if (oSavedRecovery.Count != 0) oDetails.Add("Saved certificate: " + String.Join(", ", oSavedRecovery));
                oRecoverySummary.Text = oPolicy.IsEnabled ? "Emergency recovery configured. " :
                    "Emergency recovery saved. ";
            }
            catch (Exception oError) when (oError is InvalidOperationException || oError is CryptographicException)
            {
                oDetails.Add(oError.Message);
                bRecoveryInvalid = true;
                oRecoverySummary.Text = "Recovery settings need attention. ";
            }
            sRecoveryDetails = String.Join(Environment.NewLine, oDetails).Trim();
            oRecoveryNotice.Visibility = oDetails.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        }

        private void oRecoveryDetails_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy) return;
            UpdateRecoveryNotice();
            if (String.IsNullOrEmpty(sRecoveryDetails)) return;
            string sDetails = sRecoveryDetails;
            Popup oDialog = new Popup(bRecoveryInvalid ? sDetails : "Loading recovery details...",
                "Emergency Recovery", MessageBoxButton.OK,
                bRecoveryInvalid ? MessageBoxImage.Warning : MessageBoxImage.Information) { Owner = this };
            if (!bRecoveryInvalid) oDialog.Loaded += async (s, args) =>
            {
                // Resolve saved SIDs for display without delaying the editor or the dialog's first frame.
                string sMessage = await Task.Run(() =>
                {
                    string[] oLines = sDetails.Split(Environment.NewLine);
                    for (int nIndex = 0; nIndex < oLines.Length; nIndex++)
                    {
                        if (!oLines[nIndex].StartsWith("Windows: ", StringComparison.Ordinal) &&
                            !oLines[nIndex].StartsWith("Saved Windows: ", StringComparison.Ordinal)) continue;
                        int nPolicyStart = oLines[nIndex].IndexOf(':') + 2;
                        string[] oParts = Regex.Split(oLines[nIndex].Substring(nPolicyStart),
                            @"(\s+(?:AND|OR)\s+)");
                        for (int nPart = 0; nPart < oParts.Length; nPart += 2)
                        {
                            string sAccount = oParts[nPart].Trim();
                            if (sAccount.StartsWith("SID=", StringComparison.OrdinalIgnoreCase))
                                sAccount = sAccount.Substring(4).Trim();
                            if (Regex.IsMatch(sAccount, @"^S-\d+(?:-\d+)+$", RegexOptions.IgnoreCase))
                            {
                                try { sAccount = new ProtectionPrincipal(sAccount).Name; }
                                catch (SystemException) { }
                            }
                            oParts[nPart] = sAccount;
                        }
                        oLines[nIndex] = oLines[nIndex].Substring(0, nPolicyStart) + String.Concat(oParts);
                    }
                    return String.Join(Environment.NewLine, oLines);
                });
                if (oDialog.IsVisible) oDialog.oMessage.Text = sMessage;
            };
            oDialog.ShowDialog();
        }

        private void oProtectionChanged(object sender, SelectionChangedEventArgs e)
        {
            UpdateProtectionControls();
            if (!bLoading && bEditing) bHasChanges = true;
        }

        private void oChangeFidoKey_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy || !bEditing) return;
            oFidoCredentialId = null;
            bHasChanges = true;
            UpdateProtectionControls();
        }

        private async void oAddPrincipal_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy) return;
            string sAccount = oPrincipalName.Text;
            await RunBusyAsync("Resolving Windows account...", async () =>
            {
                AddPrincipal(await Task.Run(() => ProtectionPrincipal.Resolve(sAccount)));
                oPrincipalName.Clear();
            });
        }

        private void AddPrincipal(ProtectionPrincipal oPrincipal)
        {
            if (PrincipalList.Any(p => p.Sid == oPrincipal.Sid)) return;
            if (PrincipalList.Count >= PrincipalProtection.MaxPrincipals)
                throw new InvalidOperationException("An item can include up to 100 users or groups.");
            PrincipalList.Add(oPrincipal);
            bHasChanges = true;
        }

        private void oAddCurrentPrincipal_Click(object sender, RoutedEventArgs e)
        {
            Utilities.TryOperation(this, () =>
                AddPrincipal(new ProtectionPrincipal(CertificateOperations.CurrentUserSid)));
        }

        private void oRemovePrincipal_Click(object sender, RoutedEventArgs e)
        {
            if (!(oPrincipalList.SelectedItem is ProtectionPrincipal oPrincipal)) return;
            PrincipalList.Remove(oPrincipal);
            bHasChanges = true;
        }

        private void oBrowsePrincipals_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy || !bEditing) return;
            SetBusy(true, "Choosing Windows recipients...");
            try
            {
                Utilities.TryOperation(this, () =>
                {
                    DirectoryPicker oPicker = new DirectoryPicker { Owner = this };
                    if (oPicker.ShowDialog() != true) return;
                    DirectoryAccount[] oNew = oPicker.SelectedAccounts
                        .Where(a => !PrincipalList.Any(p => p.Sid == a.Sid)).ToArray();
                    if (PrincipalList.Count + oNew.Length > PrincipalProtection.MaxPrincipals)
                        throw new InvalidOperationException("An item can include up to 100 users or groups.");
                    foreach (DirectoryAccount oAccount in oNew)
                        AddPrincipal(new ProtectionPrincipal(oAccount.Sid, oAccount.Account));
                });
            }
            finally { SetBusy(false); }
        }

        private void MenuItemWithRadioButtons_Click(object sender, RoutedEventArgs e)
        {
            RibbonMenuItem oMenu = (RibbonMenuItem)sender;
            User oUser = (User)oMenu.DataContext;
            if (IsRequired(oUser))
            {
                if (!UserListSelected.Contains(oUser))
                {
                    UserListSelected.Add(oUser);
                    bHasChanges = true;
                }
                oMenu.SetCurrentValue(RibbonMenuItem.IsCheckedProperty, true);
                return;
            }
            bool bIsInList = UserListSelected.Contains(oUser);
            if (bIsInList) UserListSelected.Remove(oUser);
            else UserListSelected.Add(oUser);
            oMenu.SetCurrentValue(RibbonMenuItem.IsCheckedProperty, !bIsInList);
            bHasChanges = true;
        }

        private async void oRemoveItemButton_Click(object sender, RoutedEventArgs e)
        {
            // confirm removal
            if (bBusy || ThisItem.ItemId == 0 || Popup.Show(this,
                "Are you sure you want to remove this item?", "Removal Confirmation", MessageBoxButton.YesNo,
                MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            bool bRemoved = false;
            SetBusy(true, "Removing item...");
            try
            {
                bRemoved = await Utilities.TryOperationAsync(this,
                    () => Task.Run(() => DatabaseOperations.DeleteItem(ThisItem)));
            }
            finally
            {
                // A successful removal closes the editor without refreshing its draft model.
                if (bRemoved) bBusy = false;
                else SetBusy(false);
            }
            if (!bRemoved) return;
            bCompleted = true;
            Close();
        }

        private bool ConfirmDiscard()
        {
            return !bHasChanges || Popup.Show(this, "Discard your unsaved changes?", "Unsaved Changes",
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes;
        }

        private void ClearPlainText()
        {
            bLoading = true;
            oItemData.Clear();
            oRichItemData.Document.Blocks.Clear();
            oRichItemData.Document.Blocks.Add(new Paragraph { Margin = new Thickness(0) });
            oTotpPanel.Clear();
            if (BinaryItemData != null) Array.Clear(BinaryItemData, 0, BinaryItemData.Length);
            BinaryItemData = null;
            bLoading = false;
        }

        private void oRootWindow_Closing(object sender, CancelEventArgs e)
        {
            if (bBusy || !bCompleted && !ConfirmDiscard())
            {
                e.Cancel = true;
                return;
            }
            ClearPlainText();
        }

        internal void oLockItemButton_Click(object sender, RoutedEventArgs e)
        {
            if (!ConfirmDiscard()) return;
            LockItem();
        }

        private void LockItem()
        {
            ClearPlainText();
            bLoading = true;
            ThisItem.Label = sStoredLabel;
            ThisItem.ItemType = sStoredItemType;
            ThisItem.ModifiedBy = nStoredModifiedBy;
            DataContext = null;
            DataContext = ThisItem;
            RestoreSelectedRecipients(false);
            oItemSharedWith.ItemsSource = UserListSelected;
            oAddCertDropDown.Items.Refresh();
            LoadProtection();
            SetEditingControls(false);
            bHasChanges = false;
            bLoading = false;
        }

        internal void ConcealSecrets()
        {
            if (oPrivacyShield.Visibility == Visibility.Visible || !bEditing && !bBusy) return;

            // Preserve drafts and in-flight operations behind an opaque, disabled view.
            bool bCanLock = !bBusy && !bHasChanges && ThisItem.ItemId != 0;
            oPrivacyMessage.Text = bCanLock
                ? "This saved item was locked. Choose Reveal to return to the editor."
                : bBusy ? "The current operation is finishing. Choose Reveal when it completes."
                : "This editor is concealed. Unsaved edits remain here. Choose Reveal to continue.";
            oPrivacyShield.Visibility = Visibility.Visible;
            ribbon.IsEnabled = false;
            oEditorPanels.IsEnabled = false;
            oEditorPanels.Visibility = Visibility.Collapsed;
            Keyboard.ClearFocus();
            oRevealButton.Focus();
            if (bCanLock) LockItem();
        }

        private void oRevealButton_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy) return;
            oEditorPanels.Visibility = Visibility.Visible;
            oPrivacyShield.Visibility = Visibility.Collapsed;
            ribbon.IsEnabled = true;
            oEditorPanels.IsEnabled = true;
            if (bEditing && bHasChanges) oItemStatus.Text = "Unsaved edits restored. Encrypt & Save to keep them.";
            else SetEditingControls(bEditing);
            if (bEditing && ThisItem.ItemType == "richtext") oRichItemData.Focus();
            else if (bEditing) oItemData.Focus();
            else oLoadItemButton.Focus();
        }

        private void oItemTypeChanged(object sender, SelectionChangedEventArgs e)
        {
            if (bLoading || bBusy || !bEditing || oItemTypeSelector.SelectedIndex is not
                (PlainTextTypeIndex or RichTextTypeIndex or TotpTypeIndex or FileTypeIndex))
                return;
            if (oItemTypeSelector.SelectedIndex == FileTypeIndex)
            {
                SetEditingControls(true);
                oUploadAFile_Click(sender, e);
                return;
            }
            string sNewType = oItemTypeSelector.SelectedIndex switch
            {
                RichTextTypeIndex => "richtext",
                TotpTypeIndex => "totp",
                _ => "text"
            };

            // Text-format changes preserve the content while an explicit plain-text conversion removes formatting.
            if (ThisItem.ItemType == "richtext" && sNewType == "text")
            {
                string sText = Utilities.GetRichText(oRichItemData);
                if (sText.Length != 0 && Popup.Show(this,
                    "Convert to plain text? Formatting will be removed.", "Convert Secret Text",
                    MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                {
                    bLoading = true;
                    oItemTypeSelector.SelectedIndex = RichTextTypeIndex;
                    bLoading = false;
                    return;
                }

                // Discard the snapshot if the item was locked during confirmation.
                if (!bEditing) return;
                oItemData.Text = sText;
                oRichItemData.Document.Blocks.Clear();
            }
            else if (ThisItem.ItemType == "text" && sNewType == "richtext")
            {
                oRichItemData.Document.Blocks.Clear();
                oRichItemData.Document.Blocks.Add(new Paragraph(new Run(oItemData.Text))
                {
                    Margin = new Thickness(0)
                });
                oItemData.Clear();
            }
            ThisItem.ItemType = sNewType;
            SetEditingControls(true);
            bHasChanges = true;
        }

        private void oItemChanged(object sender, TextChangedEventArgs e)
        {
            if (!bLoading && bEditing) bHasChanges = true;
        }

        private void oRichItemChanged(object sender, TextChangedEventArgs e)
        {
            if (!bLoading && bEditing) bHasChanges = true;
        }

        private void oRootWindow_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (oPrivacyShield.Visibility == Visibility.Visible)
            {
                if (!oRevealButton.IsKeyboardFocusWithin) e.Handled = true;
                return;
            }
            if (bBusy || Keyboard.Modifiers != ModifierKeys.Control) return;
            if (e.Key == Key.S && oSaveItemButton.IsEnabled) oSaveItemButton_Click(sender, e);
            else if (e.Key == Key.L && oLockItemButton.IsEnabled) oLockItemButton_Click(sender, e);
            else return;
            e.Handled = true;
        }

        private void oGeneratePasswordButton_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy || !bEditing || ThisItem.ItemType is not ("text" or "richtext")) return;

            // Modal dialogs pump session-lock events; preserve the draft until their results are applied.
            SetBusy(true, "Generating password...");
            try
            {
                Utilities.TryOperation(this, () =>
                {
                    PasswordGenerator oGenerator = new PasswordGenerator(true) { Owner = this };
                    if (oGenerator.ShowDialog() != true) return;
                    if (ThisItem.ItemType == "richtext")
                    {
                        oRichItemData.Selection.Text = oGenerator.SelectedPassword;
                        oRichItemData.Focus();
                    }
                    else
                    {
                        int nStart = oItemData.SelectionStart;
                        oItemData.SelectedText = oGenerator.SelectedPassword;
                        oItemData.Select(nStart + oGenerator.SelectedPassword.Length, 0);
                        oItemData.Focus();
                    }
                });
            }
            finally { SetBusy(false); }
        }

        private async void oUploadAFile_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy || !bEditing || !Properties.Settings.Default.ShowItemFileUpload) return;
            OpenFileDialog oOpenDialog = new OpenFileDialog { Filter = "All Files (*.*)|*.*", CheckFileExists = true };
            await RunBusyAsync("Choosing file...", async () =>
            {
                if (oOpenDialog.ShowDialog(this) != true || !ConfirmDiscard()) return;
                oItemStatus.Text = "Reading file...";
                // Reading and compressing a large attachment stays off the dispatcher.
                byte[] oCompressed = await Task.Run(() => Utilities.CompressFile(oOpenDialog.FileName));
                ClearPlainText();
                BinaryItemData = oCompressed;
                ThisItem.ItemType = Path.GetExtension(oOpenDialog.FileName);
                bHasChanges = true;
            });
        }

        private async void oDownloadPanel_Click(object sender, RoutedEventArgs e)
        {
            if (bBusy || !bEditing) return;
            if (ThisItem.ItemId == 0 && BinaryItemData == null)
            {
                oUploadAFile_Click(sender, e);
                return;
            }
            // generate the filter field to use based on the stored item type
            string sFilter = "All Files (*.*)|*.*";
            if (Regex.IsMatch(ThisItem.ItemType, @"^\.[a-zA-Z0-9]{1,16}$"))
                sFilter = ThisItem.ItemType + " Files (*" + ThisItem.ItemType + ")|*" + ThisItem.ItemType + "|" +
                    sFilter;

            // ask the user where to store the file
            SaveFileDialog oSaveDialog = new SaveFileDialog
            {
                Filter = sFilter, AddExtension = true, ValidateNames = true
            };
            byte[] oCompressed = BinaryItemData;
            await RunBusyAsync("Choosing destination...", async () =>
            {
                if (oSaveDialog.ShowDialog(this) != true) return;
                oItemStatus.Text = "Saving decrypted file...";
                // Expanding and writing a large attachment stays off the dispatcher.
                await Task.Run(() => Utilities.DecompressToFile(oCompressed, oSaveDialog.FileName));
            });
        }
    }
}
