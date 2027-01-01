// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

#include "p2mrdialog.h"

#include "bitcoinamountfield.h"
#include "bitcoinaddressvalidator.h"
#include "bitcoinunits.h"
#include "guiutil.h"
#include "optionsmodel.h"
#include "walletmodel.h"

#include "base58.h"
#include "dipaddress.h"
#include "dipflags.h"
#include "validation.h"
#include "wallet/dipseed.h"
#include "wallet/dipwallet.h"
#include "wallet/wallet.h"

#include <algorithm>
#include <map>

#include <QApplication>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QSpinBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

namespace {
enum Column { ADDRESS, POLICY, PURPOSE, STATEFUL, AMOUNT, COLUMNS };

const char* POLICY_NAMES[] = {
    QT_TRANSLATE_NOOP("P2MRDialog", "A: P-521 (classical, not quantum safe)"),
    QT_TRANSLATE_NOOP("P2MRDialog", "B: SHRINCS"),
    QT_TRANSLATE_NOOP("P2MRDialog", "C: Falcon-1024"),
    QT_TRANSLATE_NOOP("P2MRDialog", "D: SHRINCS and Falcon-1024"),
};

// A stable order: receive, change, then PSTB migration keys; each by policy
// and seed index.
int PurposeRank(const std::string& purpose)
{
    return purpose == "receive" ? 0 : purpose == "change" ? 1 : 2;
}

bool RowOrder(const dipwallet::Entry& a, const dipwallet::Entry& b)
{
    const int ra = PurposeRank(a.purpose), rb = PurposeRank(b.purpose);
    if (ra != rb) return ra < rb;
    if (a.policy != b.policy) return a.policy < b.policy;
    if (a.seedIndex != b.seedIndex) return a.seedIndex < b.seedIndex;
    return a.Root() < b.Root();
}

QString RootHex(const uint256& root)
{
    // Same byte order as listp2mraddresses.
    return QString::fromStdString(HexStr(root.begin(), root.end()));
}

QString Blocks(int n)
{
    return n == 1 ? QObject::tr("1 block") : QObject::tr("%1 blocks").arg(n);
}
} // namespace

P2MRDialog::P2MRDialog(WalletModel* _model, QWidget* parent)
    : QDialog(parent), model(_model)
{
    setWindowTitle(tr("Post-quantum (P2MR) addresses"));
    resize(1000, 420);

    policy = new QComboBox(this);
    for (const char* name : POLICY_NAMES) policy->addItem(tr(name));
    policy->setCurrentIndex(3);
    stateful = new QCheckBox(tr("Allow stateful SHRINCS (smaller, at most 9 signatures)"), this);
    stateful->setToolTip(tr("Restoring an older wallet backup on another computer can reuse a stateful position. "
                            "Leave this off unless the address is used once."));
    create = new QPushButton(tr("&New address"), this);
    QPushButton* copy = new QPushButton(tr("&Copy address"), this);
    QPushButton* close = new QPushButton(tr("C&lose"), this);

    status = new QLabel(this);
    status->setWordWrap(true);
    balance = new QLabel(this);
    seedStatus = new QLabel(this);
    seedStatus->setWordWrap(true);
    createSeedButton = new QPushButton(tr("Create &seed..."), this);
    createSeedButton->setToolTip(tr("Create 24 seed words; new P2MR keys come from them."));
    restoreSeedButton = new QPushButton(tr("&Restore from seed..."), this);
    restoreSeedButton->setToolTip(tr("Enter your seed words to find their P2MR keys and coins again."));

    table = new QTableWidget(0, COLUMNS, this);
    table->setHorizontalHeaderLabels(QStringList() << tr("Address") << tr("Policy") << tr("Purpose")
                                                   << tr("Stateful left") << tr("Unspent"));
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->verticalHeader()->hide();
    table->horizontalHeader()->setStretchLastSection(true);
    table->setColumnWidth(ADDRESS, 500);
    table->setColumnWidth(POLICY, 60);
    table->setColumnWidth(PURPOSE, 120);
    table->setColumnWidth(STATEFUL, 100);
    table->setColumnWidth(AMOUNT, 160);

    QHBoxLayout* top = new QHBoxLayout();
    top->addWidget(new QLabel(tr("Policy:"), this));
    top->addWidget(policy);
    top->addWidget(stateful);
    top->addStretch();
    top->addWidget(create);

    QHBoxLayout* bottom = new QHBoxLayout();
    bottom->addWidget(balance);
    bottom->addStretch();
    sendButton = new QPushButton(tr("&Send from P2MR..."), this);
    sendButton->setToolTip(tr("Spend confirmed P2MR coins of this wallet"));
    connect(sendButton, SIGNAL(clicked()), this, SLOT(sendCoins()));
    bottom->addWidget(sendButton);
    bottom->addWidget(copy);
    bottom->addWidget(close);

    QLabel* help = new QLabel(tr("Coins sent to these addresses are spent with Send from P2MR. The regular Send "
                                 "tab does not select them."), this);
    help->setWordWrap(true);

    QHBoxLayout* seedRow = new QHBoxLayout();
    seedRow->addWidget(seedStatus, 1);
    seedRow->addWidget(createSeedButton);
    seedRow->addWidget(restoreSeedButton);

    QVBoxLayout* layout = new QVBoxLayout(this);
    layout->addLayout(seedRow);
    layout->addLayout(top);
    layout->addWidget(status);
    layout->addWidget(table);
    layout->addWidget(help);
    layout->addLayout(bottom);

    connect(policy, SIGNAL(currentIndexChanged(int)), this, SLOT(updateStateful(int)));
    updateStateful(policy->currentIndex());
    connect(create, SIGNAL(clicked()), this, SLOT(newAddress()));
    connect(copy, SIGNAL(clicked()), this, SLOT(copyAddress()));
    connect(createSeedButton, SIGNAL(clicked()), this, SLOT(createSeed()));
    connect(restoreSeedButton, SIGNAL(clicked()), this, SLOT(restoreSeed()));
    connect(close, SIGNAL(clicked()), this, SLOT(accept()));
    // Follow new blocks (activation) and new payments while the dialog is open.
    timer = new QTimer(this);
    connect(timer, SIGNAL(timeout()), this, SLOT(pollTip()));
    timer->start(1000);
    if (model)
        connect(model, SIGNAL(balanceChanged(CAmount,CAmount,CAmount,CAmount,CAmount,CAmount)), this, SLOT(refresh()));
    refresh();
}

void P2MRDialog::pollTip()
{
    int height;
    {
        LOCK(cs_main);
        height = chainActive.Height();
    }
    if (height != shownHeight) refresh();
}

void P2MRDialog::refresh()
{
    std::vector<dipwallet::Entry> entries;
    std::map<uint256, CAmount> unspent;
    std::map<std::string, uint32_t> next;
    bool active = false;
    bool haveSeed = false;
    uint32_t account = 0;
    CAmount confirmed = 0;
    int height = 0;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        height = chainActive.Height();
        active = dipwallet::P2MRConfirmed();
        haveSeed = dipseed::HaveSeed();
        account = dipseed::Account();
        next = dipseed::NextIndexes();
        entries = dipwallet::ListEntries();
        std::sort(entries.begin(), entries.end(), RowOrder);
        for (const dipwallet::Unspent& u : dipwallet::ListUnspent(1, false)) confirmed += u.txout.nValue;
        for (const dipwallet::Unspent& u : dipwallet::ListUnspent(0, true)) {
            uint256 root;
            std::copy(u.txout.scriptPubKey.begin() + 2, u.txout.scriptPubKey.end(), root.begin());
            unspent[root] += u.txout.nValue;
        }
    }
    create->setEnabled(active);
    sendButton->setEnabled(active && confirmed > 0);
    createSeedButton->setEnabled(!haveSeed && P2MRScheduled());
    restoreSeedButton->setEnabled(!haveSeed && P2MRScheduled());
    shownHeight = height;
    seedStatus->setText(haveSeed ? tr("New keys come from the wallet's seed words (account %1).").arg(account)
                                 : tr("No seed words: new keys come from the wallet's key pool. Back up wallet.dat."));
    const int64_t start = P2MRHeight();
    if (active)
        status->clear();
    else if (start <= 0)
        status->setText(tr("P2MR has no activation height on this network. New addresses are disabled."));
    else
        status->setText(tr("P2MR starts at block %1 (%2 from now). New addresses are disabled until then.")
                            .arg(start).arg(Blocks(start - height)));

    const int unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    CAmount total = 0;
    const QString selected = selectedRoot();
    table->setRowCount(0);
    int hidden = 0;
    for (const dipwallet::Entry& e : entries) {
        const uint256 root = e.Root();
        const CAmount amount = unspent.count(root) ? unspent[root] : 0;
        total += amount;
        // Keys that a seed restore derived ahead and that were never handed
        // out or paid stay hidden. The wallet still watches them.
        const auto it = next.find(e.policy + "/" + e.purpose);
        if (e.seedIndex >= 0 && !e.UsesStateful() && amount == 0 &&
            (it == next.end() || (uint32_t)e.seedIndex >= it->second)) {
            ++hidden;
            continue;
        }
        const int row = table->rowCount();
        table->insertRow(row);
        const QString address = e.purpose == "receive" ? QString::fromStdString(dipwallet::EncodeAddress(root))
                                                       : RootHex(root);
        QString left = "-";
        if (e.UsesStateful()) left = QString::number(e.nextCounter >= 9 ? 0 : 9 - (int)e.nextCounter);
        QTableWidgetItem* item = new QTableWidgetItem(address);
        item->setData(Qt::UserRole, RootHex(root));
        item->setToolTip(e.purpose == "receive" ? tr("%1\nroot %2").arg(address, RootHex(root)) : tr("root %1").arg(address));
        table->setItem(row, ADDRESS, item);
        table->setItem(row, POLICY, new QTableWidgetItem(QString::fromStdString(e.policy)));
        table->setItem(row, PURPOSE, new QTableWidgetItem(QString::fromStdString(e.purpose)));
        table->setItem(row, STATEFUL, new QTableWidgetItem(left));
        table->setItem(row, AMOUNT, new QTableWidgetItem(BitcoinUnits::formatWithUnit(unit, amount)));
    }
    balance->setText(tr("P2MR unspent: %1").arg(BitcoinUnits::formatWithUnit(unit, total)));
    balance->setToolTip(hidden ? tr("%1 unused keys from the seed restore are not shown. The wallet still watches them.").arg(hidden)
                               : QString());
    selectRoot(selected);
}

QString P2MRDialog::selectedRoot() const
{
    const QList<QTableWidgetItem*> items = table->selectedItems();
    if (items.isEmpty()) return QString();
    const QTableWidgetItem* item = table->item(items.first()->row(), ADDRESS);
    return item ? item->data(Qt::UserRole).toString() : QString();
}

void P2MRDialog::selectRoot(const QString& root)
{
    if (root.isEmpty()) return;
    for (int row = 0; row < table->rowCount(); ++row) {
        QTableWidgetItem* item = table->item(row, ADDRESS);
        if (item && item->data(Qt::UserRole).toString() == root) {
            table->selectRow(row);
            table->scrollToItem(item);
            return;
        }
    }
}

void P2MRDialog::updateStateful(int index)
{
    // Stateful is a choice for one address: clear it on every policy change.
    const bool supported = index == 1 || index == 3; // B or D
    stateful->setChecked(false);
    stateful->setEnabled(supported);
}

void P2MRDialog::newAddress()
{
    if (!model) return;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    const std::string policies = "ABCD";
    const std::string chosen(1, policies[policy->currentIndex()]);
    dipwallet::Entry entry;
    std::string error;
    bool haveSeed = false;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        haveSeed = dipseed::HaveSeed();
        if (!dipwallet::P2MRConfirmed()) error = "P2MR is not active on this network.";
        else dipwallet::NewEntry(chosen, "receive", stateful->isChecked(), entry, error);
    }
    if (!error.empty()) {
        QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
        return;
    }
    refresh();
    selectRoot(RootHex(entry.Root()));
    QString text = haveSeed ? tr("New address created. Its keys come from your seed words, so the seed words can "
                                 "restore it.")
                            : tr("New address created. Back up your wallet: the post-quantum keys come from new "
                                 "wallet keys, not from seed words.");
    if (entry.UsesStateful())
        text += " " + tr("A wallet restored from the seed words uses this key only in the stateless way "
                         "(safe, but with bigger signatures).");
    QMessageBox::information(this, windowTitle(), text);
}

void P2MRDialog::copyAddress()
{
    const QList<QTableWidgetItem*> selected = table->selectedItems();
    if (selected.isEmpty()) return;
    const QTableWidgetItem* item = table->item(selected.first()->row(), ADDRESS);
    if (item) GUIUtil::setClipboard(item->text());
}

namespace {
bool HaveSeedNow()
{
    LOCK(pwalletMain->cs_wallet);
    return dipseed::HaveSeed();
}

// Shows new seed words once and asks the user to confirm they were written down.
void ShowMnemonic(QWidget* parent, const QString& words)
{
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("Your seed words"));
    const QStringList list = words.split(' ', QString::SkipEmptyParts);
    QLabel* warn = new QLabel(QObject::tr("Write these %1 words down in order and keep them offline. Anyone with them "
                                          "can spend your P2MR coins. They are not shown again.").arg(list.size()), &dlg);
    warn->setWordWrap(true);
    // A grid of labels, 4 columns: the number right-aligned, the word left-aligned.
    QGridLayout* grid = new QGridLayout();
    grid->setHorizontalSpacing(6);
    grid->setVerticalSpacing(6);
    const int columns = 4;
    for (int i = 0; i < list.size(); ++i) {
        const int row = i / columns, col = (i % columns) * 2;
        QLabel* number = new QLabel(QString("%1.").arg(i + 1), &dlg);
        number->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
        QLabel* word = new QLabel(list[i], &dlg);
        word->setTextInteractionFlags(Qt::TextSelectableByMouse);
        QFont bold = word->font();
        bold.setBold(true);
        word->setFont(bold);
        grid->addWidget(number, row, col);
        grid->addWidget(word, row, col + 1);
    }
    for (int col = 0; col < columns; ++col) grid->setColumnStretch(col * 2 + 1, 1);
    QCheckBox* done = new QCheckBox(QObject::tr("I have written down the seed words"), &dlg);
    QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok, &dlg);
    buttons->button(QDialogButtonBox::Ok)->setEnabled(false);
    QObject::connect(done, SIGNAL(toggled(bool)), buttons->button(QDialogButtonBox::Ok), SLOT(setEnabled(bool)));
    QObject::connect(buttons, SIGNAL(accepted()), &dlg, SLOT(accept()));
    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    layout->addWidget(warn);
    layout->addLayout(grid);
    layout->addWidget(done);
    layout->addWidget(buttons);
    dlg.resize(560, 300);
    // Closing without confirming is not offered: the phrase is already active.
    while (dlg.exec() != QDialog::Accepted) {}
}
} // namespace

void P2MRDialog::createSeed()
{
    // Seed words only where P2MR is scheduled (never main or testnet).
    if (!model || !P2MRScheduled()) return;
    if (QMessageBox::question(this, tr("Create seed words"),
            tr("Create 24 new seed words for this wallet's P2MR keys? A wallet can have only one set of seed words. "
               "Keys created before stay valid but cannot be restored from them."),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    dipseed::SetupResult result;
    std::string error;
    bool ok;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        ok = dipseed::Setup("", "", 0, 20, false, result, error);
    }
    if (!ok) {
        QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
        return;
    }
    ShowMnemonic(this, QString::fromStdString(result.mnemonic));
    result.mnemonic.assign(result.mnemonic.size(), 0);
    refresh();
}

void P2MRDialog::restoreSeed()
{
    // Seed words only where P2MR is scheduled (never main or testnet).
    if (!model || !P2MRScheduled()) return;
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Restore from seed words"));
    QPlainTextEdit* words = new QPlainTextEdit(&dlg);
    words->setPlaceholderText(tr("12 to 24 words separated by spaces"));
    QLineEdit* passphrase = new QLineEdit(&dlg);
    passphrase->setEchoMode(QLineEdit::Password);
    passphrase->setPlaceholderText(tr("optional BIP39 passphrase (ASCII)"));
    QSpinBox* account = new QSpinBox(&dlg);
    account->setRange(0, 1000000);
    QSpinBox* gap = new QSpinBox(&dlg);
    gap->setRange(1, 1000);
    gap->setValue(20);
    gap->setToolTip(tr("How many unused keys to look past the last used one"));
    QFormLayout* form = new QFormLayout();
    form->addRow(tr("Seed words:"), words);
    form->addRow(tr("Passphrase:"), passphrase);
    form->addRow(tr("Account:"), account);
    form->addRow(tr("Gap:"), gap);
    QLabel* note = new QLabel((dipwallet::PSTBEnabled()
                                   ? tr("The wallet derives the receive and change keys of every policy and the "
                                        "PSTB migration keys, and rescans the chain.")
                                   : tr("The wallet derives the receive and change keys of every policy and "
                                        "rescans the chain.")) +
                                  " " + tr("This can take a while. Stateful keys come back as stateless keys; new "
                                           "stateful keys get new indexes."), &dlg);
    note->setWordWrap(true);
    QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    buttons->button(QDialogButtonBox::Ok)->setText(tr("&Restore"));
    connect(buttons, SIGNAL(accepted()), &dlg, SLOT(accept()));
    connect(buttons, SIGNAL(rejected()), &dlg, SLOT(reject()));
    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    layout->addLayout(form);
    layout->addWidget(note);
    layout->addWidget(buttons);
    dlg.resize(560, 320);

    dipseed::SetupResult result;
    // After an error the dialog opens again with the entered values.
    while (true) {
        if (dlg.exec() != QDialog::Accepted) break;
        std::string phrase = words->toPlainText().toStdString();
        std::string pass = passphrase->text().toStdString();
        if (phrase.find_first_not_of(" \t\n") == std::string::npos) continue;
        WalletModel::UnlockContext ctx(model->requestUnlock());
        if (!ctx.isValid()) continue;
        std::string error;
        bool ok;
        QApplication::setOverrideCursor(Qt::WaitCursor);
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            ok = dipseed::Setup(phrase, pass, account->value(), gap->value(), true, result, error);
        }
        QApplication::restoreOverrideCursor();
        phrase.assign(phrase.size(), 0);
        pass.assign(pass.size(), 0);
        if (ok) {
            words->clear();
            passphrase->clear();
            refresh();
            QMessageBox::information(this, windowTitle(),
                                     tr("Seed words set. %1 used keys found.").arg(result.recovered));
            return;
        }
        QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
        if (HaveSeedNow()) break; // the seed is set; nothing to try again
    }
    words->clear();
    passphrase->clear();
    refresh();
}

void P2MRDialog::sendCoins()
{
    if (!model) return;
    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    CAmount available = 0;
    std::string legacyRule; // why P2PKH outputs are refused now, if they are
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        for (const dipwallet::Unspent& u : dipwallet::ListUnspent(1, false)) available += u.txout.nValue;
        legacyRule = dipwallet::CheckOutput(GetScriptForDestination(CKeyID()));
    }
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Send from P2MR"));
    QLineEdit* payTo = new QLineEdit(&dlg);
    payTo->setPlaceholderText(legacyRule.empty() ? tr("P2MR or Dogecoin address") : tr("P2MR address"));
    payTo->setValidator(new BitcoinAddressEntryValidator(&dlg));
    payTo->setFont(GUIUtil::fixedPitchFont());
    BitcoinAmountField* amount = new BitcoinAmountField(&dlg);
    amount->setDisplayUnit(unit);
    QFormLayout* form = new QFormLayout();
    form->addRow(tr("Pay to:"), payTo);
    form->addRow(tr("Amount:"), amount);
    QString noteText = tr("Available: %1 in confirmed P2MR coins. Change goes to a new policy B address.")
                           .arg(BitcoinUnits::formatWithUnit(unit, available));
    if (!legacyRule.empty()) noteText += " " + QString::fromStdString(legacyRule);
    QLabel* note = new QLabel(noteText, &dlg);
    note->setWordWrap(true);
    QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    buttons->button(QDialogButtonBox::Ok)->setText(tr("&Send"));
    connect(buttons, SIGNAL(accepted()), &dlg, SLOT(accept()));
    connect(buttons, SIGNAL(rejected()), &dlg, SLOT(reject()));
    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    layout->addLayout(form);
    layout->addWidget(note);
    layout->addWidget(buttons);
    dlg.resize(640, 160);

    CMutableTransaction tx;
    // After an error or a cancel at the last question the dialog opens again
    // with the entered values.
    while (true) {
        if (dlg.exec() != QDialog::Accepted) return;
        const std::string address = payTo->text().trimmed().toStdString();
        CScript script;
        if (!DecodeP2MR(address, script)) {
            CBitcoinAddress legacy(address);
            if (!legacy.IsValid()) {
                QMessageBox::critical(this, windowTitle(), tr("Invalid address"));
                continue;
            }
            script = GetScriptForDestination(legacy.Get());
        }
        bool valid = false;
        const CAmount value = amount->value(&valid);
        if (!valid || value <= 0) {
            QMessageBox::critical(this, windowTitle(), tr("Invalid amount"));
            continue;
        }
        const std::vector<std::pair<CScript, CAmount> > recipients{{script, value}};
        CAmount fee = 0;
        std::string error;
        bool ok;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            ok = dipwallet::CreateSend(recipients, tx, fee, error, false);
        }
        if (!ok) {
            QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
            continue;
        }
        if (QMessageBox::question(this, tr("Confirm P2MR send"),
                tr("Send %1 to %2?<br>Fee: %3<br>Total: %4")
                    .arg(BitcoinUnits::formatWithUnit(unit, value), GUIUtil::HtmlEscape(QString::fromStdString(address)),
                         BitcoinUnits::formatWithUnit(unit, fee), BitcoinUnits::formatWithUnit(unit, value + fee)),
                QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
            continue;
        WalletModel::UnlockContext ctx(model->requestUnlock());
        if (!ctx.isValid()) continue;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            ok = dipwallet::CreateSend(recipients, tx, fee, error) && dipwallet::CommitSend(tx, error);
        }
        if (ok) break;
        QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
    }
    refresh();
    QMessageBox::information(this, windowTitle(), tr("Sent. Transaction id:<br>%1").arg(QString::fromStdString(tx.GetHash().GetHex())));
}

