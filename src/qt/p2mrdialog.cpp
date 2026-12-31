// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

#include "p2mrdialog.h"

#include "bitcoinunits.h"
#include "guiutil.h"
#include "optionsmodel.h"
#include "walletmodel.h"

#include "validation.h"
#include "wallet/dipwallet.h"
#include "wallet/wallet.h"

#include <map>

#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {
enum Column { ADDRESS, POLICY, PURPOSE, STATEFUL, AMOUNT, COLUMNS };

const char* POLICY_NAMES[] = {
    QT_TRANSLATE_NOOP("P2MRDialog", "A: P-521"),
    QT_TRANSLATE_NOOP("P2MRDialog", "B: SHRINCS"),
    QT_TRANSLATE_NOOP("P2MRDialog", "C: Falcon-1024"),
    QT_TRANSLATE_NOOP("P2MRDialog", "D: SHRINCS and Falcon-1024"),
};
} // namespace

P2MRDialog::P2MRDialog(WalletModel* _model, QWidget* parent)
    : QDialog(parent), model(_model)
{
    setWindowTitle(tr("Post-quantum (P2MR) addresses"));
    resize(980, 420);

    policy = new QComboBox(this);
    for (const char* name : POLICY_NAMES) policy->addItem(tr(name));
    policy->setCurrentIndex(1);
    stateful = new QCheckBox(tr("Allow stateful SHRINCS (smaller, at most 9 signatures)"), this);
    stateful->setToolTip(tr("Restoring an older wallet backup on another computer can reuse a stateful position. "
                            "Leave this off unless the address is used once."));
    create = new QPushButton(tr("&New address"), this);
    QPushButton* copy = new QPushButton(tr("&Copy address"), this);
    QPushButton* close = new QPushButton(tr("C&lose"), this);

    status = new QLabel(this);
    status->setWordWrap(true);
    balance = new QLabel(this);

    table = new QTableWidget(0, COLUMNS, this);
    table->setHorizontalHeaderLabels(QStringList() << tr("Address") << tr("Policy") << tr("Purpose")
                                                   << tr("Stateful left") << tr("Unspent"));
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->verticalHeader()->hide();
    table->horizontalHeader()->setStretchLastSection(true);
    table->setColumnWidth(ADDRESS, 470);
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
    bottom->addWidget(copy);
    bottom->addWidget(close);

    QLabel* help = new QLabel(tr("Coins sent to these addresses are spent with the sendp2mr command in the "
                                 "debug console. The regular Send tab does not select them."), this);
    help->setWordWrap(true);

    QVBoxLayout* layout = new QVBoxLayout(this);
    layout->addLayout(top);
    layout->addWidget(status);
    layout->addWidget(table);
    layout->addWidget(help);
    layout->addLayout(bottom);

    connect(create, SIGNAL(clicked()), this, SLOT(newAddress()));
    connect(copy, SIGNAL(clicked()), this, SLOT(copyAddress()));
    connect(close, SIGNAL(clicked()), this, SLOT(accept()));
    refresh();
}

void P2MRDialog::refresh()
{
    std::vector<dipwallet::Entry> entries;
    std::map<uint256, CAmount> unspent;
    bool active = false;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        active = dipwallet::P2MRConfirmed();
        entries = dipwallet::ListEntries();
        for (const dipwallet::Unspent& u : dipwallet::ListUnspent(0, true)) {
            uint256 root;
            std::copy(u.txout.scriptPubKey.begin() + 2, u.txout.scriptPubKey.end(), root.begin());
            unspent[root] += u.txout.nValue;
        }
    }
    create->setEnabled(active);
    status->setText(active ? QString()
                           : tr("P2MR is not active on this network. New addresses are disabled until activation."));

    const int unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    CAmount total = 0;
    table->setRowCount(0);
    for (const dipwallet::Entry& e : entries) {
        const uint256 root = e.Root();
        const int row = table->rowCount();
        table->insertRow(row);
        const QString address = e.purpose == "receive" ? QString::fromStdString(dipwallet::EncodeAddress(root))
                                                       : QString::fromStdString(root.GetHex());
        const CAmount amount = unspent.count(root) ? unspent[root] : 0;
        total += amount;
        QString left = "-";
        if (e.stateful) left = QString::number(e.nextCounter >= 9 ? 0 : 9 - (int)e.nextCounter);
        table->setItem(row, ADDRESS, new QTableWidgetItem(address));
        table->setItem(row, POLICY, new QTableWidgetItem(QString::fromStdString(e.policy)));
        table->setItem(row, PURPOSE, new QTableWidgetItem(QString::fromStdString(e.purpose)));
        table->setItem(row, STATEFUL, new QTableWidgetItem(left));
        table->setItem(row, AMOUNT, new QTableWidgetItem(BitcoinUnits::formatWithUnit(unit, amount)));
    }
    balance->setText(tr("P2MR unspent: %1").arg(BitcoinUnits::formatWithUnit(unit, total)));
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
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        if (!dipwallet::P2MRConfirmed()) error = "P2MR is not active on this network.";
        else dipwallet::NewEntry(chosen, "receive", stateful->isChecked(), entry, error);
    }
    if (!error.empty()) {
        QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
        return;
    }
    refresh();
    table->selectRow(table->rowCount() - 1);
    QMessageBox::information(this, windowTitle(),
                             tr("New address created. Back up your wallet: the post-quantum keys are derived "
                                "from new wallet keys."));
}

void P2MRDialog::copyAddress()
{
    const QList<QTableWidgetItem*> selected = table->selectedItems();
    if (selected.isEmpty()) return;
    GUIUtil::setClipboard(table->item(selected.first()->row(), ADDRESS)->text());
}
