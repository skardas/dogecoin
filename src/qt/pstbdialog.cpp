// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

#include "pstbdialog.h"

#include "bitcoinamountfield.h"
#include "bitcoinunits.h"
#include "guiutil.h"
#include "optionsmodel.h"
#include "walletmodel.h"

#include "base58.h"
#include "dipflags.h"
#include "net.h"
#include "rpc/protocol.h"
#include "validation.h"
#include "wallet/coincontrol.h"
#include "wallet/dipwallet.h"
#include "wallet/pstbwallet.h"
#include "wallet/wallet.h"

#include <univalue.h>

#include <algorithm>

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

namespace {
// One row of the plans table, computed from heights only: probing with a
// signature would use stateful positions.
struct Row {
    dipwallet::PSTBPlanInfo info;
    bool funded = false;
    COutPoint funding;
    int fundingHeight = 0;
    bool inputsSpent = false;
    int releaseAt = 0; // first block in which the release is valid
    int refundAt = 0;  // first block in which the refund is valid
};

std::vector<Row> rows;

QString ShortId(const uint256& id)
{
    const std::string hex = HexStr(id.begin(), id.end());
    return QString::fromStdString(hex.substr(0, 12)) + "...";
}

QString ErrorText(const UniValue& e)
{
    const UniValue& message = find_value(e, "message");
    return message.isStr() ? QString::fromStdString(message.get_str()) : QString::fromStdString(e.write());
}

int Next()
{
    return chainActive.Height() + 1;
}
} // namespace

PSTBDialog::PSTBDialog(WalletModel* _model, QWidget* parent) : QDialog(parent), model(_model)
{
    setWindowTitle(tr("Migrate legacy coins (PSTB)"));
    phase = new QLabel(this);
    phase->setWordWrap(true);

    table = new QTableWidget(0, COLUMNS, this);
    table->setHorizontalHeaderLabels(QStringList() << tr("Plan") << tr("Legacy coins") << tr("Pays to")
                                                   << tr("Commitment") << tr("Status"));
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->verticalHeader()->hide();
    table->horizontalHeader()->setStretchLastSection(true);
    table->setWordWrap(false);
    table->setColumnWidth(PLAN, 120);
    table->setColumnWidth(INPUTS, 210);
    table->setColumnWidth(PAYS, 300);
    table->setColumnWidth(COMMITMENT, 130);

    newButton = new QPushButton(tr("&New plan..."), this);
    fundButton = new QPushButton(tr("&Fund commitment"), this);
    copyButton = new QPushButton(tr("&Copy commitment address"), this);
    releaseButton = new QPushButton(tr("&Release"), this);
    refundButton = new QPushButton(tr("Re&fund..."), this);
    QPushButton* close = new QPushButton(tr("Close"), this);
    connect(newButton, SIGNAL(clicked()), this, SLOT(newPlan()));
    connect(fundButton, SIGNAL(clicked()), this, SLOT(fundCommitment()));
    connect(copyButton, SIGNAL(clicked()), this, SLOT(copyAddress()));
    connect(releaseButton, SIGNAL(clicked()), this, SLOT(release()));
    connect(refundButton, SIGNAL(clicked()), this, SLOT(refund()));
    connect(close, SIGNAL(clicked()), this, SLOT(accept()));
    connect(table, SIGNAL(itemSelectionChanged()), this, SLOT(updateButtons()));

    QLabel* help = new QLabel(tr("1. New plan commits to your legacy coins and a new migration key. "
                                 "2. Fund the commitment with exactly its amount, best from post-quantum coins. "
                                 "3. Release once the plan is ready: choose the recipient and fee, then the wallet signs. "
                                 "Or refund the commitment after the refund delay."), this);
    help->setWordWrap(true);

    QHBoxLayout* buttons = new QHBoxLayout();
    buttons->addWidget(newButton);
    buttons->addWidget(fundButton);
    buttons->addWidget(copyButton);
    buttons->addWidget(releaseButton);
    buttons->addWidget(refundButton);
    buttons->addStretch();
    buttons->addWidget(close);

    QVBoxLayout* layout = new QVBoxLayout(this);
    layout->addWidget(phase);
    layout->addWidget(table);
    layout->addWidget(help);
    layout->addLayout(buttons);
    resize(1100, 440);

    timer = new QTimer(this);
    connect(timer, SIGNAL(timeout()), this, SLOT(refresh()));
    timer->start(5000);
    refresh();
}

void PSTBDialog::refresh()
{
    const int unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    int next;
    PSTBPhase now;
    const int hc = PSTBCommitHeight(), hs = PSTBHeight(), n = DipDelay(), nr = RefundDelay();
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        next = Next();
        now = PSTBPhaseAt(next);
        rows.clear();
        for (const dipwallet::PSTBPlanInfo& info : dipwallet::ListPSTBPlans()) {
            Row r;
            r.info = info;
            for (const COutPoint& p : info.inputs) {
                const CCoins* coins = pcoinsTip->AccessCoins(p.hash);
                if (!coins || !coins->IsAvailable(p.n)) r.inputsSpent = true;
            }
            r.funded = dipwallet::FindPSTBFunding(info, r.funding, r.fundingHeight);
            if (r.funded && r.fundingHeight > 0) {
                r.releaseAt = std::max(hs, r.fundingHeight + n);
                r.refundAt = r.fundingHeight + nr;
            }
            rows.push_back(r);
        }
    }

    if (hs <= 0)
        phase->setText(tr("PSTB has no activation height on this network."));
    else if (now == PSTBPhase::INACTIVE)
        phase->setText(tr("PSTB is not active yet. Plans can be made from block %1 (%2 blocks from now).").arg(hc).arg(hc - next));
    else if (now == PSTBPhase::PREPARING)
        phase->setText(tr("Prepare and fund your plans before block %1 (%2 blocks left). Legacy coins without a plan "
                          "cannot be spent after it.").arg(hs).arg(hs - next));
    else
        phase->setText(tr("PSTB is mandatory since block %1. Legacy coins move only through a released plan.").arg(hs));
    newButton->setEnabled(now != PSTBPhase::INACTIVE);

    const QString selected = table->currentRow() >= 0 && table->item(table->currentRow(), PLAN)
                                 ? table->item(table->currentRow(), PLAN)->data(Qt::UserRole).toString() : QString();
    table->setRowCount(0);
    for (size_t i = 0; i < rows.size(); ++i) {
        const Row& r = rows[i];
        table->insertRow(i);
        QTableWidgetItem* id = new QTableWidgetItem(ShortId(r.info.id));
        id->setData(Qt::UserRole, QString::fromStdString(r.info.id.GetHex()));
        id->setToolTip(QString::fromStdString(HexStr(r.info.id.begin(), r.info.id.end())));
        table->setItem(i, PLAN, id);
        const QString count = r.info.inputs.size() == 1 ? tr("1 coin") : tr("%1 coins").arg(r.info.inputs.size());
        table->setItem(i, INPUTS, new QTableWidgetItem(tr("%1, %2").arg(count, BitcoinUnits::formatWithUnit(unit, r.info.inputTotal))));
        // v3: the recipient is chosen at release, not in the plan.
        QTableWidgetItem* paysItem = new QTableWidgetItem(r.inputsSpent ? tr("Released") : tr("Chosen at release"));
        table->setItem(i, PAYS, paysItem);
        table->setItem(i, COMMITMENT, new QTableWidgetItem(BitcoinUnits::formatWithUnit(unit, r.info.amount)));
        QString status;
        if (r.inputsSpent)
            status = tr("Done: the legacy coins have moved");
        else if (!r.funded)
            status = tr("Waiting for funding");
        else if (r.fundingHeight == 0)
            status = tr("Funding unconfirmed");
        else if (next >= r.releaseAt)
            status = tr("Ready to release");
        else
            status = tr("Funded, release from block %1 (%2 blocks)").arg(r.releaseAt).arg(r.releaseAt - next);
        if (!r.inputsSpent && r.funded && r.fundingHeight > 0 && r.info.refund)
            status += next >= r.refundAt ? tr("; refund available") : tr("; refund from block %1").arg(r.refundAt);
        if (!r.info.refund) status += tr(" (no refund key)");
        QTableWidgetItem* statusItem = new QTableWidgetItem(status);
        statusItem->setToolTip(status);
        table->setItem(i, STATUS, statusItem);
        if (id->data(Qt::UserRole).toString() == selected) table->selectRow(i);
    }
    updateButtons();
}

void PSTBDialog::updateButtons()
{
    const int i = table->currentRow();
    const bool have = i >= 0 && i < (int)rows.size();
    const int next = chainActive.Height() + 1;
    const Row* r = have ? &rows[i] : nullptr;
    copyButton->setEnabled(have);
    fundButton->setEnabled(have && !r->inputsSpent && !r->funded);
    releaseButton->setEnabled(have && !r->inputsSpent && r->funded && r->fundingHeight > 0 && next >= r->releaseAt);
    refundButton->setEnabled(have && r->info.refund && r->funded && r->fundingHeight > 0 && next >= r->refundAt);
}

void PSTBDialog::copyAddress()
{
    const int i = table->currentRow();
    if (i < 0 || i >= (int)rows.size()) return;
    GUIUtil::setClipboard(QString::fromStdString(dipwallet::EncodeAddress(rows[i].info.root)));
}

void PSTBDialog::newPlan()
{
    if (!model) return;
    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    struct Coin { COutPoint p; CAmount value; QString address; };
    std::vector<Coin> coins;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        std::vector<COutput> available;
        pwalletMain->AvailableCoins(available, true);
        for (const COutput& o : available) {
            const CTxOut& out = o.tx->tx->vout[o.i];
            if (!o.fSpendable || !IsPSTBLegacy(out.scriptPubKey)) continue;
            CTxDestination dest;
            ExtractDestination(out.scriptPubKey, dest);
            coins.push_back({COutPoint(o.tx->GetHash(), o.i), out.nValue, QString::fromStdString(CBitcoinAddress(dest).ToString())});
        }
    }
    if (coins.empty()) {
        QMessageBox::information(this, windowTitle(), tr("The wallet has no confirmed, unlocked legacy (P2PKH) coins."));
        return;
    }

    QDialog dlg(this);
    dlg.setWindowTitle(tr("New PSTB plan"));
    QListWidget* list = new QListWidget(&dlg);
    for (const Coin& c : coins) {
        QListWidgetItem* item = new QListWidgetItem(tr("%1  %2  (%3)").arg(BitcoinUnits::formatWithUnit(unit, c.value), c.address,
                                                      QString::fromStdString(c.p.hash.GetHex().substr(0, 10) + ":" + std::to_string(c.p.n))), list);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(Qt::Checked);
    }
    BitcoinAmountField* commitment = new BitcoinAmountField(&dlg);
    commitment->setDisplayUnit(unit);
    commitment->setValue(COIN);
    QLabel* total = new QLabel(&dlg);
    QCheckBox* allowRefund = new QCheckBox(tr("Allow a refund of the commitment (recommended)"), &dlg);
    allowRefund->setChecked(true);
    QCheckBox* stateful = new QCheckBox(tr("Stateful release signature (smaller, at most 9 signatures)"), &dlg);

    auto selected = [&]() {
        std::vector<Coin> out;
        for (int i = 0; i < list->count(); ++i)
            if (list->item(i)->checkState() == Qt::Checked) out.push_back(coins[i]);
        return out;
    };
    auto update = [&]() {
        CAmount sum = 0;
        for (const Coin& c : selected()) sum += c.value;
        total->setText(BitcoinUnits::formatWithUnit(unit, sum));
    };
    update();
    QObject::connect(list, &QListWidget::itemChanged, update);

    QFormLayout* form = new QFormLayout();
    form->addRow(tr("Legacy coins:"), list);
    form->addRow(tr("Selected coins:"), total);
    form->addRow(tr("Commitment:"), commitment);
    form->addRow(QString(), allowRefund);
    form->addRow(QString(), stateful);
    QLabel* note = new QLabel(tr("The plan names these coins and a new migration key. Nothing is signed yet. You "
                                 "choose the recipient and the fee later, when you release. The commitment is paid "
                                 "separately and is swept together with the coins."), &dlg);
    note->setWordWrap(true);
    QDialogButtonBox* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    box->button(QDialogButtonBox::Ok)->setText(tr("&Make plan"));
    QObject::connect(box, SIGNAL(accepted()), &dlg, SLOT(accept()));
    QObject::connect(box, SIGNAL(rejected()), &dlg, SLOT(reject()));
    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    layout->addLayout(form);
    layout->addWidget(note);
    layout->addWidget(box);
    dlg.resize(760, 520);
    if (dlg.exec() != QDialog::Accepted) return;

    std::vector<COutPoint> inputs;
    for (const Coin& c : selected()) inputs.push_back(c.p);
    if (inputs.empty() || commitment->value() <= 0) {
        QMessageBox::critical(this, windowTitle(), tr("Select coins and a positive commitment."));
        return;
    }
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    try {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        const dipwallet::PSTBPlanInfo info = dipwallet::PreparePSTB(inputs, commitment->value(),
                                                                     allowRefund->isChecked(), stateful->isChecked());
        QMessageBox::information(this, windowTitle(),
            tr("Plan made. Fund the commitment with exactly %1 (Fund commitment), then release when it is ready.<br><br>"
               "<b>Back up wallet.dat now.</b> The plan cannot be recovered from the recovery phrase.")
                .arg(BitcoinUnits::formatWithUnit(unit, info.amount)));
    } catch (const UniValue& e) {
        QMessageBox::critical(this, windowTitle(), ErrorText(e));
    } catch (const std::exception& e) {
        QMessageBox::critical(this, windowTitle(), QString::fromStdString(e.what()));
    }
    refresh();
}

void PSTBDialog::fundCommitment()
{
    const int i = table->currentRow();
    if (!model || i < 0 || i >= (int)rows.size()) return;
    const dipwallet::PSTBPlanInfo info = rows[i].info;
    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    LOCK2(cs_main, pwalletMain->cs_wallet);
    CWalletTx wtx;
    CReserveKey key(pwalletMain);
    CAmount fee = 0;
    int changePos = -1;
    std::string error;
    if (!pwalletMain->CreateTransaction({{info.Script(), info.amount, false}}, wtx, key, fee, changePos, error)) {
        QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
        return;
    }
    if (QMessageBox::question(this, tr("Fund commitment"),
            tr("Pay exactly %1 to the plan's commitment?<br>Fee: %2").arg(BitcoinUnits::formatWithUnit(unit, info.amount),
                                                                      BitcoinUnits::formatWithUnit(unit, fee)),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    CValidationState state;
    if (!pwalletMain->CommitTransaction(wtx, key, g_connman.get(), state)) {
        QMessageBox::critical(this, windowTitle(), tr("Funding failed: %1").arg(QString::fromStdString(state.GetRejectReason())));
        return;
    }
    QTimer::singleShot(0, this, SLOT(refresh()));
}

void PSTBDialog::release()
{
    const int i = table->currentRow();
    if (!model || i < 0 || i >= (int)rows.size()) return;
    const Row r = rows[i];
    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    std::vector<std::string> receive;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        for (const dipwallet::Entry& e : dipwallet::ListEntries())
            if (e.purpose == "receive") receive.push_back(dipwallet::EncodeAddress(e.Root()));
    }

    // v3: the recipient and the fee are chosen now.
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Release plan %1").arg(ShortId(r.info.id)));
    QComboBox* dest = new QComboBox(&dlg);
    dest->setEditable(true);
    dest->addItem(tr("New policy B address"));
    for (const std::string& a : receive) dest->addItem(QString::fromStdString(a));
    dest->setFont(GUIUtil::fixedPitchFont());
    BitcoinAmountField* fee = new BitcoinAmountField(&dlg);
    fee->setDisplayUnit(unit);
    // Legacy inputs, one payment and the commitment input with a stateless witness.
    const size_t n = r.info.inputs.size();
    const unsigned int size = 10 + 148 * n + 45 + 41 + 1550;
    fee->setValue(CWallet::GetMinimumFee(CMutableTransaction(), size, nTxConfirmTarget, mempool));
    QLabel* receives = new QLabel(&dlg);
    auto update = [&]() {
        receives->setText(BitcoinUnits::formatWithUnit(unit, r.info.inputTotal + r.info.amount - fee->value()));
    };
    update();
    QObject::connect(fee, &BitcoinAmountField::valueChanged, update);
    QFormLayout* form = new QFormLayout();
    form->addRow(tr("Legacy coins:"), new QLabel(BitcoinUnits::formatWithUnit(unit, r.info.inputTotal), &dlg));
    form->addRow(tr("Commitment:"), new QLabel(BitcoinUnits::formatWithUnit(unit, r.info.amount), &dlg));
    form->addRow(tr("Send to:"), dest);
    form->addRow(tr("Fee:"), fee);
    form->addRow(tr("Amount received:"), receives);
    QLabel* note = new QLabel(tr("The legacy keys and the migration key sign now. If it does not confirm, you can release "
                                 "again with a higher fee. Each release uses one more signature."), &dlg);
    note->setWordWrap(true);
    QDialogButtonBox* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    box->button(QDialogButtonBox::Ok)->setText(tr("&Sign and send"));
    connect(box, SIGNAL(accepted()), &dlg, SLOT(accept()));
    connect(box, SIGNAL(rejected()), &dlg, SLOT(reject()));
    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    layout->addLayout(form);
    layout->addWidget(note);
    layout->addWidget(box);
    dlg.resize(760, 300);
    if (dlg.exec() != QDialog::Accepted) return;
    const CAmount received = r.info.inputTotal + r.info.amount - fee->value();
    if (received <= 0) {
        QMessageBox::critical(this, windowTitle(), tr("The fee must leave a positive amount."));
        return;
    }
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    try {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        CScript to;
        const std::string text = dest->currentText().toStdString();
        if (dest->currentIndex() == 0 && dest->currentText() == dest->itemText(0)) {
            dipwallet::Entry e;
            std::string error;
            if (!dipwallet::NewEntry("B", "receive", false, e, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
            const uint256 root = e.Root();
            to = CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
        } else if (!dipwallet::DecodeAddress(text, to)) {
            CBitcoinAddress address(text);
            if (!address.IsValid()) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            to = GetScriptForDestination(address.Get());
        }
        bool ready = false;
        CAmount planFee = 0;
        const CMutableTransaction tx = dipwallet::ReleasePSTB(r.info.id, r.funding, {{to, received}}, planFee, ready);
        std::string error;
        if (!ready) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The sweep is not valid yet; ready at block %d", r.releaseAt));
        if (!dipwallet::CommitSend(tx, error)) throw JSONRPCError(RPC_MISC_ERROR, error);
        QMessageBox::information(this, windowTitle(), tr("Released. Transaction id:<br>%1").arg(QString::fromStdString(tx.GetHash().GetHex())));
    } catch (const UniValue& e) {
        QMessageBox::critical(this, windowTitle(), ErrorText(e));
    }
    refresh();
}

void PSTBDialog::refund()
{
    const int i = table->currentRow();
    if (!model || i < 0 || i >= (int)rows.size()) return;
    const Row r = rows[i];
    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Refund commitment"));
    BitcoinAmountField* fee = new BitcoinAmountField(&dlg);
    fee->setDisplayUnit(unit);
    fee->setValue(COIN / 100);
    QFormLayout* form = new QFormLayout();
    form->addRow(tr("Commitment:"), new QLabel(BitcoinUnits::formatWithUnit(unit, r.info.amount), &dlg));
    form->addRow(tr("Fee:"), fee);
    QLabel* note = new QLabel(tr("The commitment minus the fee returns to this wallet's refund key."), &dlg);
    note->setWordWrap(true);
    QDialogButtonBox* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    box->button(QDialogButtonBox::Ok)->setText(tr("&Refund"));
    connect(box, SIGNAL(accepted()), &dlg, SLOT(accept()));
    connect(box, SIGNAL(rejected()), &dlg, SLOT(reject()));
    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    layout->addLayout(form);
    layout->addWidget(note);
    layout->addWidget(box);
    if (dlg.exec() != QDialog::Accepted) return;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    try {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        bool ready = false;
        const CMutableTransaction tx = dipwallet::RefundPSTB(r.info.id, r.funding, fee->value(), ready);
        std::string error;
        if (!ready) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The refund is not valid yet; ready at block %d", r.refundAt));
        if (!dipwallet::CommitSend(tx, error)) throw JSONRPCError(RPC_MISC_ERROR, error);
        QMessageBox::information(this, windowTitle(), tr("Refunded. Transaction id:<br>%1").arg(QString::fromStdString(tx.GetHash().GetHex())));
    } catch (const UniValue& e) {
        QMessageBox::critical(this, windowTitle(), ErrorText(e));
    }
    refresh();
}
