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
#include <QTextEdit>
#include <QTimer>
#include <QVBoxLayout>

namespace {
// One row of the plans table, computed from heights only: probing with a
// signature would use stateful positions.
struct Row {
    dipwallet::PSTBPlanInfo info;
    bool funded = false;
    COutPoint funding;
    CAmount fundingValue = 0;
    int fundingHeight = 0;
    bool fundingSent = false; // a refund waits in the mempool
    dipwallet::PSTBState state = dipwallet::PSTBState::OPEN;
    int statefulLeft = -1;    // stateful positions left, -1 if stateless
    int releaseAt = 0; // first block in which the release is valid
    int refundAt = 0;  // first block in which the refund is valid
    COutPoint refund;  // the refund output of a refunded plan
    CAmount refundValue = 0;
    bool Open() const { return state == dipwallet::PSTBState::OPEN && !fundingSent; }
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

QString Blocks(int n)
{
    return n == 1 ? QObject::tr("1 block") : QObject::tr("%1 blocks").arg(n);
}

QString Outpoint(const COutPoint& p)
{
    return QString::fromStdString(p.hash.GetHex() + ":" + std::to_string(p.n));
}
} // namespace

PSTBDialog::PSTBDialog(WalletModel* _model, QWidget* parent) : QDialog(parent), model(_model)
{
    setWindowTitle(tr("Migrate legacy coins (PSTB)"));
    phase = new QLabel(this);
    phase->setWordWrap(true);

    table = new QTableWidget(0, COLUMNS, this);
    table->setHorizontalHeaderLabels(QStringList() << tr("Plan") << tr("Legacy coins")
                                                   << tr("Commitment") << tr("Status"));
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->verticalHeader()->hide();
    table->horizontalHeader()->setStretchLastSection(true);
    table->setWordWrap(false);
    table->setColumnWidth(PLAN, 120);
    table->setColumnWidth(INPUTS, 210);
    table->setColumnWidth(COMMITMENT, 130);

    details = new QTextEdit(this);
    details->setReadOnly(true);
    details->setLineWrapMode(QTextEdit::NoWrap);
    details->setPlaceholderText(tr("Select a plan to see its details."));
    details->setFixedHeight(details->fontMetrics().lineSpacing() * 10 + 12); // room for every line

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

    QLabel* help = new QLabel(tr("1. New plan signs your legacy coins over to a new migration key. "
                                 "2. Fund the commitment with its amount, best from post-quantum coins. "
                                 "3. Release once the plan is ready: the coins move to the migration key in this wallet. "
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
    layout->addWidget(details);
    layout->addWidget(help);
    layout->addLayout(buttons);
    resize(1100, 540);

    // Refresh at once when a block arrives, else every 5 seconds.
    timer = new QTimer(this);
    connect(timer, SIGNAL(timeout()), this, SLOT(pollTip()));
    timer->start(1000);
    refresh();
}

void PSTBDialog::pollTip()
{
    int height;
    {
        LOCK(cs_main);
        height = chainActive.Height();
    }
    if (height != shownHeight || ++ticks >= 5) refresh();
}

void PSTBDialog::refresh()
{
    const int unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    int next;
    PSTBPhase now;
    const int hc = PSTBCommitHeight(), hs = PSTBHeight(), n = DipDelay(), nr = RefundDelay();
    ticks = 0;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        shownHeight = chainActive.Height();
        next = Next();
        now = PSTBPhaseAt(next);
        rows.clear();
        for (const dipwallet::PSTBPlanInfo& info : dipwallet::ListPSTBPlans()) {
            Row r;
            r.info = info;
            r.state = dipwallet::GetPSTBState(info);
            if (r.state == dipwallet::PSTBState::REFUNDED) dipwallet::FindPSTBRefund(info, r.refund, r.refundValue);
            dipwallet::Entry migration;
            if (info.stateful && dipwallet::LoadEntry(info.migrationRoot, migration))
                r.statefulLeft = migration.nextCounter >= 9 ? 0 : 9 - (int)migration.nextCounter;
            r.funded = dipwallet::FindPSTBFunding(info, r.funding, r.fundingHeight);
            if (r.funded) {
                auto it = pwalletMain->mapWallet.find(r.funding.hash);
                if (it != pwalletMain->mapWallet.end() && r.funding.n < it->second.tx->vout.size())
                    r.fundingValue = it->second.tx->vout[r.funding.n].nValue;
                r.fundingSent = dipwallet::SpentInMempool(r.funding);
            }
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
        phase->setText(tr("PSTB is not active yet. Plans can be made from block %1 (%2 from now).").arg(hc).arg(Blocks(hc - next)));
    else if (now == PSTBPhase::PREPARING)
        phase->setText(tr("Prepare and fund your plans before block %1 (%2 left). Legacy coins without a plan "
                          "cannot be spent after it.").arg(hs).arg(Blocks(hs - next)));
    else
        phase->setText(tr("PSTB is mandatory since block %1. Legacy coins move only through a released plan. "
                          "New plans still work: pay their commitment from post-quantum coins or let someone "
                          "else pay it. The sweep waits %2 after the funding.").arg(hs).arg(Blocks(n)));
    newButton->setEnabled(now != PSTBPhase::INACTIVE);

    const QString selected = table->currentRow() >= 0 && table->item(table->currentRow(), PLAN)
                                 ? table->item(table->currentRow(), PLAN)->data(Qt::UserRole).toString() : QString();
    table->blockSignals(true); // the rebuild must not clear the details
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
        table->setItem(i, COMMITMENT, new QTableWidgetItem(BitcoinUnits::formatWithUnit(unit, r.info.amount)));
        QString status;
        if (r.state == dipwallet::PSTBState::RELEASED)
            status = tr("Done: the legacy coins have moved");
        else if (r.state == dipwallet::PSTBState::CANCELLED)
            status = tr("Cancelled: a legacy coin was spent by another transaction");
        else if (r.state == dipwallet::PSTBState::REFUNDED)
            status = tr("Refunded: the commitment went back to the migration key");
        else if (r.state == dipwallet::PSTBState::PENDING)
            status = tr("Sent, waiting for confirmation");
        else if (r.fundingSent)
            status = tr("Refund sent, waiting for confirmation");
        else if (!r.funded)
            status = tr("Waiting for funding");
        else if (r.fundingHeight == 0)
            status = tr("Funding unconfirmed");
        else if (next >= r.releaseAt)
            status = tr("Ready to release");
        else
            status = tr("Funded, release from block %1 (%2)").arg(r.releaseAt).arg(Blocks(r.releaseAt - next));
        const bool refundable = r.state == dipwallet::PSTBState::OPEN || r.state == dipwallet::PSTBState::CANCELLED;
        if (refundable && !r.fundingSent && r.funded && r.fundingHeight > 0)
            status += next >= r.refundAt ? tr("; refund available")
                                         : tr("; refund from block %1 (%2)").arg(r.refundAt).arg(Blocks(r.refundAt - next));
        QTableWidgetItem* statusItem = new QTableWidgetItem(status);
        statusItem->setToolTip(status);
        table->setItem(i, STATUS, statusItem);
        if (id->data(Qt::UserRole).toString() == selected) table->selectRow(i);
    }
    table->blockSignals(false);
    updateButtons();
}

void PSTBDialog::updateButtons()
{
    const int i = table->currentRow();
    const bool have = i >= 0 && i < (int)rows.size();
    const int next = chainActive.Height() + 1;
    const Row* r = have ? &rows[i] : nullptr;
    copyButton->setEnabled(have);
    // Nothing can be signed again while a release or refund waits for confirmation.
    fundButton->setEnabled(have && r->Open() && !r->funded);
    releaseButton->setEnabled(have && r->Open() && r->funded && r->fundingHeight > 0 && next >= r->releaseAt);
    refundButton->setEnabled(have && r->state != dipwallet::PSTBState::PENDING && !r->fundingSent &&
                             r->funded && r->fundingHeight > 0 && next >= r->refundAt);
    showDetails(have ? i : -1);
}

void PSTBDialog::showDetails(int i)
{
    if (i < 0 || i >= (int)rows.size()) {
        details->clear();
        details->setProperty("source", QString());
        return;
    }
    const Row* r = &rows[i];
    const int unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    const uint256& key = r->info.migrationRoot;
    QString html;
    auto line = [&html](const QString& name, const QString& value) {
        html += QString("<tr><td style=\"padding-right: 10px\">%1</td><td>%2</td></tr>")
                    .arg(GUIUtil::HtmlEscape(name), GUIUtil::HtmlEscape(value));
    };
    line(tr("Plan id:"), QString::fromStdString(HexStr(r->info.id.begin(), r->info.id.end())));
    line(tr("Commitment address:"), tr("%1 (pay %2)").arg(QString::fromStdString(dipwallet::EncodeAddress(r->info.root)),
                                                         BitcoinUnits::formatWithUnit(unit, r->info.amount)));
    line(tr("Migration key:"), QString::fromStdString(HexStr(key.begin(), key.end())));
    line(tr("Migration address:"), QString::fromStdString(dipwallet::EncodeAddress(key)));
    line(tr("Release signature:"), r->statefulLeft >= 0 ? tr("stateful, %1 of 9 left").arg(r->statefulLeft) : tr("stateless"));
    QStringList coins;
    for (const COutPoint& p : r->info.inputs) coins << Outpoint(p);
    line(tr("Legacy coins:"), coins.join(", "));
    if (!r->funded)
        line(tr("Funding:"), r->state == dipwallet::PSTBState::RELEASED ? tr("spent by the sweep")
                             : r->state == dipwallet::PSTBState::REFUNDED ? tr("spent by the refund")
                             : tr("not funded"));
    if (r->state == dipwallet::PSTBState::REFUNDED)
        line(tr("Refund:"), tr("%1, %2 to the migration key; the legacy coins are free for a new plan")
                                .arg(Outpoint(r->refund), BitcoinUnits::formatWithUnit(unit, r->refundValue)));
    else if (r->fundingHeight == 0)
        line(tr("Funding:"), tr("%1, %2, unconfirmed").arg(Outpoint(r->funding), BitcoinUnits::formatWithUnit(unit, r->fundingValue)));
    else
        line(tr("Funding:"), tr("%1, %2, block %3").arg(Outpoint(r->funding), BitcoinUnits::formatWithUnit(unit, r->fundingValue)).arg(r->fundingHeight));
    html = "<table cellspacing=\"0\" cellpadding=\"1\">" + html + "</table>";
    // Keep a text selection across the periodic refresh.
    if (details->property("source").toString() != html) {
        details->setHtml(html);
        details->setProperty("source", html);
    }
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
    form->addRow(tr("Commitment (sweep fee):"), commitment);
    form->addRow(QString(), stateful);
    QLabel* note = new QLabel(tr("The legacy keys sign now: the sweep moves these coins to a new migration key in "
                                 "this wallet. The commitment is paid separately and becomes the fee of the sweep."), &dlg);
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
    QString done; // shown after the locks are released
    // After an error the dialog opens again with the same values.
    while (done.isEmpty()) {
        if (dlg.exec() != QDialog::Accepted) return;
        std::vector<COutPoint> inputs;
        for (const Coin& c : selected()) inputs.push_back(c.p);
        if (inputs.empty() || commitment->value() <= 0) {
            QMessageBox::critical(this, windowTitle(), tr("Select coins and a positive commitment."));
            continue;
        }
        WalletModel::UnlockContext ctx(model->requestUnlock());
        if (!ctx.isValid()) continue;
        QString error;
        try {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            const dipwallet::PSTBPlanInfo info = dipwallet::PreparePSTB(inputs, commitment->value(), stateful->isChecked());
            done = tr("Plan made. Fund the commitment with %1 (Fund commitment), then release when it is ready.<br><br>"
                      "<b>Back up wallet.dat now.</b> The plan cannot be recovered from the seed words.")
                       .arg(BitcoinUnits::formatWithUnit(unit, info.amount));
        } catch (const UniValue& e) {
            error = ErrorText(e);
        } catch (const std::exception& e) {
            error = QString::fromStdString(e.what());
        }
        if (!error.isEmpty()) QMessageBox::critical(this, windowTitle(), error);
    }
    refresh();
    QMessageBox::information(this, windowTitle(), done);
}

void PSTBDialog::fundCommitment()
{
    const int i = table->currentRow();
    if (!model || i < 0 || i >= (int)rows.size()) return;
    const dipwallet::PSTBPlanInfo info = rows[i].info;
    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    QString done; // shown after the locks are released
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        const std::vector<std::pair<CScript, CAmount> > pay{{info.Script(), info.amount}};
        CAmount fee = 0;
        std::string error;
        // Prefer post-quantum coins: spending a legacy coin shows its public key.
        CMutableTransaction pq;
        if (dipwallet::CreateSend(pay, pq, fee, error, false)) {
            if (QMessageBox::question(this, tr("Fund commitment"),
                    tr("Pay %1 to the plan's commitment from post-quantum coins?<br>Fee: %2")
                        .arg(BitcoinUnits::formatWithUnit(unit, info.amount), BitcoinUnits::formatWithUnit(unit, fee)),
                    QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
                return;
            if (!dipwallet::CreateSend(pay, pq, fee, error) || !dipwallet::CommitSend(pq, error)) {
                QMessageBox::critical(this, windowTitle(), tr("Funding failed: %1").arg(QString::fromStdString(error)));
                return;
            }
            done = QString::fromStdString(pq.GetHash().GetHex());
        } else {
            // No post-quantum coins: fall back to legacy coins, with a warning.
            // From H_S legacy coins cannot pay: say so before anything is signed.
            std::string refused;
            if (dipwallet::LegacySpendable(nullptr, refused) < info.amount && !refused.empty()) {
                QMessageBox::critical(this, windowTitle(),
                    tr("The wallet has no post-quantum coins for the commitment. %1<br><br>Get P2MR coins first, or "
                       "let someone else pay %2 to the commitment address (Copy commitment address).")
                        .arg(GUIUtil::HtmlEscape(QString::fromStdString(refused)), BitcoinUnits::formatWithUnit(unit, info.amount)));
                return;
            }
            CWalletTx wtx;
            CReserveKey key(pwalletMain);
            int changePos = -1;
            if (!pwalletMain->CreateTransaction({{info.Script(), info.amount, false}}, wtx, key, fee, changePos, error)) {
                QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
                return;
            }
            error = dipwallet::CheckLegacyTx(*wtx.tx);
            if (!error.empty()) {
                QMessageBox::critical(this, windowTitle(), QString::fromStdString(error));
                return;
            }
            if (QMessageBox::warning(this, tr("Fund commitment"),
                    tr("This wallet has no post-quantum coins for the commitment.<br><br>"
                       "Pay %1 from legacy coins? Fee: %2<br><br>"
                       "<b>This shows the public key of the legacy address that pays.</b> Other coins at that "
                       "address lose their protection. It is safer to pay from post-quantum coins or to let "
                       "someone else fund the commitment address.")
                        .arg(BitcoinUnits::formatWithUnit(unit, info.amount), BitcoinUnits::formatWithUnit(unit, fee)),
                    QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
                return;
            CValidationState state;
            if (!pwalletMain->CommitTransaction(wtx, key, g_connman.get(), state)) {
                QMessageBox::critical(this, windowTitle(), tr("Funding failed: %1").arg(QString::fromStdString(state.GetRejectReason())));
                return;
            }
            done = QString::fromStdString(wtx.GetHash().GetHex());
        }
    }
    refresh();
    int next;
    {
        LOCK(cs_main);
        next = Next();
    }
    QString when = next < PSTBHeight() ? tr("You can release it %1 after it confirms, and not before block %2.")
                                             .arg(Blocks(DipDelay())).arg(PSTBHeight())
                                       : tr("You can release it %1 after it confirms.").arg(Blocks(DipDelay()));
    QMessageBox::information(this, windowTitle(), tr("Commitment paid. Transaction id:<br>%1<br><br>%2").arg(done, when));
}

void PSTBDialog::release()
{
    const int i = table->currentRow();
    if (!model || i < 0 || i >= (int)rows.size()) return;
    const Row r = rows[i];
    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    // The sweep is fixed by the plan: all the coins go to the migration key
    // and the fee is the commitment.
    if (QMessageBox::question(this, windowTitle(),
            tr("Move %1 to the plan's migration key in this wallet?<br>Fee: %2 (the commitment).")
                .arg(BitcoinUnits::formatWithUnit(unit, r.info.inputTotal), BitcoinUnits::formatWithUnit(unit, r.info.amount)),
            QMessageBox::Yes | QMessageBox::Cancel) != QMessageBox::Yes) return;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    QString done; // shown after the locks are released
    try {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        if (Next() < r.releaseAt) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The sweep is not valid yet; ready at block %d", r.releaseAt));
        bool ready = false;
        CAmount planFee = 0;
        const CMutableTransaction tx = dipwallet::ReleasePSTB(r.info.id, r.funding, planFee, ready);
        std::string error;
        if (!ready) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The sweep is not valid yet; ready at block %d", r.releaseAt));
        if (!dipwallet::CommitSend(tx, error)) throw JSONRPCError(RPC_MISC_ERROR, error);
        done = tr("Released. Transaction id:<br>%1").arg(QString::fromStdString(tx.GetHash().GetHex()));
    } catch (const UniValue& e) {
        QMessageBox::critical(this, windowTitle(), ErrorText(e));
    }
    if (!done.isEmpty()) QMessageBox::information(this, windowTitle(), done);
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
    form->addRow(tr("Commitment:"), new QLabel(BitcoinUnits::formatWithUnit(unit, r.fundingValue), &dlg));
    form->addRow(tr("Fee:"), fee);
    QLabel* note = new QLabel(tr("The commitment minus the fee returns to the plan's migration key in this wallet."), &dlg);
    note->setWordWrap(true);
    QDialogButtonBox* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    box->button(QDialogButtonBox::Ok)->setText(tr("&Refund"));
    connect(box, SIGNAL(accepted()), &dlg, SLOT(accept()));
    connect(box, SIGNAL(rejected()), &dlg, SLOT(reject()));
    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    layout->addLayout(form);
    layout->addWidget(note);
    layout->addWidget(box);
    QString done; // shown after the locks are released
    // After an error the dialog opens again with the same fee.
    while (done.isEmpty()) {
        if (dlg.exec() != QDialog::Accepted) return;
        WalletModel::UnlockContext ctx(model->requestUnlock());
        if (!ctx.isValid()) continue;
        QString error;
        try {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            // Checks the node makes at broadcast, before the migration key signs.
            if (Next() < r.refundAt) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The refund is not valid yet; ready at block %d", r.refundAt));
            if (maxTxFee > 0 && fee->value() > maxTxFee)
                throw JSONRPCError(RPC_MISC_ERROR, "The fee is higher than the maximum fee (-maxtxfee)");
            if (fee->value() < r.fundingValue && r.fundingValue - fee->value() < nHardDustLimit)
                throw JSONRPCError(RPC_MISC_ERROR, "The refund is too small (dust)");
            bool ready = false;
            const CMutableTransaction tx = dipwallet::RefundPSTB(r.info.id, r.funding, fee->value(), ready);
            std::string commitError;
            if (!ready) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The refund is not valid yet; ready at block %d", r.refundAt));
            if (!dipwallet::CommitSend(tx, commitError)) throw JSONRPCError(RPC_MISC_ERROR, commitError);
            done = tr("Refund sent. Transaction id:<br>%1").arg(QString::fromStdString(tx.GetHash().GetHex()));
        } catch (const UniValue& e) {
            error = ErrorText(e);
        }
        if (!error.isEmpty()) QMessageBox::critical(this, windowTitle(), error);
    }
    refresh();
    QMessageBox::information(this, windowTitle(), done);
}
