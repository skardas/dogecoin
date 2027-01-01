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
#include "rpc/server.h"
#include "validation.h"
#include "wallet/coincontrol.h"
#include "wallet/dipwallet.h"
#include "wallet/lkms.h"
#include "wallet/lkmswallet.h"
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
#include <QInputDialog>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QStandardItemModel>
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
    std::vector<dipwallet::PSTBFunding> fundings; // every commitment output, oldest first
    bool Open() const { return state == dipwallet::PSTBState::OPEN && !fundingSent; }
    bool AnyRelease() const
    {
        for (const auto& f : fundings)
            if (f.canRelease) return true;
        return false;
    }
    bool AnyRefund() const
    {
        for (const auto& f : fundings)
            if (f.canRefund) return true;
        return false;
    }
    bool AnyPending() const
    {
        for (const auto& f : fundings)
            if (f.Pending()) return true;
        return false;
    }
};

std::vector<Row> rows;
// Legacy Key Migration Safety: the wallet report and the groups, from the
// last refresh.
UniValue migrationInfo;
std::vector<lkmswallet::GroupView> groupViews;

const lkmswallet::GroupView* GroupOf(const uint256& plan)
{
    for (const lkmswallet::GroupView& g : groupViews)
        for (const uint256& p : g.plans)
            if (p == plan) return &g;
    return nullptr;
}

UniValue CallRPC(const std::string& method, const UniValue& params)
{
    JSONRPCRequest req;
    req.strMethod = method;
    req.params = params;
    req.fHelp = false;
    return tableRPC.execute(req);
}

QString Warning()
{
    return QObject::tr("This migration does not cover all known coins controlled by the same legacy key. "
                       "Releasing it may expose the remaining coins.");
}

// Words for the wallet's status values.
QString Word(const std::string& v)
{
    if (v == "complete") return QObject::tr("complete");
    if (v == "incomplete") return QObject::tr("incomplete");
    if (v == "unknown") return QObject::tr("unknown");
    if (v == "known_exposed") return QObject::tr("exposed (the public key is on the chain)");
    if (v == "no_known_exposure") return QObject::tr("no known exposure in the history this wallet has");
    QString w = QString::fromStdString(v);
    return w.replace('_', ' ');
}

QString Reasons(const std::vector<std::string>& v)
{
    QStringList out;
    for (const std::string& r : v) out << Word(r);
    return out.join(", ");
}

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

QString FundingState(dipwallet::PSTBFundingState state)
{
    switch (state) {
    case dipwallet::PSTBFundingState::UNCONFIRMED: return QObject::tr("unconfirmed");
    case dipwallet::PSTBFundingState::WAITING: return QObject::tr("waiting for the release height");
    case dipwallet::PSTBFundingState::READY: return QObject::tr("ready to release");
    case dipwallet::PSTBFundingState::REFUND_WAITING: return QObject::tr("not needed any more, refund later");
    case dipwallet::PSTBFundingState::REFUNDABLE: return QObject::tr("not needed any more, refund available");
    case dipwallet::PSTBFundingState::UNUSABLE: return QObject::tr("paid too early, not a PSTB commitment");
    case dipwallet::PSTBFundingState::SWEEP_PENDING: return QObject::tr("sweep sent, waiting for confirmation");
    case dipwallet::PSTBFundingState::REFUND_PENDING: return QObject::tr("refund sent, waiting for confirmation");
    case dipwallet::PSTBFundingState::SWEPT: return QObject::tr("spent by the sweep");
    case dipwallet::PSTBFundingState::REFUNDED: return QObject::tr("refunded");
    default: return QObject::tr("spent by another transaction");
    }
}

// One line about a commitment output, for lists and details.
QString FundingText(const dipwallet::PSTBFunding& f, int unit)
{
    QString text = QObject::tr("%1, %2").arg(Outpoint(f.outpoint), BitcoinUnits::formatWithUnit(unit, f.amount));
    if (f.height > 0)
        text += QObject::tr(", block %1, release from block %2, refund from block %3").arg(f.height).arg(f.releaseAt).arg(f.refundAt);
    return text + QObject::tr(": %1").arg(FundingState(f.state));
}

// Let the user pick one commitment output when there is more than one.
// Returns false if the user cancelled.
bool PickFunding(QWidget* parent, const QString& title, const std::vector<dipwallet::PSTBFunding>& choices, int unit, COutPoint& out)
{
    if (choices.empty()) return false;
    if (choices.size() == 1) {
        out = choices[0].outpoint;
        return true;
    }
    QStringList items;
    for (const auto& f : choices) items << FundingText(f, unit);
    bool ok = false;
    const QString picked = QInputDialog::getItem(parent, title, QObject::tr("This plan has more than one commitment. Choose one:"),
                                                 items, 0, false, &ok);
    if (!ok) return false;
    out = choices[std::max(0, (int)items.indexOf(picked))].outpoint;
    return true;
}
} // namespace

PSTBDialog::PSTBDialog(WalletModel* _model, QWidget* parent) : QDialog(parent), model(_model)
{
    setWindowTitle(tr("Migrate legacy coins (PSTB)"));
    phase = new QLabel(this);
    phase->setWordWrap(true);
    warning = new QLabel(this);
    warning->setWordWrap(true);
    warning->setStyleSheet("QLabel { color: #b00000; font-weight: bold; }");
    // Keep the space, so that the table does not move when the warning comes and goes.
    warning->setMinimumHeight(warning->fontMetrics().lineSpacing() + 4);
    safety = new QTextEdit(this);
    safety->setReadOnly(true);
    safety->setLineWrapMode(QTextEdit::NoWrap);
    safety->setFixedHeight(safety->fontMetrics().lineSpacing() * 9 + 12);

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
    table->setColumnWidth(COMMITMENT, 200);

    details = new QTextEdit(this);
    details->setReadOnly(true);
    details->setLineWrapMode(QTextEdit::NoWrap);
    details->setPlaceholderText(tr("Select a plan to see its details."));
    details->setFixedHeight(details->fontMetrics().lineSpacing() * 17 + 12); // more lines scroll

    newButton = new QPushButton(tr("&New plan..."), this);
    fundButton = new QPushButton(tr("&Fund commitment"), this);
    copyButton = new QPushButton(tr("&Copy commitment address"), this);
    releaseButton = new QPushButton(tr("&Release"), this);
    refundButton = new QPushButton(tr("Re&fund..."), this);
    groupButton = new QPushButton(tr("Release &group"), this);
    groupButton->setToolTip(tr("Release every batch of the plan's group. Enabled only when the whole group is ready."));
    cancelGroupButton = new QPushButton(tr("Cancel group..."), this);
    QPushButton* close = new QPushButton(tr("Close"), this);
    connect(newButton, SIGNAL(clicked()), this, SLOT(newPlan()));
    connect(fundButton, SIGNAL(clicked()), this, SLOT(fundCommitment()));
    connect(copyButton, SIGNAL(clicked()), this, SLOT(copyAddress()));
    connect(releaseButton, SIGNAL(clicked()), this, SLOT(release()));
    connect(refundButton, SIGNAL(clicked()), this, SLOT(refund()));
    connect(groupButton, SIGNAL(clicked()), this, SLOT(releaseGroup()));
    connect(cancelGroupButton, SIGNAL(clicked()), this, SLOT(cancelGroup()));
    connect(close, SIGNAL(clicked()), this, SLOT(accept()));
    connect(table, SIGNAL(itemSelectionChanged()), this, SLOT(updateButtons()));

    QLabel* help = new QLabel(tr("1. New plan signs your legacy coins over to a migration key (a new one by default). "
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
    buttons->addWidget(groupButton);
    buttons->addWidget(cancelGroupButton);
    buttons->addStretch();
    buttons->addWidget(close);

    QVBoxLayout* layout = new QVBoxLayout(this);
    layout->addWidget(phase);
    layout->addWidget(warning);
    layout->addWidget(safety);
    layout->addWidget(table);
    layout->addWidget(details);
    layout->addWidget(help);
    layout->addLayout(buttons);
    resize(1250, 760);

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
                r.statefulLeft = dipwallet::StatefulRemaining(migration);
            r.fundings = dipwallet::ListPSTBFundings(info);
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
        groupViews = lkmswallet::ListGroups();
    }
    try {
        migrationInfo = CallRPC("getlegacymigrationinfo", UniValue(UniValue::VARR));
    } catch (const UniValue& e) {
        migrationInfo = UniValue(UniValue::VOBJ);
        migrationInfo.pushKV("error", ErrorText(e).toStdString());
    }
    showSafety();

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
        int open = 0;
        for (const auto& f : r.fundings) open += f.Unspent() ? 1 : 0;
        table->setItem(i, COMMITMENT, new QTableWidgetItem(open > 1 ? tr("%1 (%2 paid)").arg(BitcoinUnits::formatWithUnit(unit, r.info.amount)).arg(open)
                                                                     : BitcoinUnits::formatWithUnit(unit, r.info.amount)));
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
        else if (r.AnyRelease())
            status = tr("Ready to release");
        else
            status = tr("Funded, release from block %1 (%2)").arg(r.releaseAt).arg(Blocks(r.releaseAt - next));
        // Unused commitments can be refunded, also after the plan's sweep.
        if (r.AnyRefund())
            status += tr("; refund available");
        else if (r.state != dipwallet::PSTBState::PENDING && !r.fundingSent && r.funded && r.fundingHeight > 0)
            status += tr("; refund from block %1 (%2)").arg(r.refundAt).arg(Blocks(r.refundAt - next));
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
    // A plan can be funded again, for example with a larger commitment.
    fundButton->setEnabled(have && r->Open());
    (void)next;
    releaseButton->setEnabled(have && r->Open() && !r->AnyPending() && r->AnyRelease());
    refundButton->setEnabled(have && r->state != dipwallet::PSTBState::PENDING && !r->AnyPending() && r->AnyRefund());
    // Group release stays off until the whole group is ready (no blocking reason).
    const lkmswallet::GroupView* g = have ? GroupOf(r->info.id) : nullptr;
    groupButton->setEnabled(g && !g->cancelled && g->report.summary.releaseReady);
    cancelGroupButton->setEnabled(g && !g->cancelled && g->report.summary.groupStatus != "completed");
    showDetails(have ? i : -1);
}

void PSTBDialog::showDetails(int i)
{
    if (i < 0 || i >= (int)rows.size()) {
        details->clear();
        details->setProperty("source", QString());
        // Without a selection: warn if any legacy key of the wallet is not fully covered.
        const UniValue& summary = find_value(migrationInfo, "summary");
        const bool anyPlan = !rows.empty();
        if (anyPlan && summary.isObject() && find_value(summary, "coverage_status").get_str() != "complete") {
            warning->setText(Warning() + " " + tr("Select a plan to see which coins."));
        } else {
            warning->clear();
        }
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
    line(tr("Release signature:"), r->statefulLeft >= 0 ? tr("stateful, %1 of 9 left (shared by all plans of this key)").arg(r->statefulLeft)
                                                        : tr("stateless"));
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
    // Without an open funding (released, refunded, not funded) the line above
    // says so; the commitments below show the one the sweep or refund used.
    else if (r->funded && r->fundingHeight == 0)
        line(tr("Funding:"), tr("%1, %2, unconfirmed").arg(Outpoint(r->funding), BitcoinUnits::formatWithUnit(unit, r->fundingValue)));
    else if (r->funded)
        line(tr("Funding:"), tr("%1, %2, block %3").arg(Outpoint(r->funding), BitcoinUnits::formatWithUnit(unit, r->fundingValue)).arg(r->fundingHeight));
    for (size_t k = 0; k < r->fundings.size(); ++k)
        line(tr("Commitment %1:").arg(k + 1), FundingText(r->fundings[k], unit));
    // Legacy Key Migration Safety: every known coin of the plan's keys.
    bool incomplete = false;
    if (r->state == dipwallet::PSTBState::OPEN || r->state == dipwallet::PSTBState::PENDING) {
        lkmswallet::CoverageView cv;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            cv = lkmswallet::InspectCoins(r->info.inputs, {r->info.id});
        }
        const lkms::Summary& s = cv.report.summary;
        QStringList addresses;
        for (const std::string& a : cv.addresses) addresses << QString::fromStdString(a);
        line(tr("Legacy keys:"), tr("%1 (%2)").arg(s.legacyKeyCount).arg(addresses.join(", ")));
        line(tr("Coins of these keys:"), tr("%1, %2").arg(s.totalUtxos).arg(BitcoinUnits::formatWithUnit(unit, cv.totalAmount)));
        line(tr("Covered:"), tr("%1 coins, %2 (%3%); uncovered: %4 coins")
                                 .arg(s.coveredUtxos).arg(BitcoinUnits::formatWithUnit(unit, cv.coveredAmount))
                                 .arg(s.coveragePercent).arg(s.uncoveredUtxos));
        line(tr("Completeness:"), Word(cv.report.coverage));
        line(tr("Exposure:"), Word(cv.report.exposure));
        for (const lkms::KeyReport& k : cv.report.keys)
            for (const lkms::Uncovered& u : k.uncovered)
                line(tr("Uncovered coin:"), tr("%1, %2: %3").arg(QString::fromStdString(lkms::OutpointText(u.outpoint)),
                                                                 BitcoinUnits::formatWithUnit(unit, u.amount), Word(u.reason)));
        incomplete = cv.report.coverage != "complete";
        if (const lkmswallet::GroupView* g = GroupOf(r->info.id)) {
            const lkms::Summary& gs = g->report.summary;
            line(tr("Group:"), tr("%1: %2").arg(QString::fromStdString(g->id.substr(0, 16)) + "...", Word(gs.groupStatus)));
            line(tr("Batches:"), tr("%1 in all, %2 funded, %3 mature, %4 ready")
                                     .arg(gs.totalBatches).arg(gs.fundedBatches).arg(gs.matureBatches).arg(gs.readyBatches));
            QStringList left;
            for (int b : g->blocksLeft) left << (b < 0 ? tr("no funding") : b == 0 ? tr("ready") : Blocks(b));
            line(tr("Blocks left:"), left.join(", "));
            line(tr("Estimated fee:"), BitcoinUnits::formatWithUnit(unit, g->estFee));
            line(tr("Group ready:"), gs.releaseReady ? tr("yes") : tr("no: %1").arg(Reasons(gs.blockingReasons)));
        } else {
            line(tr("Group:"), tr("none (a single plan)"));
        }
    }
    if (incomplete) {
        warning->setText(Warning());
    } else {
        warning->clear();
    }
    html = "<table cellspacing=\"0\" cellpadding=\"1\">" + html + "</table>";
    // Keep a text selection across the periodic refresh.
    if (details->property("source").toString() != html) {
        details->setHtml(html);
        details->setProperty("source", html);
    }
}

void PSTBDialog::showSafety()
{
    const int unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    QString html;
    auto line = [&html](const QString& name, const QString& value) {
        html += QString("<tr><td style=\"padding-right: 10px\">%1</td><td>%2</td></tr>")
                    .arg(GUIUtil::HtmlEscape(name), GUIUtil::HtmlEscape(value));
    };
    if (find_value(migrationInfo, "error").isStr()) {
        line(tr("Migration safety:"), QString::fromStdString(find_value(migrationInfo, "error").get_str()));
    } else if (migrationInfo.isObject()) {
        const UniValue& s = find_value(migrationInfo, "summary");
        const UniValue& keys = find_value(migrationInfo, "keys");
        CAmount total = 0;
        QStringList addresses;
        for (size_t k = 0; k < keys.size(); ++k) {
            total += AmountFromValue(find_value(keys[k], "total_amount"));
            const UniValue& a = find_value(keys[k], "addresses");
            for (size_t j = 0; j < a.size(); ++j) addresses << QString::fromStdString(a[j].get_str());
        }
        line(tr("Legacy keys:"), tr("%1 keys, %2 addresses").arg(find_value(s, "legacy_key_count").get_int()).arg(addresses.size()));
        line(tr("Legacy coins:"), tr("%1, %2").arg(find_value(s, "total_utxos").get_int()).arg(BitcoinUnits::formatWithUnit(unit, total)));
        line(tr("Covered by a migration:"), tr("%1 coins (%2%); uncovered: %3 coins")
                                                .arg(find_value(s, "covered_utxos").get_int())
                                                .arg(find_value(s, "coverage_percent").get_int())
                                                .arg(find_value(s, "uncovered_utxos").get_int()));
        line(tr("Completeness:"), Word(find_value(s, "coverage_status").get_str()) +
                                      (find_value(migrationInfo, "synced").isTrue() ? QString() : tr(" (the wallet is not synced)")) +
                                      (find_value(migrationInfo, "scan_complete").isTrue() ? QString() : tr(" (an import was not rescanned)")));
        line(tr("Exposure:"), Word(find_value(s, "exposure_status").get_str()));
        line(tr("Batches:"), tr("%1 in all, %2 funded, %3 mature, %4 ready")
                                 .arg(find_value(s, "total_batches").get_int()).arg(find_value(s, "funded_batches").get_int())
                                 .arg(find_value(s, "mature_batches").get_int()).arg(find_value(s, "ready_batches").get_int()));
    }
    for (const lkmswallet::GroupView& g : groupViews) {
        if (g.cancelled) continue;
        const lkms::Summary& gs = g.report.summary;
        line(tr("Group %1:").arg(QString::fromStdString(g.id.substr(0, 12)) + "..."),
             tr("%1; %2 batches, %3, coverage %4; %5")
                 .arg(Word(gs.groupStatus)).arg(gs.totalBatches).arg(BitcoinUnits::formatWithUnit(unit, g.totalAmount))
                 .arg(Word(g.report.coverage))
                 .arg(gs.releaseReady ? tr("ready to release") : tr("waiting: %1").arg(Reasons(gs.blockingReasons))));
    }
    html = "<b>" + GUIUtil::HtmlEscape(tr("Migration safety (wallet policy only)")) + "</b><table cellspacing=\"0\" cellpadding=\"1\">" + html + "</table>";
    if (safety->property("source").toString() != html) {
        safety->setHtml(html);
        safety->setProperty("source", html);
    }
}

void PSTBDialog::releaseGroup()
{
    const int i = table->currentRow();
    if (!model || i < 0 || i >= (int)rows.size()) return;
    const lkmswallet::GroupView* g = GroupOf(rows[i].info.id);
    if (!g || !g->report.summary.releaseReady) return;
    const std::string id = g->id;
    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : BitcoinUnits::BTC;
    if (QMessageBox::question(this, windowTitle(),
            tr("Release all %1 batches of this group now?<br>They move %2 to the migration key. Estimated fee: %3.<br><br>"
               "Each sweep shows the public keys of its legacy coins.")
                .arg(g->report.summary.totalBatches).arg(BitcoinUnits::formatWithUnit(unit, g->totalAmount), BitcoinUnits::formatWithUnit(unit, g->estFee)),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    QString done;
    try {
        UniValue params(UniValue::VARR);
        params.push_back(id);
        const UniValue out = CallRPC("releasepstbgroup", params);
        const UniValue& released = find_value(out, "released");
        const UniValue& failed = find_value(out, "failed");
        done = tr("Released %1 batches.").arg(released.size());
        if (failed.size()) done += tr(" %1 failed; see getpstbgroup.").arg(failed.size());
    } catch (const UniValue& e) {
        QMessageBox::critical(this, windowTitle(), ErrorText(e));
    }
    refresh();
    if (!done.isEmpty()) QMessageBox::information(this, windowTitle(), done);
}

void PSTBDialog::cancelGroup()
{
    const int i = table->currentRow();
    if (!model || i < 0 || i >= (int)rows.size()) return;
    const lkmswallet::GroupView* g = GroupOf(rows[i].info.id);
    if (!g || g->cancelled) return;
    const std::string id = g->id;
    if (QMessageBox::warning(this, windowTitle(),
            tr("Cancel this group?<br><br>Its coins leave the migration lock and can be spent normally again. "
               "A normal spend shows the public key of the legacy address. Commitments already paid can be "
               "refunded later. Unsent sweeps are not sent."),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    try {
        UniValue params(UniValue::VARR);
        params.push_back(id);
        CallRPC("cancelpstbgroup", params);
    } catch (const UniValue& e) {
        QMessageBox::critical(this, windowTitle(), ErrorText(e));
    }
    refresh();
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
    // Policy B keys of this wallet that a plan can use again.
    struct Key { uint256 root; QString label; bool stateful; int left; };
    std::vector<Key> keys;
    {
        LOCK(pwalletMain->cs_wallet);
        for (const dipwallet::Entry& e : dipwallet::ListEntries()) {
            if (e.policy != "B" || e.clauses.size() != 1) continue;
            Key k{e.Root(), QString(), e.UsesStateful(), dipwallet::StatefulRemaining(e)};
            const QString address = QString::fromStdString(dipwallet::EncodeAddress(k.root));
            const QString kind = e.purpose == "pstb-migration" ? tr("migration key") : e.purpose == "receive" ? tr("receiving address") : tr("change");
            k.label = k.stateful ? tr("%1 (%2, stateful, %3 of 9 left)").arg(address, kind).arg(k.left)
                                 : tr("%1 (%2, stateless)").arg(address, kind);
            keys.push_back(k);
        }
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
    QComboBox* key = new QComboBox(&dlg);
    key->addItem(tr("New migration key (best for privacy)"));
    for (const Key& k : keys) key->addItem(k.label);
    if (QStandardItemModel* items = qobject_cast<QStandardItemModel*>(key->model()))
        for (size_t i = 0; i < keys.size(); ++i)
            if (keys[i].stateful && keys[i].left <= 0) items->item(i + 1)->setEnabled(false); // no stateful signatures left
    QLabel* keyNote = new QLabel(&dlg);
    keyNote->setWordWrap(true);
    auto keyChanged = [&](int index) {
        if (index <= 0) {
            stateful->setEnabled(true);
            keyNote->setText(tr("A new key is not linked to your other plans."));
            return;
        }
        // A used key keeps its own setting.
        stateful->setChecked(keys[index - 1].stateful);
        stateful->setEnabled(false);
        keyNote->setText(tr("Using a key again links the plans on the chain. Each sweep still needs its own signature. "
                            "A stateful key shares its signatures between all its plans and payments."));
    };
    keyChanged(0);
    QObject::connect(key, static_cast<void (QComboBox::*)(int)>(&QComboBox::currentIndexChanged), keyChanged);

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
    form->addRow(tr("Migration key:"), key);
    form->addRow(QString(), keyNote);
    form->addRow(QString(), stateful);
    QLabel* note = new QLabel(tr("The legacy keys sign now: the sweep moves these coins to the migration key in "
                                 "this wallet. The commitment is paid separately and becomes the fee of the sweep. "
                                 "Other coins of the same legacy keys are added to the plan, so that the sweep does "
                                 "not expose them."), &dlg);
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
    bool allowIncomplete = false; // set only after the user confirms the warning
    // After an error the dialog opens again with the same values.
    while (done.isEmpty()) {
        if (!allowIncomplete && dlg.exec() != QDialog::Accepted) return;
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
            dipwallet::PSTBPrepareOptions options;
            const int k = key->currentIndex();
            if (k > 0) {
                options.reuse = true;
                options.migrationRoot = keys[k - 1].root;
            } else {
                options.stateful = stateful->isChecked() ? 1 : 0;
            }
            options.allowIncomplete = allowIncomplete;
            const dipwallet::PSTBPlanInfo info = dipwallet::PreparePSTB(inputs, commitment->value(), options);
            done = tr("Plan made. Fund the commitment with %1 (Fund commitment), then release when it is ready.<br><br>"
                      "<b>Back up wallet.dat now.</b> The plan cannot be recovered from the seed words.")
                       .arg(BitcoinUnits::formatWithUnit(unit, info.amount));
        } catch (const UniValue& e) {
            error = ErrorText(e);
        } catch (const std::exception& e) {
            error = QString::fromStdString(e.what());
        }
        if (error.isEmpty()) break;
        if (!allowIncomplete && error.contains(QString::fromStdString(lkmswallet::INCOMPLETE_WARNING))) {
            QMessageBox box(QMessageBox::Warning, windowTitle(),
                            tr("%1<br><br>Make a plan with only the selected coins anyway?").arg(GUIUtil::HtmlEscape(error)),
                            QMessageBox::Cancel, this);
            QPushButton* anyway = box.addButton(tr("Make plan anyway"), QMessageBox::DestructiveRole);
            box.setDefaultButton(QMessageBox::Cancel);
            box.exec();
            allowIncomplete = box.clickedButton() == anyway;
            continue;
        }
        QMessageBox::critical(this, windowTitle(), error);
        allowIncomplete = false;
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
    if (rows[i].funded &&
        QMessageBox::question(this, tr("Fund commitment"),
            tr("This plan already has a commitment. Pay one more?<br><br>Each commitment has its own wait and its own "
               "refund. Only one of them can be used by the sweep; refund the others later."),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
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
    std::vector<dipwallet::PSTBFunding> ready;
    for (const auto& f : r.fundings)
        if (f.canRelease) ready.push_back(f);
    COutPoint funding;
    if (!PickFunding(this, tr("Release"), ready, unit, funding)) return;
    int releaseAt = 0;
    CAmount value = 0;
    for (const auto& f : ready)
        if (f.outpoint == funding) {
            releaseAt = f.releaseAt;
            value = f.amount;
        }
    // Legacy Key Migration Safety, before anything else: an incomplete
    // migration needs an explicit confirmation.
    bool allowIncomplete = false;
    {
        QString why;
        try {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            lkmswallet::CheckReleaseSafety(r.info, value + r.info.inputTotal - r.info.outputValue, false, true, nullptr);
        } catch (const UniValue& e) {
            why = ErrorText(e);
        }
        if (!why.isEmpty()) {
            if (!why.contains(QString::fromStdString(lkmswallet::INCOMPLETE_WARNING))) {
                QMessageBox::critical(this, windowTitle(), why);
                return;
            }
            QMessageBox box(QMessageBox::Warning, windowTitle(),
                            tr("%1<br><br>Release anyway? The other coins of these keys stay behind, and their "
                               "public key will be on the chain.").arg(GUIUtil::HtmlEscape(why)),
                            QMessageBox::Cancel, this);
            QPushButton* anyway = box.addButton(tr("Release anyway"), QMessageBox::DestructiveRole);
            box.setDefaultButton(QMessageBox::Cancel);
            box.exec();
            if (box.clickedButton() != anyway) return;
            allowIncomplete = true;
        }
    }
    // The sweep is fixed by the plan: the coins go to the migration key and
    // the fee is the commitment (plus any part of the coins the plan leaves out).
    if (QMessageBox::question(this, windowTitle(),
            tr("Move %1 to the plan's migration key in this wallet?<br>Fee: %2.")
                .arg(BitcoinUnits::formatWithUnit(unit, r.info.outputValue), BitcoinUnits::formatWithUnit(unit, value + r.info.inputTotal - r.info.outputValue)),
            QMessageBox::Yes | QMessageBox::Cancel) != QMessageBox::Yes) return;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) return;
    QString done; // shown after the locks are released
    {
        QString error;
        try {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            if (Next() < releaseAt) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The sweep is not valid yet; ready at block %d", releaseAt));
            bool valid = false;
            CAmount planFee = 0;
            const CMutableTransaction tx = dipwallet::ReleasePSTB(r.info.id, funding, planFee, valid, false, allowIncomplete);
            std::string commitError;
            if (!valid) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The sweep is not valid yet; ready at block %d", releaseAt));
            if (!dipwallet::CommitSend(tx, commitError)) throw JSONRPCError(RPC_MISC_ERROR, commitError);
            done = tr("Released. Transaction id:<br>%1").arg(QString::fromStdString(tx.GetHash().GetHex()));
        } catch (const UniValue& e) {
            error = ErrorText(e);
        }
        if (!error.isEmpty()) QMessageBox::critical(this, windowTitle(), error);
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
    std::vector<dipwallet::PSTBFunding> choices;
    for (const auto& f : r.fundings)
        if (f.canRefund) choices.push_back(f);
    if (choices.empty()) return;
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Refund commitment"));
    BitcoinAmountField* fee = new BitcoinAmountField(&dlg);
    fee->setDisplayUnit(unit);
    fee->setValue(COIN / 100);
    QComboBox* which = new QComboBox(&dlg);
    for (const auto& f : choices) which->addItem(FundingText(f, unit));
    QFormLayout* form = new QFormLayout();
    form->addRow(tr("Commitment:"), which);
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
            const dipwallet::PSTBFunding& chosen = choices[std::max(0, which->currentIndex())];
            // Checks the node makes at broadcast, before the migration key signs.
            if (Next() < chosen.refundAt) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The refund is not valid yet; ready at block %d", chosen.refundAt));
            if (maxTxFee > 0 && fee->value() > maxTxFee)
                throw JSONRPCError(RPC_MISC_ERROR, "The fee is higher than the maximum fee (-maxtxfee)");
            if (fee->value() < chosen.amount && chosen.amount - fee->value() < nHardDustLimit)
                throw JSONRPCError(RPC_MISC_ERROR, "The refund is too small (dust)");
            bool ready = false;
            const CMutableTransaction tx = dipwallet::RefundPSTB(r.info.id, chosen.outpoint, fee->value(), ready);
            std::string commitError;
            if (!ready) throw JSONRPCError(RPC_MISC_ERROR, strprintf("The refund is not valid yet; ready at block %d", chosen.refundAt));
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
