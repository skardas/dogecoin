// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

#include "dipgui.h"

#include "bitcoinunits.h"
#include "clientmodel.h"
#include "p2mrdialog.h"
#include "platformstyle.h"
#include "pstbdialog.h"
#include "walletmodel.h"

#include "dipaddress.h"
#include "dipflags.h"
#include "validation.h"
#include "wallet/dipwallet.h"
#include "wallet/wallet.h"

#include <QAction>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QPointer>

namespace dipgui {
namespace {
QPointer<WalletModel> g_model;
QPointer<QAction> g_keysAction;
QPointer<QAction> g_migrationAction;

void ShowKeys(QWidget* gui)
{
    if (!g_model) return;
    P2MRDialog dlg(g_model, gui);
    dlg.exec();
}

void ShowMigration(QWidget* gui)
{
    if (!g_model) return;
    PSTBDialog dlg(g_model, gui);
    dlg.exec();
}

// Puts action right after `after` in every menu that shows `after`.
void InsertAfter(QAction* after, QAction* action)
{
    for (QWidget* w : after->associatedWidgets()) {
        QMenu* menu = qobject_cast<QMenu*>(w);
        if (!menu) continue;
        const QList<QAction*> actions = menu->actions();
        const int pos = actions.indexOf(after);
        if (pos < 0) continue;
        if (pos + 1 < actions.size())
            menu->insertAction(actions.at(pos + 1), action);
        else
            menu->addAction(action);
    }
}
} // namespace

void Install(QWidget* gui, WalletModel* model, QAction* after, const PlatformStyle* style)
{
    if (!P2MRScheduled()) return;
    g_model = model;
    if (g_keysAction) return;
    QAction* keys = new QAction(style->TextColorIcon(":/icons/address-book"), QObject::tr("&Post-quantum addresses..."), gui);
    keys->setStatusTip(QObject::tr("Show the wallet's P2MR keys and create post-quantum receiving addresses"));
    QObject::connect(keys, &QAction::triggered, gui, [gui]() { ShowKeys(gui); });
    InsertAfter(after, keys);
    g_keysAction = keys;
    QAction* migration = new QAction(style->TextColorIcon(":/icons/send"), QObject::tr("&Migrate legacy coins (PSTB)..."), gui);
    migration->setStatusTip(QObject::tr("Protect and move the wallet's legacy coins to post-quantum addresses"));
    QObject::connect(migration, &QAction::triggered, gui, [gui]() { ShowMigration(gui); });
    InsertAfter(keys, migration);
    g_migrationAction = migration;
    // Enabled together with the other wallet actions.
    const auto follow = [after]() {
        if (g_keysAction) g_keysAction->setEnabled(after->isEnabled());
        if (g_migrationAction) g_migrationAction->setEnabled(after->isEnabled());
    };
    follow();
    QObject::connect(after, &QAction::changed, keys, follow);
}

void FollowBlocks(ClientModel* clientModel, QObject* receiver, std::function<void()> refresh)
{
    // What the Send tab can spend also changes with the height.
    if (!P2MRScheduled() || !clientModel) return;
    QObject::connect(clientModel, &ClientModel::numBlocksChanged, receiver, [refresh]() { refresh(); });
}

void ShowSendBalance(QLabel* label, int unit)
{
    if (!P2MRScheduled() || !pwalletMain) return;
    // Show what this tab can spend: not P2MR coins (Send from P2MR), not
    // coins locked in PSTB plans, not coins the PSTB rules refuse.
    std::string refused;
    CAmount shown;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        shown = dipwallet::LegacySpendable(nullptr, refused);
    }
    QString tip = dipwallet::PSTBEnabled()
        ? QObject::tr("What this tab can spend. Post-quantum (P2MR) coins and coins locked in PSTB plans are "
                      "not counted: use File > Post-quantum addresses to spend P2MR coins.")
        : QObject::tr("What this tab can spend. Post-quantum (P2MR) coins and locked coins are not counted: "
                      "use File > Post-quantum addresses to spend P2MR coins.");
    if (!refused.empty()) tip += "\n" + QString::fromStdString(refused);
    label->setToolTip(tip);
    label->setText(BitcoinUnits::formatWithUnit(unit, shown));
}

bool CheckRecipients(QWidget* parent, const QList<SendCoinsRecipient>& recipients, const CCoinControl* coinControl)
{
    if (!P2MRScheduled() || !pwalletMain) return true;
    // Coins that the rules do not let this tab spend are refused before
    // anything is signed.
    CAmount total = 0;
    for (const SendCoinsRecipient& rcp : recipients)
        total += rcp.amount;
    std::string refused;
    CAmount spendable;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        spendable = dipwallet::LegacySpendable(coinControl, refused);
    }
    if (!refused.empty() && total > spendable) {
        QMessageBox::critical(parent, QObject::tr("Send Coins"), QString::fromStdString(refused));
        return false;
    }
    return true;
}

bool CheckPrepared(QWidget* parent, const CTransaction& tx)
{
    if (!P2MRScheduled() || !pwalletMain) return true;
    // The coin selection may still pick a refused coin or make a refused
    // change output. Stop before the transaction is sent.
    std::string refused;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        refused = dipwallet::CheckLegacyTx(tx);
    }
    if (!refused.empty()) {
        QMessageBox::critical(parent, QObject::tr("Send Coins"), QString::fromStdString(refused));
        return false;
    }
    return true;
}

bool LooksLikeP2MR(const QString& input)
{
    // Native P2MR addresses are bech32m and use characters base58 forbids.
    return P2MRScheduled() && input.toLower().startsWith(QString(DipHrp()) + "1");
}

bool IsP2MRAddress(const QString& input)
{
    CScript script;
    return DecodeP2MR(input.toStdString(), script);
}

bool P2MRScript(const QString& address, CScript& script)
{
    return DecodeP2MR(address.toStdString(), script);
}

std::string P2MRAddress(const CScript& script)
{
    // Never derive a P2MR address where P2MR is not scheduled.
    if (!P2MRScheduled() || !IsP2MROutput(script)) return std::string();
    uint256 root;
    std::copy(script.begin() + 2, script.end(), root.begin());
    return dipwallet::EncodeAddress(root);
}

std::string FirstP2MRAddress(const CTransaction& tx)
{
    std::string to;
    for (const CTxOut& txout : tx.vout)
        if (to.empty()) to = P2MRAddress(txout.scriptPubKey);
    return to;
}

} // namespace dipgui
