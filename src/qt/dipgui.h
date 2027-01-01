// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Regtest DIP parts of the GUI, moved out of the existing Qt files. Built
// only with --enable-dip-regtest and the wallet. Each function is called from
// one #ifdef ENABLE_DIP_REGTEST line. Where no DIP is scheduled (main,
// testnet, plain regtest) every function does nothing and the GUI is the
// base GUI.
#ifndef DOGECOIN_QT_DIPGUI_H
#define DOGECOIN_QT_DIPGUI_H

#include "amount.h"

#include <functional>
#include <string>

#include <QList>
#include <QString>

class CCoinControl;
class CScript;
class CTransaction;
class ClientModel;
class PlatformStyle;
class QAction;
class QLabel;
class QObject;
class QWidget;
class SendCoinsRecipient;
class WalletModel;

namespace dipgui {

// BitcoinGUI::addWallet. Adds the DIP actions to the menu that holds
// `after`, placed after it, and keeps them enabled like `after`.
void Install(QWidget* gui, WalletModel* model, QAction* after, const PlatformStyle* style);

// SendCoinsDialog.
void FollowBlocks(ClientModel* clientModel, QObject* receiver, std::function<void()> refresh);
void ShowSendBalance(QLabel* label, int unit);
bool CheckRecipients(QWidget* parent, const QList<SendCoinsRecipient>& recipients, const CCoinControl* coinControl);
bool CheckPrepared(QWidget* parent, const CTransaction& tx);

// Address fields and the transaction list.
bool LooksLikeP2MR(const QString& input);
bool IsP2MRAddress(const QString& input);
bool P2MRScript(const QString& address, CScript& script);
std::string P2MRAddress(const CScript& script);
std::string FirstP2MRAddress(const CTransaction& tx);
}

#endif // DOGECOIN_QT_DIPGUI_H
