// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

#ifndef BITCOIN_QT_P2MRDIALOG_H
#define BITCOIN_QT_P2MRDIALOG_H

#include <QDialog>

class WalletModel;
class QComboBox;
class QCheckBox;
class QLabel;
class QPushButton;
class QTableWidget;
class QTimer;

/** Lists the wallet's P2MR (DIP-P2MR) keys and creates receiving addresses.
 *  Payments from P2MR coins go through the sendp2mr RPC. */
class P2MRDialog : public QDialog
{
    Q_OBJECT

public:
    explicit P2MRDialog(WalletModel* model, QWidget* parent = 0);

public Q_SLOTS:
    void refresh();

private Q_SLOTS:
    void updateStateful(int index);
    void newAddress();
    void copyAddress();
    void createSeed();
    void restoreSeed();
    void sendCoins();
    void pollTip();

private:
    QString selectedRoot() const;
    void selectRoot(const QString& root);
    WalletModel* model;
    QComboBox* policy;
    QCheckBox* stateful;
    QPushButton* create;
    QLabel* status;
    QLabel* balance;
    QPushButton* sendButton;
    QLabel* seedStatus;
    QPushButton* createSeedButton;
    QPushButton* restoreSeedButton;
    QTableWidget* table;
    QTimer* timer;
    int shownHeight = -1; // tip height of the last refresh
};

#endif // BITCOIN_QT_P2MRDIALOG_H
