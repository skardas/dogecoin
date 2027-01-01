// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

#ifndef BITCOIN_QT_PSTBDIALOG_H
#define BITCOIN_QT_PSTBDIALOG_H

#include <QDialog>

class WalletModel;
class QLabel;
class QPushButton;
class QTableWidget;
class QTextEdit;
class QTimer;

/** Migrates the wallet's legacy P2PKH coins under DIP-PSTB: sign a plan,
 *  fund its commitment, then release the sweep or refund the commitment. */
class PSTBDialog : public QDialog
{
    Q_OBJECT

public:
    explicit PSTBDialog(WalletModel* model, QWidget* parent = 0);

public Q_SLOTS:
    void refresh();

private Q_SLOTS:
    void newPlan();
    void fundCommitment();
    void copyAddress();
    void release();
    void refund();
    void updateButtons();
    void pollTip();
    void releaseGroup();
    void cancelGroup();

private:
    enum Column { PLAN, INPUTS, COMMITMENT, STATUS, COLUMNS };
    void showDetails(int row);
    void showSafety();
    WalletModel* model;
    QLabel* phase;
    QLabel* warning;    // shown when a migration leaves coins of its key uncovered
    QTextEdit* safety;  // legacy keys, coverage, exposure and groups of the wallet
    QTableWidget* table;
    QTextEdit* details; // the selected plan in full, selectable
    QPushButton* newButton;
    QPushButton* fundButton;
    QPushButton* copyButton;
    QPushButton* releaseButton;
    QPushButton* refundButton;
    QPushButton* groupButton;
    QPushButton* cancelGroupButton;
    QTimer* timer;
    int shownHeight = -1; // tip height of the last refresh
    int ticks = 0;
};

#endif // BITCOIN_QT_PSTBDIALOG_H
