#pragma once

#include <QDialog>

class PontusClient;
class QLabel;
class QTableWidget;

// Estate-wide TLS certificate inventory (F-042): every certificate captured by
// `scan --inspect`, soonest expiry first, with a posture grade — the expiry
// dashboard. Expiring/expired rows are colour-coded.
class CertsDialog : public QDialog {
    Q_OBJECT
public:
    CertsDialog(PontusClient* client, QWidget* parent = nullptr);

private:
    void build();

    PontusClient* client_ = nullptr;
    QTableWidget* table_ = nullptr;
    QLabel* summary_ = nullptr;
};
