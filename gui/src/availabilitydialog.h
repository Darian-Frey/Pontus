#pragma once

#include <QDialog>

class PontusClient;
class QLabel;
class QTableWidget;

// Estate availability & latency view (F-044): every monitored asset with its
// latest up/down status and uptime/RTT statistics over the recent window, worst
// uptime first. Down / low-uptime rows are colour-coded.
class AvailabilityDialog : public QDialog {
    Q_OBJECT
public:
    AvailabilityDialog(PontusClient* client, QWidget* parent = nullptr);

private:
    void build();

    PontusClient* client_ = nullptr;
    QTableWidget* table_ = nullptr;
    QLabel* summary_ = nullptr;
};
