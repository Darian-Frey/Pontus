#pragma once

#include <QDialog>

class PontusClient;
class QGridLayout;
class QTableWidget;
class QVBoxLayout;

// Overview dashboard (F-031): a breadth-first summary home — total assets, up/down,
// new-since-baseline, the most-exposed services and recent drift — over
// pontus_overview_json. Each figure is clickable and drills through to the
// corresponding filtered inventory view: the dialog emits drillTo(filter) with the
// filter string the main window should apply, then closes.
class OverviewDialog : public QDialog {
    Q_OBJECT
public:
    OverviewDialog(PontusClient* client, QWidget* parent = nullptr);

signals:
    // Apply this filter string to the inventory (empty = show all).
    void drillTo(const QString& filter);

private:
    void build();

    PontusClient* client_ = nullptr;
    QVBoxLayout* layout_ = nullptr;
    QGridLayout* cards_ = nullptr;
    QTableWidget* services_ = nullptr;
};
