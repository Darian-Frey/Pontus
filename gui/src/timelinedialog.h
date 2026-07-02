#pragma once

#include <QDialog>
#include <QJsonArray>

class PontusClient;
class QLabel;
class QPushButton;
class QSlider;
class QTableWidget;
class QTimer;

// Time-travel view (F-033): a timeline slider across the store's scans. Scrubbing
// to a scan shows the estate as observed at that point — each host's identity, IP,
// up/down, OS and open ports from that scan's observations — and colours hosts that
// were new or changed since the previous scan (the visual face of the append-only
// history; extends the F-014 diff). Prev/Next step one scan; Play animates forward.
// Read-only over pontus_scans_json + pontus_observations_json + pontus_diff_json.
class TimelineDialog : public QDialog {
    Q_OBJECT
public:
    TimelineDialog(PontusClient* client, QWidget* parent = nullptr);

private slots:
    void onSlider(int index);
    void onPrev();
    void onNext();
    void onPlayPause();
    void onTick();

private:
    void showScan(int index);

    PontusClient* client_ = nullptr;
    QJsonArray scans_;        // oldest-first (timeline order)
    QSlider* slider_ = nullptr;
    QLabel* scanLabel_ = nullptr;
    QTableWidget* table_ = nullptr;
    QPushButton* playBtn_ = nullptr;
    QPushButton* prevBtn_ = nullptr;
    QPushButton* nextBtn_ = nullptr;
    QTimer* timer_ = nullptr;
};
