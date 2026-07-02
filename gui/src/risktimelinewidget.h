#pragma once

#include <QJsonArray>
#include <QWidget>

// A compact painted chart of an asset's exposure/risk history (F-034): one bar per
// scan the asset was seen in (oldest → newest), height and colour by the triage
// band at that scan, so you can see risk rise/fall over time. Hovering a bar shows
// that point's detail (date, risk, band, vulns, open ports, up/down). Reads the
// pontus_asset_risk_timeline_json shape; no Qt Charts dependency.
class RiskTimelineWidget : public QWidget {
    Q_OBJECT
public:
    explicit RiskTimelineWidget(QWidget* parent = nullptr);

    void setPoints(const QJsonArray& points);

protected:
    void paintEvent(QPaintEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;

private:
    int barIndexAt(int x) const;

    QJsonArray points_;
};
