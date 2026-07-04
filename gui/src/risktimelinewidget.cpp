#include "risktimelinewidget.h"

#include <QJsonObject>
#include <QMouseEvent>
#include <QPainter>
#include <QToolTip>

namespace {
constexpr int kPad = 6; // inner margin

// Band → (fractional bar height, colour). Bars are scaled by band rather than the
// raw score, which is wide (a KEV finding adds 1000), so the chart stays readable.
struct BandStyle {
    double height;
    QColor colour;
};
BandStyle styleFor(const QString& band) {
    if (band == QLatin1String("critical")) return {1.00, QColor(0xc0, 0x39, 0x2b)}; // red
    if (band == QLatin1String("high")) return {0.82, QColor(0xe6, 0x7e, 0x22)};     // orange
    if (band == QLatin1String("medium")) return {0.64, QColor(0xe0, 0x8e, 0x0a)};   // amber
    if (band == QLatin1String("low")) return {0.46, QColor(0x27, 0xae, 0x60)};      // green
    if (band == QLatin1String("informational")) return {0.28, QColor(0x7f, 0x8c, 0x8d)};
    return {0.14, QColor(0x95, 0xa5, 0xa6)}; // "none" — a low grey stub
}
} // namespace

RiskTimelineWidget::RiskTimelineWidget(QWidget* parent) : QWidget(parent) {
    setMinimumHeight(64);
    setMouseTracking(true);
    setToolTip(QString());
}

void RiskTimelineWidget::setPoints(const QJsonArray& points) {
    points_ = points;
    update();
}

int RiskTimelineWidget::barIndexAt(int x) const {
    if (points_.isEmpty()) {
        return -1;
    }
    const double w = double(width() - 2 * kPad) / points_.size();
    if (w <= 0) {
        return -1;
    }
    const int idx = int((x - kPad) / w);
    return (idx >= 0 && idx < points_.size()) ? idx : -1;
}

void RiskTimelineWidget::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, false);

    const QColor axis = palette().color(QPalette::Mid);
    const int baseY = height() - kPad;
    p.setPen(axis);
    p.drawLine(kPad, baseY, width() - kPad, baseY);

    if (points_.isEmpty()) {
        QColor muted = palette().color(QPalette::WindowText);
        muted.setAlpha(150);
        p.setPen(muted);
        p.drawText(rect(), Qt::AlignCenter, QStringLiteral("No risk history"));
        return;
    }

    const double slot = double(width() - 2 * kPad) / points_.size();
    const int usableH = height() - 2 * kPad;
    const int barW = qMax(2, int(slot * 0.6));
    const double radius = qMin(3.0, barW / 2.0);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setPen(Qt::NoPen);
    for (int i = 0; i < points_.size(); ++i) {
        const QJsonObject pt = points_.at(i).toObject();
        const BandStyle s = styleFor(pt.value(QStringLiteral("band")).toString());
        const int h = qMax(2, int(usableH * s.height));
        const int cx = int(kPad + slot * (i + 0.5));
        const QRectF bar(cx - barW / 2.0, baseY - h, barW, h);
        p.setBrush(s.colour);
        p.drawRoundedRect(bar, radius, radius);
    }
}

void RiskTimelineWidget::mouseMoveEvent(QMouseEvent* event) {
    const int idx = barIndexAt(int(event->position().x()));
    if (idx < 0) {
        QToolTip::hideText();
        return;
    }
    const QJsonObject pt = points_.at(idx).toObject();
    const QString tip = QStringLiteral("scan #%1 · %2\nband: %3 · risk %4\n%5 vuln(s) · %6 open port(s) · %7")
                            .arg(pt.value(QStringLiteral("scan_id")).toInteger())
                            .arg(pt.value(QStringLiteral("at")).toString())
                            .arg(pt.value(QStringLiteral("band")).toString())
                            .arg(pt.value(QStringLiteral("risk")).toDouble(), 0, 'f', 1)
                            .arg(pt.value(QStringLiteral("vuln_count")).toInteger())
                            .arg(pt.value(QStringLiteral("open_ports")).toInteger())
                            .arg(pt.value(QStringLiteral("up")).toBool() ? QStringLiteral("up")
                                                                         : QStringLiteral("down"));
    QToolTip::showText(event->globalPosition().toPoint(), tip, this);
}
