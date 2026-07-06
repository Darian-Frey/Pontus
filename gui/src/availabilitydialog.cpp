#include "availabilitydialog.h"

#include "pontusclient.h"

#include <QColor>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {
// An RTT in milliseconds formatted to one decimal, or an em-dash when absent.
QString rttText(const QJsonValue& v) {
    return v.isDouble() ? QString::number(v.toDouble(), 'f', 1) : QStringLiteral("—");
}
} // namespace

AvailabilityDialog::AvailabilityDialog(PontusClient* client, QWidget* parent)
    : QDialog(parent), client_(client) {
    setWindowTitle(QStringLiteral("Availability & latency"));
    resize(860, 520);
    build();
}

void AvailabilityDialog::build() {
    auto* layout = new QVBoxLayout(this);

    summary_ = new QLabel;
    summary_->setStyleSheet(QStringLiteral("font-weight: bold;"));
    layout->addWidget(summary_);

    table_ = new QTableWidget;
    table_->setColumnCount(7);
    table_->setHorizontalHeaderLabels(
        {"Host", "Status", "Uptime", "RTT min", "RTT mean", "RTT max", "Samples"});
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setSortingEnabled(false); // already worst-uptime first from the core
    layout->addWidget(table_, 1);

    const QJsonArray rows = client_->availability();
    table_->setRowCount(rows.size());
    int down = 0;
    for (int i = 0; i < rows.size(); ++i) {
        const QJsonObject r = rows.at(i).toObject();
        const bool up = r.value(QStringLiteral("up")).toBool();
        const double uptime = r.value(QStringLiteral("uptime")).toDouble();
        if (!up) {
            ++down;
        }

        // Colour a down host red; a flapping host (uptime < 90%) amber.
        QColor rowColour;
        if (!up) {
            rowColour = QColor(0xd9, 0x53, 0x4f);
        } else if (uptime < 0.9) {
            rowColour = QColor(0xe0, 0x91, 0x3f);
        }
        const auto set = [&](int col, const QString& text,
                             Qt::Alignment align = Qt::AlignLeft | Qt::AlignVCenter) {
            auto* item = new QTableWidgetItem(text);
            item->setTextAlignment(align);
            if (rowColour.isValid()) {
                item->setForeground(rowColour);
            }
            table_->setItem(i, col, item);
        };
        const QString host = r.value(QStringLiteral("ip")).toString().isEmpty()
                                 ? r.value(QStringLiteral("identity")).toString()
                                 : r.value(QStringLiteral("ip")).toString();
        set(0, host);
        set(1, up ? QStringLiteral("up") : QStringLiteral("down"), Qt::AlignCenter);
        set(2, QStringLiteral("%1%").arg(uptime * 100.0, 0, 'f', 1),
            Qt::AlignRight | Qt::AlignVCenter);
        set(3, rttText(r.value(QStringLiteral("rtt_min"))), Qt::AlignRight | Qt::AlignVCenter);
        set(4, rttText(r.value(QStringLiteral("rtt_mean"))), Qt::AlignRight | Qt::AlignVCenter);
        set(5, rttText(r.value(QStringLiteral("rtt_max"))), Qt::AlignRight | Qt::AlignVCenter);
        set(6, QString::number(r.value(QStringLiteral("samples")).toInt()),
            Qt::AlignRight | Qt::AlignVCenter);
    }
    table_->resizeColumnsToContents();
    table_->horizontalHeader()->setStretchLastSection(true);

    if (rows.isEmpty()) {
        summary_->setText(QStringLiteral(
            "No availability samples — run `pontus-cli monitor <targets>` or a daemon [[monitor]]."));
    } else {
        summary_->setText(QStringLiteral("%1 monitored host(s) — %2 currently down")
                              .arg(rows.size())
                              .arg(down));
    }

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
}
