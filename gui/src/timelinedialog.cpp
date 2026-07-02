#include "timelinedialog.h"

#include "pontusclient.h"
#include "uiutil.h"

#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHash>
#include <QHeaderView>
#include <QJsonObject>
#include <QLabel>
#include <QStringList>
#include <QPushButton>
#include <QSlider>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

namespace {
// Render an observation state's open ports as "proto/port" tokens.
QString portsSummary(const QJsonObject& state) {
    QStringList parts;
    for (const QJsonValue& v : state.value(QStringLiteral("open_ports")).toArray()) {
        const QJsonObject p = v.toObject();
        parts << QStringLiteral("%1/%2").arg(p.value(QStringLiteral("proto")).toString(),
                                             QString::number(p.value(QStringLiteral("port")).toInt()));
    }
    return parts.isEmpty() ? QStringLiteral("-") : parts.join(QStringLiteral(", "));
}
} // namespace

TimelineDialog::TimelineDialog(PontusClient* client, QWidget* parent)
    : QDialog(parent), client_(client) {
    setWindowTitle(QStringLiteral("Time-travel"));
    resize(760, 540);

    // Scans come newest-first from the store; reverse to oldest-first so the slider
    // runs left (past) → right (present).
    const QJsonArray recent = client_->scans(1000);
    for (int i = recent.size() - 1; i >= 0; --i) {
        scans_.append(recent.at(i));
    }

    auto* layout = new QVBoxLayout(this);

    scanLabel_ = new QLabel;
    scanLabel_->setStyleSheet(QStringLiteral("font-weight: bold;"));
    layout->addWidget(scanLabel_);

    table_ = new QTableWidget;
    table_->setColumnCount(5);
    table_->setHorizontalHeaderLabels({"Identity", "IP", "Status", "OS", "Open ports"});
    table_->verticalHeader()->setVisible(false);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionMode(QAbstractItemView::NoSelection);
    layout->addWidget(table_, 1);

    // Transport: Prev · slider · Next · Play.
    prevBtn_ = new QPushButton(QStringLiteral("◀ Prev"));
    connect(prevBtn_, &QPushButton::clicked, this, &TimelineDialog::onPrev);
    nextBtn_ = new QPushButton(QStringLiteral("Next ▶"));
    connect(nextBtn_, &QPushButton::clicked, this, &TimelineDialog::onNext);
    playBtn_ = new QPushButton(QStringLiteral("▶ Play"));
    connect(playBtn_, &QPushButton::clicked, this, &TimelineDialog::onPlayPause);

    slider_ = new QSlider(Qt::Horizontal);
    slider_->setTickPosition(QSlider::TicksBelow);
    slider_->setSingleStep(1);
    slider_->setPageStep(1);
    connect(slider_, &QSlider::valueChanged, this, &TimelineDialog::onSlider);

    auto* transport = new QHBoxLayout;
    transport->addWidget(prevBtn_);
    transport->addWidget(slider_, 1);
    transport->addWidget(nextBtn_);
    transport->addWidget(playBtn_);
    layout->addLayout(transport);

    auto* legend = new QLabel(QStringLiteral(
        "Scrub to any past scan. Green = new since the previous scan · amber = changed."));
    applyMutedText(legend);
    layout->addWidget(legend);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);

    timer_ = new QTimer(this);
    timer_->setInterval(1200);
    connect(timer_, &QTimer::timeout, this, &TimelineDialog::onTick);

    if (scans_.isEmpty()) {
        scanLabel_->setText(QStringLiteral("No scans in this store."));
        for (QWidget* w : {static_cast<QWidget*>(prevBtn_), static_cast<QWidget*>(nextBtn_),
                           static_cast<QWidget*>(playBtn_), static_cast<QWidget*>(slider_)}) {
            w->setEnabled(false);
        }
        return;
    }
    slider_->setRange(0, scans_.size() - 1);
    slider_->setValue(scans_.size() - 1); // start at the present
    showScan(scans_.size() - 1);          // valueChanged also fires, but this is safe
}

void TimelineDialog::onSlider(int index) {
    showScan(index);
}

void TimelineDialog::onPrev() {
    slider_->setValue(slider_->value() - 1);
}

void TimelineDialog::onNext() {
    slider_->setValue(slider_->value() + 1);
}

void TimelineDialog::onPlayPause() {
    if (timer_->isActive()) {
        timer_->stop();
        playBtn_->setText(QStringLiteral("▶ Play"));
        return;
    }
    // Start from the beginning if we're already at the end.
    if (slider_->value() >= slider_->maximum()) {
        slider_->setValue(slider_->minimum());
    }
    timer_->start();
    playBtn_->setText(QStringLiteral("❚❚ Pause"));
}

void TimelineDialog::onTick() {
    if (slider_->value() >= slider_->maximum()) {
        timer_->stop();
        playBtn_->setText(QStringLiteral("▶ Play"));
        return;
    }
    slider_->setValue(slider_->value() + 1);
}

void TimelineDialog::showScan(int index) {
    if (index < 0 || index >= scans_.size()) {
        return;
    }
    const QJsonObject scan = scans_.at(index).toObject();
    const qlonglong scanId = scan.value(QStringLiteral("id")).toInteger();

    prevBtn_->setEnabled(index > 0);
    nextBtn_->setEnabled(index < scans_.size() - 1);

    const QJsonArray obs = client_->observations(scanId);

    // Diff against the previous scan to flag hosts new/changed at this point.
    QHash<qlonglong, QString> statusByAsset;
    if (index > 0) {
        const qlonglong prevId = scans_.at(index - 1).toObject().value(QStringLiteral("id")).toInteger();
        for (const QJsonValue& v : client_->diff(prevId, scanId)) {
            const QJsonObject d = v.toObject();
            statusByAsset.insert(d.value(QStringLiteral("asset_id")).toInteger(),
                                 d.value(QStringLiteral("status")).toString());
        }
    }

    scanLabel_->setText(QStringLiteral("Scan #%1 — %2  ·  %3 host(s)  ·  step %4 of %5")
                            .arg(scanId)
                            .arg(scan.value(QStringLiteral("started_at")).toString())
                            .arg(obs.size())
                            .arg(index + 1)
                            .arg(scans_.size()));

    table_->setRowCount(obs.size());
    for (int i = 0; i < obs.size(); ++i) {
        const QJsonObject o = obs.at(i).toObject();
        const QJsonObject state = o.value(QStringLiteral("state")).toObject();
        const QString identity = o.value(QStringLiteral("identity_value")).toString();
        const QJsonValue os = state.value(QStringLiteral("os_guess"));

        auto* idItem = new QTableWidgetItem(identity);
        auto* ipItem = new QTableWidgetItem(o.value(QStringLiteral("ip")).toString());
        auto* upItem = new QTableWidgetItem(state.value(QStringLiteral("up")).toBool()
                                                ? QStringLiteral("up")
                                                : QStringLiteral("down"));
        auto* osItem = new QTableWidgetItem(os.isString() ? os.toString() : QStringLiteral("-"));
        auto* portsItem = new QTableWidgetItem(portsSummary(state));

        // Colour new (green) / changed (amber) hosts vs the previous scan.
        const QString status = statusByAsset.value(o.value(QStringLiteral("asset_id")).toInteger());
        QColor colour;
        if (status == QLatin1String("New")) {
            colour = QColor(0x27, 0xae, 0x60);
        } else if (status == QLatin1String("Changed")) {
            colour = QColor(0xe0, 0x8e, 0x0a);
        }
        for (QTableWidgetItem* item : {idItem, ipItem, upItem, osItem, portsItem}) {
            if (colour.isValid()) {
                item->setForeground(colour);
            }
        }

        table_->setItem(i, 0, idItem);
        table_->setItem(i, 1, ipItem);
        table_->setItem(i, 2, upItem);
        table_->setItem(i, 3, osItem);
        table_->setItem(i, 4, portsItem);
    }
    table_->resizeColumnsToContents();
    table_->horizontalHeader()->setStretchLastSection(true);
}
