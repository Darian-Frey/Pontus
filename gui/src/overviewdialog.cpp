#include "overviewdialog.h"

#include "pontusclient.h"
#include "uiutil.h"

#include <QDialogButtonBox>
#include <QGridLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {
// A big, clickable summary card: a title over a value. Clicking it drills to the
// given filter. `filter` empty means "show all".
QPushButton* makeCard(const QString& title, long long value, const QString& filter,
                      QWidget* dialog, OverviewDialog* self) {
    auto* card = new QPushButton;
    card->setText(QStringLiteral("%1\n%2").arg(value).arg(title));
    card->setMinimumSize(140, 72);
    card->setToolTip(QObject::tr("Show these in the inventory"));
    QObject::connect(card, &QPushButton::clicked, dialog, [self, filter] {
        // Apply the filter but keep the dashboard open so the user can click through
        // several views; they close it with Close when done.
        emit self->drillTo(filter);
    });
    return card;
}
} // namespace

OverviewDialog::OverviewDialog(PontusClient* client, QWidget* parent)
    : QDialog(parent), client_(client) {
    setWindowTitle(QStringLiteral("Overview"));
    resize(560, 560);
    layout_ = new QVBoxLayout(this);
    build();
}

void OverviewDialog::build() {
    const QJsonObject ov = client_->overview();

    auto* heading = new QLabel(QStringLiteral("Estate summary"));
    heading->setStyleSheet(QStringLiteral("font-weight: bold; font-size: 14px;"));
    layout_->addWidget(heading);

    // Headline cards. Up/Down drill via the inventory Status column; Total clears
    // the filter. New-since-baseline drills to nothing if there is no baseline.
    cards_ = new QGridLayout;
    const long long total = ov.value(QStringLiteral("total_assets")).toInteger();
    const long long up = ov.value(QStringLiteral("up")).toInteger();
    const long long down = ov.value(QStringLiteral("down")).toInteger();
    cards_->addWidget(makeCard(QStringLiteral("Total assets"), total, QString(), this, this), 0, 0);
    cards_->addWidget(makeCard(QStringLiteral("Up"), up, QStringLiteral("up"), this, this), 0, 1);
    cards_->addWidget(makeCard(QStringLiteral("Down"), down, QStringLiteral("down"), this, this), 0, 2);
    const QJsonValue newV = ov.value(QStringLiteral("new_since_baseline"));
    if (newV.isDouble()) {
        // Drilling "new since baseline" needs a per-asset predicate the text filter
        // can't express, so this card is informative (no filter).
        cards_->addWidget(makeCard(QStringLiteral("New since baseline"), newV.toInteger(), QString(),
                                   this, this),
                          0, 3);
    } else {
        auto* noBaseline = new QLabel(QStringLiteral("New since baseline\n— (set a baseline)"));
        noBaseline->setAlignment(Qt::AlignCenter);
        applyMutedText(noBaseline);
        cards_->addWidget(noBaseline, 0, 3);
    }
    layout_->addLayout(cards_);

    // Recent drift.
    const QJsonValue driftV = ov.value(QStringLiteral("drift"));
    auto* driftLabel = new QLabel;
    driftLabel->setWordWrap(true);
    if (driftV.isObject()) {
        const QJsonObject d = driftV.toObject();
        driftLabel->setText(
            QStringLiteral("Recent drift (scan #%1 → #%2): "
                           "%3 new, %4 vanished, %5 changed · %6 ports opened, %7 closed")
                .arg(d.value(QStringLiteral("from_scan")).toInteger())
                .arg(d.value(QStringLiteral("to_scan")).toInteger())
                .arg(d.value(QStringLiteral("hosts_new")).toInteger())
                .arg(d.value(QStringLiteral("hosts_vanished")).toInteger())
                .arg(d.value(QStringLiteral("hosts_changed")).toInteger())
                .arg(d.value(QStringLiteral("ports_opened")).toInteger())
                .arg(d.value(QStringLiteral("ports_closed")).toInteger()));
    } else {
        driftLabel->setText(QStringLiteral("Recent drift: — (needs at least two scans)"));
        applyMutedText(driftLabel);
    }
    layout_->addWidget(driftLabel);

    // Most-exposed services, most-shared first; clicking a row drills to it.
    auto* svcHeading = new QLabel(QStringLiteral("Most-exposed services"));
    svcHeading->setStyleSheet(QStringLiteral("font-weight: bold;"));
    layout_->addWidget(svcHeading);

    services_ = new QTableWidget;
    services_->setColumnCount(2);
    services_->setHorizontalHeaderLabels({"Service", "Hosts"});
    services_->verticalHeader()->setVisible(false);
    services_->horizontalHeader()->setStretchLastSection(false);
    services_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    services_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    services_->setSelectionBehavior(QAbstractItemView::SelectRows);
    services_->setSelectionMode(QAbstractItemView::SingleSelection);
    const QJsonArray svcs = ov.value(QStringLiteral("top_services")).toArray();
    services_->setRowCount(svcs.size());
    for (int i = 0; i < svcs.size(); ++i) {
        const QJsonObject s = svcs.at(i).toObject();
        services_->setItem(i, 0, new QTableWidgetItem(s.value(QStringLiteral("service")).toString()));
        auto* hosts = new QTableWidgetItem(QString::number(s.value(QStringLiteral("hosts")).toInteger()));
        hosts->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        services_->setItem(i, 1, hosts);
    }
    connect(services_, &QTableWidget::cellClicked, this, [this](int row, int) {
        const QTableWidgetItem* item = services_->item(row, 0);
        if (item) {
            emit drillTo(item->text()); // keep the dashboard open (modeless)
        }
    });
    layout_->addWidget(services_, 1);

    if (svcs.isEmpty()) {
        auto* none = new QLabel(QStringLiteral("No open services recorded yet."));
        applyMutedText(none);
        layout_->addWidget(none);
    }

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout_->addWidget(buttons);
}
