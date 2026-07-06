#include "certsdialog.h"

#include "pontusclient.h"

#include <QColor>
#include <QDateTime>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {
// A colour for a grade letter (A/B good, C/D caution, F bad).
QColor gradeColour(const QString& g) {
    if (g == QLatin1String("A") || g == QLatin1String("B")) {
        return QColor(0x3a, 0xcc, 0x74); // green
    }
    if (g == QLatin1String("F")) {
        return QColor(0xd9, 0x53, 0x4f); // red
    }
    return QColor(0xe0, 0x91, 0x3f); // amber (C/D/E)
}
} // namespace

CertsDialog::CertsDialog(PontusClient* client, QWidget* parent) : QDialog(parent), client_(client) {
    setWindowTitle(QStringLiteral("Certificates"));
    resize(820, 520);
    build();
}

void CertsDialog::build() {
    auto* layout = new QVBoxLayout(this);

    summary_ = new QLabel;
    summary_->setStyleSheet(QStringLiteral("font-weight: bold;"));
    layout->addWidget(summary_);

    table_ = new QTableWidget;
    table_->setColumnCount(6);
    table_->setHorizontalHeaderLabels({"Host", "Port", "Grade", "Expires", "Days", "Subject"});
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setSortingEnabled(false); // already sorted by expiry from the core
    layout->addWidget(table_, 1);

    const QJsonArray certs = client_->certificates();
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    table_->setRowCount(certs.size());
    int expiringSoon = 0;
    for (int i = 0; i < certs.size(); ++i) {
        const QJsonObject c = certs.at(i).toObject();
        const QString host = c.value(QStringLiteral("ip")).toString().isEmpty()
                                 ? c.value(QStringLiteral("identity")).toString()
                                 : c.value(QStringLiteral("ip")).toString();
        const QString grade = c.value(QStringLiteral("grade")).toString();

        QString expires = QStringLiteral("—");
        QString daysText = QStringLiteral("—");
        QColor rowColour; // invalid → default
        const QJsonValue notAfter = c.value(QStringLiteral("not_after"));
        if (notAfter.isDouble()) {
            const qint64 exp = notAfter.toInteger();
            expires = QDateTime::fromSecsSinceEpoch(exp, Qt::UTC).toString(QStringLiteral("yyyy-MM-dd"));
            const qint64 days = (exp - now) / 86400;
            daysText = QString::number(days);
            if (days < 0) {
                rowColour = QColor(0xd9, 0x53, 0x4f); // expired — red
                ++expiringSoon;
            } else if (days < 14) {
                rowColour = QColor(0xd9, 0x53, 0x4f);
                ++expiringSoon;
            } else if (days < 30) {
                rowColour = QColor(0xe0, 0x91, 0x3f); // amber
                ++expiringSoon;
            }
        }

        const auto set = [&](int col, const QString& text) {
            auto* item = new QTableWidgetItem(text);
            if (rowColour.isValid()) {
                item->setForeground(rowColour);
            }
            table_->setItem(i, col, item);
        };
        set(0, host);
        set(1, QString::number(c.value(QStringLiteral("port")).toInt()));
        auto* gradeItem = new QTableWidgetItem(grade);
        gradeItem->setForeground(gradeColour(grade));
        gradeItem->setTextAlignment(Qt::AlignCenter);
        table_->setItem(i, 2, gradeItem);
        set(3, expires);
        auto* daysItem = new QTableWidgetItem(daysText);
        daysItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        if (rowColour.isValid()) {
            daysItem->setForeground(rowColour);
        }
        table_->setItem(i, 4, daysItem);
        set(5, c.value(QStringLiteral("subject")).toString());
    }
    table_->resizeColumnsToContents();
    table_->horizontalHeader()->setStretchLastSection(true);

    if (certs.isEmpty()) {
        summary_->setText(QStringLiteral("No certificates recorded — scan with --inspect to capture them."));
    } else {
        summary_->setText(QStringLiteral("%1 certificate(s) — %2 expiring within 30 days")
                              .arg(certs.size())
                              .arg(expiringSoon));
    }

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
}
