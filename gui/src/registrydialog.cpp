#include "registrydialog.h"

#include "pontusclient.h"
#include "uiutil.h"

#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QStandardPaths>
#include <QTableWidget>
#include <QVBoxLayout>

RegistryDialog::RegistryDialog(PontusClient* client, QWidget* parent)
    : QDialog(parent), client_(client) {
    setWindowTitle(QStringLiteral("Plugin registry"));
    resize(760, 480);

    QSettings settings;
    settings.beginGroup(QStringLiteral("registry"));
    const QString defaultDir =
        QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + QStringLiteral("/plugins");

    registry_ = new QLineEdit(settings.value(QStringLiteral("url")).toString());
    registry_->setPlaceholderText(QStringLiteral("https://raw.githubusercontent.com/…/registry  or a local directory"));
    pubkey_ = new QLineEdit(settings.value(QStringLiteral("pubkey")).toString());
    pubkey_->setPlaceholderText(QStringLiteral("trusted registry public key (hex)"));

    dir_ = new QLineEdit(settings.value(QStringLiteral("dir"), defaultDir).toString());
    auto* browse = new QPushButton(QStringLiteral("Browse…"));
    connect(browse, &QPushButton::clicked, this, &RegistryDialog::onBrowseDir);
    auto* dirRow = new QWidget;
    auto* dirLayout = new QHBoxLayout(dirRow);
    dirLayout->setContentsMargins(0, 0, 0, 0);
    dirLayout->addWidget(dir_);
    dirLayout->addWidget(browse);
    settings.endGroup();

    auto* fetchBtn = new QPushButton(QStringLiteral("Fetch"));
    connect(fetchBtn, &QPushButton::clicked, this, &RegistryDialog::onFetch);
    auto* regRow = new QWidget;
    auto* regLayout = new QHBoxLayout(regRow);
    regLayout->setContentsMargins(0, 0, 0, 0);
    regLayout->addWidget(registry_);
    regLayout->addWidget(fetchBtn);

    auto* form = new QFormLayout;
    form->addRow(QStringLiteral("Registry"), regRow);
    form->addRow(QStringLiteral("Public key"), pubkey_);
    form->addRow(QStringLiteral("Install into"), dirRow);

    table_ = new QTableWidget;
    table_->setColumnCount(3);
    table_->setHorizontalHeaderLabels({"Plugin", "Language", "Description"});
    table_->verticalHeader()->setVisible(false);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    connect(table_, &QTableWidget::itemSelectionChanged, this, [this] {
        installBtn_->setEnabled(!table_->selectedItems().isEmpty());
    });

    status_ = new QLabel(QStringLiteral(
        "Enter a registry and its public key, then Fetch. The index signature is "
        "verified before the listing is shown."));
    status_->setWordWrap(true);
    applyMutedText(status_);

    installBtn_ = new QPushButton(QStringLiteral("Install selected"));
    installBtn_->setEnabled(false);
    connect(installBtn_, &QPushButton::clicked, this, &RegistryDialog::onInstall);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    buttons->addButton(installBtn_, QDialogButtonBox::ActionRole);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::accept);

    auto* layout = new QVBoxLayout(this);
    layout->addLayout(form);
    layout->addWidget(table_, 1);
    layout->addWidget(status_);
    layout->addWidget(buttons);
}

void RegistryDialog::onBrowseDir() {
    const QString d = QFileDialog::getExistingDirectory(this, QStringLiteral("Install plugins into"), dir_->text());
    if (!d.isEmpty()) {
        dir_->setText(d);
    }
}

void RegistryDialog::onFetch() {
    const QString registry = registry_->text().trimmed();
    const QString pubkey = pubkey_->text().trimmed();
    if (registry.isEmpty() || pubkey.isEmpty()) {
        status_->setText(QStringLiteral("A registry and a public key are both required."));
        return;
    }
    QSettings settings;
    settings.beginGroup(QStringLiteral("registry"));
    settings.setValue(QStringLiteral("url"), registry);
    settings.setValue(QStringLiteral("pubkey"), pubkey);
    settings.endGroup();

    table_->setRowCount(0);
    installBtn_->setEnabled(false);
    const QJsonArray plugins = client_->registryIndex(registry, pubkey);
    if (plugins.isEmpty()) {
        status_->setText(QStringLiteral(
            "No plugins — or the registry index could not be fetched/verified. "
            "Check the URL and that the public key matches the registry's."));
        return;
    }
    for (const QJsonValue& v : plugins) {
        const QJsonObject p = v.toObject();
        const int row = table_->rowCount();
        table_->insertRow(row);
        table_->setItem(row, 0, new QTableWidgetItem(p.value("name").toString()));
        table_->setItem(row, 1, new QTableWidgetItem(p.value("language").toString()));
        table_->setItem(row, 2, new QTableWidgetItem(p.value("description").toString()));
    }
    table_->resizeColumnsToContents();
    table_->horizontalHeader()->setStretchLastSection(true);
    status_->setText(QStringLiteral("%1 plugin(s) — index signature verified. Select one and Install.")
                         .arg(plugins.size()));
}

void RegistryDialog::onInstall() {
    const QList<QTableWidgetItem*> sel = table_->selectedItems();
    if (sel.isEmpty()) {
        return;
    }
    const QString name = table_->item(sel.first()->row(), 0)->text();
    const QString registry = registry_->text().trimmed();
    const QString pubkey = pubkey_->text().trimmed();
    const QString dir = dir_->text().trimmed();
    if (dir.isEmpty()) {
        status_->setText(QStringLiteral("Choose a directory to install into."));
        return;
    }
    QSettings settings;
    settings.beginGroup(QStringLiteral("registry"));
    settings.setValue(QStringLiteral("dir"), dir);
    settings.endGroup();

    const QString path = client_->registryInstall(registry, name, pubkey, dir);
    if (path.isEmpty()) {
        status_->setText(QStringLiteral(
            "Install of \"%1\" was refused — signature verification failed (nothing written).")
                             .arg(name));
    } else {
        status_->setText(QStringLiteral("Installed \"%1\" → %2 (signature verified).").arg(name, path));
    }
}
