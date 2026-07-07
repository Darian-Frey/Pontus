#include "mainwindow.h"
#include "availabilitydialog.h"
#include "certsdialog.h"
#include "commandpalette.h"
#include "tooldialog.h"
#include "diffdialog.h"
#include "findingsdialog.h"
#include "registrydialog.h"
#include "heatmapdialog.h"
#include "netconfigdialog.h"
#include "overviewdialog.h"
#include "riskdialog.h"
#include "risktimelinewidget.h"
#include "theme.h"
#include "timelinedialog.h"
#include "scandialog.h"
#include "topologydialog.h"

#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QCloseEvent>
#include <QComboBox>
#include <QDesktopServices>
#include <QDir>
#include <QTextDocument>
#include <QCoreApplication>
#include <QDateTime>
#include <QInputDialog>
#include <QMessageBox>
#include <QSettings>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFileInfo>
#include <QStandardPaths>
#include <QGroupBox>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QJsonArray>
#include <QJsonObject>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QMenuBar>
#include <QMessageBox>
#include <QPainter>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QStyledItemDelegate>
#include <QSplitter>
#include <QStandardItemModel>
#include <QStatusBar>
#include <QStyle>
#include <QStringList>
#include <QTableView>
#include <QTableWidget>
#include <QTextEdit>
#include <QUrl>
#include <QVBoxLayout>

namespace {

// Paints status-like cell values (up/down, yes/no) as a coloured rounded "pill"
// (interface polish, tier 3). Unknown text falls back to normal rendering, so it
// is safe to attach to any column. The pill is a tinted background + coloured
// bold text, which reads on both light and dark themes.
class PillDelegate : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    void paint(QPainter* painter, const QStyleOptionViewItem& option,
               const QModelIndex& index) const override {
        const QString text = index.data(Qt::DisplayRole).toString();
        QColor fg;
        if (!pillColour(text, fg)) {
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }
        // Selection background, so a selected row still highlights.
        if (option.state & QStyle::State_Selected) {
            painter->fillRect(option.rect, option.palette.highlight());
        }
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, true);
        const QFontMetrics fm(option.font);
        const int padX = 9;
        const int w = qMin(option.rect.width() - 8, fm.horizontalAdvance(text) + 2 * padX);
        const int h = qMin(option.rect.height() - 8, fm.height() + 6);
        QRect pill(option.rect.left() + 6, option.rect.top() + (option.rect.height() - h) / 2, w, h);
        QColor bg = fg;
        bg.setAlpha(38); // translucent tint that sits on either theme's row colour
        painter->setPen(Qt::NoPen);
        painter->setBrush(bg);
        painter->drawRoundedRect(pill, h / 2.0, h / 2.0);
        painter->setPen(fg);
        painter->drawText(pill, Qt::AlignCenter, text);
        painter->restore();
    }

private:
    static bool pillColour(const QString& text, QColor& fg) {
        const QString s = text.toLower();
        if (s == QLatin1String("up") || s == QLatin1String("yes") || s == QLatin1String("online")) {
            fg = QColor(0x3a, 0xcc, 0x74); // green
            return true;
        }
        if (s == QLatin1String("down") || s == QLatin1String("no") || s == QLatin1String("offline")) {
            fg = QColor(0x9a, 0xa2, 0xae); // muted grey — offline, not an error
            return true;
        }
        return false;
    }
};

const QStringList kColumns = {"ID",     "Anchor", "Identity", "Hostname", "Last IP", "MAC",
                              "OS",     "Services", "Status", "Obs",      "Tags",    "Owner",
                              "Last seen"};

// Built-in smart filters (F-030), always offered alongside the user's saved views.
// Each is a plain substring matched across the inventory columns (incl. Services).
const QList<QPair<QString, QString>> kBuiltinViews = {
    {QStringLiteral("SSH (tcp/22)"), QStringLiteral("tcp/22")},
    {QStringLiteral("HTTP (tcp/80)"), QStringLiteral("tcp/80")},
    {QStringLiteral("HTTPS (tcp/443)"), QStringLiteral("tcp/443")},
    {QStringLiteral("RDP (tcp/3389)"), QStringLiteral("tcp/3389")},
    {QStringLiteral("SNMP (udp/161)"), QStringLiteral("udp/161")},
    {QStringLiteral("Linux hosts"), QStringLiteral("Linux")},
    {QStringLiteral("Windows hosts"), QStringLiteral("Windows")},
};

// Render an observation's open ports as "proto/port" tokens.
QString portsSummary(const QJsonObject& state) {
    QStringList parts;
    for (const QJsonValue& v : state.value("open_ports").toArray()) {
        const QJsonObject p = v.toObject();
        parts << QStringLiteral("%1/%2").arg(p.value("proto").toString(),
                                             QString::number(p.value("port").toInt()));
    }
    return parts.isEmpty() ? QStringLiteral("-") : parts.join(", ");
}

// Render the TLS/web deep-inspection findings (F-016/F-017) as themed HTML rows
// for the detail pane (tier 3): accent-coloured "TLS/Web :port" headers, indented
// detail, and amber-highlighted warnings. Empty string if there's nothing to show.
QString inspectionText(const QJsonObject& state) {
    const QString accent = QApplication::palette().color(QPalette::Link).name();
    const QString muted = QApplication::palette().color(QPalette::PlaceholderText).name();
    const QString warn = QStringLiteral("#e0913f");
    const auto header = [&accent](const QString& label, const QString& rest) {
        return QStringLiteral("<div style='margin-top:4px'><b style='color:%1'>%2</b>&nbsp;&nbsp;%3</div>")
            .arg(accent, label.toHtmlEscaped(), rest.toHtmlEscaped());
    };
    const auto detail = [&muted](const QString& text) {
        return QStringLiteral("<div style='margin-left:16px;color:%1'>%2</div>")
            .arg(muted, text.toHtmlEscaped());
    };
    const auto warning = [&warn](const QString& text) {
        return QStringLiteral("<div style='margin-left:16px;color:%1'>&#9888; %2</div>")
            .arg(warn, text.toHtmlEscaped());
    };

    QString html;
    for (const QJsonValue& v : state.value("open_ports").toArray()) {
        const QJsonObject p = v.toObject();
        const int port = p.value("port").toInt();
        const QJsonObject tls = p.value("tls").toObject();
        if (!tls.isEmpty()) {
            QStringList protos;
            for (const QJsonValue& pv : tls.value("protocols").toArray()) {
                protos << pv.toString();
            }
            html += header(QStringLiteral("TLS :%1").arg(port), protos.join(QStringLiteral(", ")));
            QStringList weak;
            for (const QJsonValue& wv : tls.value("weak_ciphers").toArray()) {
                weak << wv.toString();
            }
            if (!weak.isEmpty()) {
                html += warning(QStringLiteral("weak ciphers: %1").arg(weak.join(QStringLiteral(", "))));
            }
            const QString subj = tls.value("cert_subject").toString();
            if (!subj.isEmpty()) {
                html += detail(QStringLiteral("cert: %1").arg(subj));
            }
            const QJsonValue notAfter = tls.value("cert_not_after");
            if (notAfter.isDouble()) {
                const QDateTime exp = QDateTime::fromSecsSinceEpoch(notAfter.toInteger(), Qt::UTC);
                html += detail(QStringLiteral("expires: %1").arg(exp.toString(QStringLiteral("yyyy-MM-dd"))));
            }
            for (const QJsonValue& fv : tls.value("findings").toArray()) {
                html += warning(fv.toString());
            }
        }
        const QJsonArray tech = p.value("tech").toArray();
        if (!tech.isEmpty()) {
            QStringList names;
            for (const QJsonValue& tv : tech) {
                const QJsonObject t = tv.toObject();
                const QString name = t.value("name").toString();
                const QString ver = t.value("version").toString();
                names << (ver.isEmpty() ? name : QStringLiteral("%1 %2").arg(name, ver));
            }
            html += header(QStringLiteral("Web :%1").arg(port), names.join(QStringLiteral(", ")));
        }
    }
    return html;
}

QString orDash(const QJsonValue& v) {
    return (v.isNull() || v.isUndefined()) ? QStringLiteral("-") : v.toString();
}

// A non-editable item whose sort key is numeric (for the ID / Obs columns).
QStandardItem* numericItem(int value) {
    auto* item = new QStandardItem;
    item->setData(value, Qt::DisplayRole);
    item->setEditable(false);
    return item;
}

QStandardItem* textItem(const QString& text) {
    auto* item = new QStandardItem(text);
    item->setEditable(false);
    // Tooltip = full text, so a column elided to fit still reveals its content on
    // hover (the inventory's Services/Tags cells can be long).
    item->setToolTip(text);
    return item;
}

// Saved views (F-030) persist as a QSettings array of {name, pattern} — an array
// (not name-keyed values) so a view name may contain any character.
QList<QPair<QString, QString>> loadUserViews() {
    QList<QPair<QString, QString>> views;
    QSettings settings;
    const int n = settings.beginReadArray(QStringLiteral("savedviews"));
    for (int i = 0; i < n; ++i) {
        settings.setArrayIndex(i);
        const QString name = settings.value(QStringLiteral("name")).toString();
        if (!name.isEmpty()) {
            views.append({name, settings.value(QStringLiteral("pattern")).toString()});
        }
    }
    settings.endArray();
    return views;
}

void saveUserViews(const QList<QPair<QString, QString>>& views) {
    QSettings settings;
    settings.remove(QStringLiteral("savedviews")); // clear stale entries first
    settings.beginWriteArray(QStringLiteral("savedviews"));
    for (int i = 0; i < views.size(); ++i) {
        settings.setArrayIndex(i);
        settings.setValue(QStringLiteral("name"), views.at(i).first);
        settings.setValue(QStringLiteral("pattern"), views.at(i).second);
    }
    settings.endArray();
}

// Roles carried on each combo item: the filter pattern, and the view kind.
constexpr int kPatternRole = Qt::UserRole;
constexpr int kKindRole = Qt::UserRole + 1;
} // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle(QStringLiteral("Pontus — asset inventory"));
    resize(1100, 650);

    QMenu* fileMenu = menuBar()->addMenu(QStringLiteral("&File"));
    QAction* openAct = fileMenu->addAction(QStringLiteral("&Open database…"));
    openAct->setShortcut(QKeySequence::Open);
    connect(openAct, &QAction::triggered, this, &MainWindow::onOpen);
    QAction* refreshAct = fileMenu->addAction(QStringLiteral("&Refresh"));
    refreshAct->setShortcut(QKeySequence::Refresh);
    connect(refreshAct, &QAction::triggered, this, &MainWindow::onRefresh);
    QAction* exportAct = fileMenu->addAction(QStringLiteral("&Export latest scan…"));
    exportAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+E")));
    connect(exportAct, &QAction::triggered, this, &MainWindow::onExport);
    fileMenu->addSeparator();
    QAction* quitAct = fileMenu->addAction(QStringLiteral("&Quit"));
    quitAct->setShortcut(QKeySequence::Quit);
    connect(quitAct, &QAction::triggered, this, &QWidget::close);

    QMenu* scanMenu = menuBar()->addMenu(QStringLiteral("&Scan"));
    QAction* newScanAct = scanMenu->addAction(QStringLiteral("&New scan…"));
    newScanAct->setShortcut(QKeySequence::New);
    connect(newScanAct, &QAction::triggered, this, &MainWindow::onNewScan);
    QAction* deepScanAct = scanMenu->addAction(QStringLiteral("&Deep scan…"));
    connect(deepScanAct, &QAction::triggered, this, &MainWindow::onDeepScan);
    scanMenu->addSeparator();
    QAction* listenAct = scanMenu->addAction(QStringLiteral("&Passive listen…"));
    connect(listenAct, &QAction::triggered, this, &MainWindow::onPassiveListen);
    QAction* ctAct = scanMenu->addAction(QStringLiteral("&Certificate-transparency discovery…"));
    connect(ctAct, &QAction::triggered, this, &MainWindow::onCtDiscovery);

    // Read-only network diagnostics that shell out to the CLI (F-039/F-041).
    QMenu* toolsMenu = menuBar()->addMenu(QStringLiteral("&Tools"));
    QAction* traceAct = toolsMenu->addAction(QStringLiteral("&Traceroute…"));
    connect(traceAct, &QAction::triggered, this, &MainWindow::onTraceroute);
    QAction* dnsAct = toolsMenu->addAction(QStringLiteral("&DNS hygiene…"));
    connect(dnsAct, &QAction::triggered, this, &MainWindow::onDnsHygiene);

    QMenu* viewMenu = menuBar()->addMenu(QStringLiteral("&View"));
    QAction* paletteAct = viewMenu->addAction(QStringLiteral("&Command palette…"));
    paletteAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+P")));
    connect(paletteAct, &QAction::triggered, this, &MainWindow::onCommandPalette);
    viewMenu->addSeparator();
    QAction* overviewAct = viewMenu->addAction(QStringLiteral("&Overview dashboard…"));
    overviewAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+B")));
    connect(overviewAct, &QAction::triggered, this, &MainWindow::onOverview);
    QAction* timelineAct = viewMenu->addAction(QStringLiteral("Time-&travel…"));
    timelineAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+M")));
    connect(timelineAct, &QAction::triggered, this, &MainWindow::onTimeline);
    viewMenu->addSeparator();
    QAction* diffAct = viewMenu->addAction(QStringLiteral("&Drift / diff…"));
    diffAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+D")));
    connect(diffAct, &QAction::triggered, this, &MainWindow::onDiff);
    QAction* heatmapAct = viewMenu->addAction(QStringLiteral("Service &heatmap…"));
    heatmapAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+H")));
    connect(heatmapAct, &QAction::triggered, this, &MainWindow::onHeatmap);
    QAction* topologyAct = viewMenu->addAction(QStringLiteral("&Topology…"));
    topologyAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+T")));
    connect(topologyAct, &QAction::triggered, this, &MainWindow::onTopology);
    QAction* riskAct = viewMenu->addAction(QStringLiteral("&Risk / vulnerabilities…"));
    riskAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+R")));
    connect(riskAct, &QAction::triggered, this, &MainWindow::onRisk);
    QAction* findingsAct = viewMenu->addAction(QStringLiteral("Plugin &findings…"));
    findingsAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+F")));
    connect(findingsAct, &QAction::triggered, this, &MainWindow::onFindings);
    QAction* certsAct = viewMenu->addAction(QStringLiteral("&Certificates…"));
    connect(certsAct, &QAction::triggered, this, &MainWindow::onCerts);
    QAction* availAct = viewMenu->addAction(QStringLiteral("&Availability & latency…"));
    connect(availAct, &QAction::triggered, this, &MainWindow::onAvailability);
    QAction* netCfgAct = viewMenu->addAction(QStringLiteral("&Local network config…"));
    netCfgAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+L")));
    connect(netCfgAct, &QAction::triggered, this, &MainWindow::onNetConfig);
    QAction* registryAct = viewMenu->addAction(QStringLiteral("&Plugin registry…"));
    connect(registryAct, &QAction::triggered, this, &MainWindow::onRegistry);

    // Theme submenu (interface polish): Dark / Light / System, persisted.
    viewMenu->addSeparator();
    QMenu* themeMenu = viewMenu->addMenu(QStringLiteral("&Theme"));
    auto* themeGroup = new QActionGroup(this);
    themeGroup->setExclusive(true);
    const QString activeTheme = theme::ThemeManager::instance().currentId();
    for (const theme::ThemeInfo& t : theme::ThemeManager::instance().themes()) {
        QAction* act = themeMenu->addAction(t.name);
        act->setCheckable(true);
        act->setChecked(t.id == activeTheme);
        themeGroup->addAction(act);
        connect(act, &QAction::triggered, this,
                [id = t.id] { theme::ThemeManager::instance().setTheme(id); });
    }

    // Density submenu (tier 4): Comfortable / Compact row heights, persisted.
    QMenu* densityMenu = viewMenu->addMenu(QStringLiteral("&Density"));
    auto* densityGroup = new QActionGroup(this);
    densityGroup->setExclusive(true);
    QString activeDensity;
    {
        QSettings s;
        s.beginGroup(QStringLiteral("appearance"));
        activeDensity = s.value(QStringLiteral("density"), QStringLiteral("comfortable")).toString();
        s.endGroup();
    }
    for (const auto& d : {std::pair{QStringLiteral("Comfortable"), QStringLiteral("comfortable")},
                          std::pair{QStringLiteral("Compact"), QStringLiteral("compact")}}) {
        QAction* act = densityMenu->addAction(d.first);
        act->setCheckable(true);
        act->setChecked(d.second == activeDensity);
        densityGroup->addAction(act);
        connect(act, &QAction::triggered, this, [this, id = d.second] {
            QSettings s;
            s.beginGroup(QStringLiteral("appearance"));
            s.setValue(QStringLiteral("density"), id);
            s.endGroup();
            applyDensity(id);
        });
    }

    // Standard icons on the common File/Scan actions (no bundled assets).
    QStyle* st = style();
    openAct->setIcon(st->standardIcon(QStyle::SP_DirOpenIcon));
    refreshAct->setIcon(st->standardIcon(QStyle::SP_BrowserReload));
    exportAct->setIcon(st->standardIcon(QStyle::SP_DialogSaveButton));
    quitAct->setIcon(st->standardIcon(QStyle::SP_DialogCloseButton));
    newScanAct->setIcon(st->standardIcon(QStyle::SP_FileDialogNewFolder));

    QMenu* helpMenu = menuBar()->addMenu(QStringLiteral("&Help"));
    QAction* manualAct = helpMenu->addAction(QStringLiteral("&Manual"));
    manualAct->setShortcut(QKeySequence::HelpContents); // F1
    manualAct->setIcon(st->standardIcon(QStyle::SP_DialogHelpButton));
    connect(manualAct, &QAction::triggered, this, &MainWindow::onManual);
    QAction* aboutAct = helpMenu->addAction(QStringLiteral("&About Pontus…"));
    aboutAct->setIcon(st->standardIcon(QStyle::SP_MessageBoxInformation));
    connect(aboutAct, &QAction::triggered, this, &MainWindow::onAbout);

    // Left: filter box over the asset table (the F-029 workhorse, first cut).
    filter_ = new QLineEdit;
    filter_->setPlaceholderText(QStringLiteral("Filter assets… (identity, hostname, IP, service, tag, owner)"));
    connect(filter_, &QLineEdit::textChanged, this, &MainWindow::onFilterChanged);

    // Saved views / smart filters (F-030): a reusable, named filter set. Built-in
    // views plus the user's own, persisted in QSettings across sessions.
    views_ = new QComboBox;
    views_->setToolTip(QStringLiteral("Saved views — apply a reusable filter"));
    connect(views_, &QComboBox::currentIndexChanged, this, &MainWindow::onViewSelected);
    auto* saveViewBtn = new QPushButton(QStringLiteral("Save view…"));
    saveViewBtn->setToolTip(QStringLiteral("Save the current filter as a named view"));
    connect(saveViewBtn, &QPushButton::clicked, this, &MainWindow::onSaveView);
    deleteViewBtn_ = new QPushButton(QStringLiteral("Delete"));
    deleteViewBtn_->setToolTip(QStringLiteral("Delete the selected saved view"));
    deleteViewBtn_->setEnabled(false);
    connect(deleteViewBtn_, &QPushButton::clicked, this, &MainWindow::onDeleteView);
    auto* viewsRow = new QWidget;
    auto* viewsLayout = new QHBoxLayout(viewsRow);
    viewsLayout->setContentsMargins(0, 0, 0, 0);
    viewsLayout->addWidget(new QLabel(QStringLiteral("View:")));
    viewsLayout->addWidget(views_, 1);
    viewsLayout->addWidget(saveViewBtn);
    viewsLayout->addWidget(deleteViewBtn_);
    reloadViews();

    model_ = new QStandardItemModel(this);
    model_->setHorizontalHeaderLabels(kColumns);
    proxy_ = new QSortFilterProxyModel(this);
    proxy_->setSourceModel(model_);
    proxy_->setFilterCaseSensitivity(Qt::CaseInsensitive);
    proxy_->setFilterKeyColumn(-1); // match against every column

    table_ = new QTableView;
    table_->setModel(proxy_);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setSortingEnabled(true);
    table_->setWordWrap(false);
    table_->setTextElideMode(Qt::ElideRight); // long cells elide instead of overflowing
    table_->setAlternatingRowColors(true);
    table_->verticalHeader()->setVisible(false);
    table_->verticalHeader()->setDefaultSectionSize(26); // a little breathing room per row
    // Most columns hug their content; the free-text ones (Services/Tags) and the
    // long timestamp get capped interactive widths and elide, so identity columns
    // stay visible instead of being pushed off-screen (was the cramped-table bug).
    auto* hh = table_->horizontalHeader();
    hh->setSectionResizeMode(QHeaderView::ResizeToContents);
    hh->setSectionResizeMode(7, QHeaderView::Interactive);  // Services
    hh->setSectionResizeMode(10, QHeaderView::Interactive); // Tags
    hh->setSectionResizeMode(12, QHeaderView::Interactive); // Last seen
    hh->setStretchLastSection(false);
    hh->setHighlightSections(false);
    hh->resizeSection(7, 240);
    hh->resizeSection(10, 150);
    hh->resizeSection(12, 175);
    table_->setItemDelegateForColumn(8, new PillDelegate(this)); // Status → pill
    connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged,
            this, &MainWindow::onSelectionChanged);

    auto* leftBox = new QWidget;
    auto* leftLayout = new QVBoxLayout(leftBox);
    leftLayout->setContentsMargins(0, 0, 0, 0);
    leftLayout->setSpacing(6);
    leftLayout->addWidget(viewsRow);
    leftLayout->addWidget(filter_);
    leftLayout->addWidget(table_);

    // Right: detail pane — selected asset's observation history.
    detailHeader_ = new QLabel(QStringLiteral("Select an asset"));
    detailHeader_->setObjectName(QStringLiteral("assetTitle")); // styled by the theme QSS
    macLabel_ = new QLabel;
    macLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    enrichLabel_ = new QLabel; // ASN/owner/country/cloud (F-027); hidden until enriched
    enrichLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    enrichLabel_->setWordWrap(true);
    enrichLabel_->hide();
    osLabel_ = new QLabel; // reconciled OS + evidence (F-040); hidden until signals exist
    osLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    osLabel_->setWordWrap(true);
    osLabel_->setToolTip(QStringLiteral("Reconciled OS — every collected signal merged"));
    osLabel_->hide();
    history_ = new QTableWidget;
    history_->setColumnCount(6);
    history_->setHorizontalHeaderLabels({"Observed at", "Scan", "IP", "Up", "OS", "Open ports"});
    history_->verticalHeader()->setVisible(false);
    history_->setWordWrap(false);
    history_->setTextElideMode(Qt::ElideRight);
    history_->setAlternatingRowColors(true);
    history_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    history_->setSelectionMode(QAbstractItemView::NoSelection);
    // Scan/IP/Up/OS hug content; the long timestamp is capped-interactive. The
    // "Open ports" list sizes to its full content so the table can scroll
    // horizontally to reveal the whole list (unlike the inventory, which elides).
    auto* hHead = history_->horizontalHeader();
    hHead->setSectionResizeMode(QHeaderView::ResizeToContents);
    hHead->setSectionResizeMode(0, QHeaderView::Interactive); // Observed at
    hHead->setStretchLastSection(false);
    hHead->setHighlightSections(false);
    hHead->resizeSection(0, 155);
    history_->setItemDelegateForColumn(3, new PillDelegate(this)); // Up → pill

    // Deep-inspection findings (TLS/web, F-016/F-017) for the latest observation.
    inspection_ = new QTextEdit;
    inspection_->setReadOnly(true);
    inspection_->setPlaceholderText(
        QStringLiteral("TLS / web findings for the latest observation (scan with --inspect)"));

    // Annotation editor (F-032): tags/owner/note on the durable asset. Disabled
    // until an asset is selected.
    tagsEdit_ = new QLineEdit;
    tagsEdit_->setPlaceholderText(QStringLiteral("comma-separated tags"));
    ownerEdit_ = new QLineEdit;
    ownerEdit_->setPlaceholderText(QStringLiteral("owner"));
    noteEdit_ = new QLineEdit;
    noteEdit_->setPlaceholderText(QStringLiteral("note"));
    saveAnnBtn_ = new QPushButton(QStringLiteral("Save"));
    connect(saveAnnBtn_, &QPushButton::clicked, this, &MainWindow::onSaveAnnotation);
    auto* annForm = new QFormLayout;
    annForm->setContentsMargins(0, 0, 0, 0);
    annForm->addRow(QStringLiteral("Tags"), tagsEdit_);
    annForm->addRow(QStringLiteral("Owner"), ownerEdit_);
    annForm->addRow(QStringLiteral("Note"), noteEdit_);
    annForm->addRow(QString(), saveAnnBtn_);
    auto* annBox = new QGroupBox(QStringLiteral("Annotations"));
    annBox->setLayout(annForm);
    for (QWidget* w : {static_cast<QWidget*>(tagsEdit_), static_cast<QWidget*>(ownerEdit_),
                       static_cast<QWidget*>(noteEdit_), static_cast<QWidget*>(saveAnnBtn_)}) {
        w->setEnabled(false);
    }

    // Per-asset risk timeline (F-034): risk/exposure charted across scans.
    riskTimeline_ = new RiskTimelineWidget;

    auto* rightBox = new QGroupBox(QStringLiteral("Asset detail"));
    auto* rightLayout = new QVBoxLayout(rightBox);
    rightLayout->setSpacing(8);
    rightLayout->addWidget(detailHeader_);
    rightLayout->addWidget(macLabel_);
    rightLayout->addWidget(osLabel_);
    rightLayout->addWidget(enrichLabel_);
    rightLayout->addWidget(annBox);
    rightLayout->addWidget(history_, 3);
    auto* riskHeading = new QLabel(QStringLiteral("Risk timeline (hover a bar)"));
    riskHeading->setObjectName(QStringLiteral("sectionHeading"));
    rightLayout->addWidget(riskHeading);
    rightLayout->addWidget(riskTimeline_);
    auto* inspHeading = new QLabel(QStringLiteral("Deep inspection (latest)"));
    inspHeading->setObjectName(QStringLiteral("sectionHeading"));
    rightLayout->addWidget(inspHeading);
    rightLayout->addWidget(inspection_, 1);

    splitter_ = new QSplitter;
    splitter_->addWidget(leftBox);
    splitter_->addWidget(rightBox);
    splitter_->setStretchFactor(0, 3);
    splitter_->setStretchFactor(1, 2);
    splitter_->setHandleWidth(6);
    splitter_->setChildrenCollapsible(false);

    // A margin around the whole split so nothing butts against the window edge.
    auto* central = new QWidget;
    auto* centralLayout = new QVBoxLayout(central);
    centralLayout->setContentsMargins(8, 8, 8, 8);
    centralLayout->addWidget(splitter_);
    setCentralWidget(central);

    // Restore persisted layout (splitter + inventory column sizes) and density (tier 4).
    QSettings layout;
    layout.beginGroup(QStringLiteral("layout"));
    const QByteArray splitterState = layout.value(QStringLiteral("splitter")).toByteArray();
    if (!splitterState.isEmpty()) {
        splitter_->restoreState(splitterState);
    }
    const QByteArray headerState = layout.value(QStringLiteral("columns")).toByteArray();
    if (!headerState.isEmpty()) {
        table_->horizontalHeader()->restoreState(headerState);
    }
    layout.endGroup();
    QSettings appearance;
    appearance.beginGroup(QStringLiteral("appearance"));
    applyDensity(appearance.value(QStringLiteral("density"), QStringLiteral("comfortable")).toString());
    appearance.endGroup();

    statusBar()->showMessage(QStringLiteral("No database open — File ▸ Open database…"));
}

void MainWindow::openDatabase(const QString& path) {
    if (path.isEmpty()) {
        return;
    }
    if (!client_.open(path)) {
        statusBar()->showMessage(QStringLiteral("Failed to open %1").arg(path));
        return;
    }
    setWindowTitle(QStringLiteral("Pontus — %1").arg(path));
    reload();
}

void MainWindow::onOpen() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Open Pontus database"), QString(),
        QStringLiteral("Pontus store (*.db);;All files (*)"));
    openDatabase(path);
}

void MainWindow::onRefresh() {
    if (client_.isOpen()) {
        reload();
    }
}

void MainWindow::onNewScan() {
    const QString cli = findPontusCli();
    const QString defaultDb = client_.isOpen() ? client_.dbPath() : QStringLiteral("pontus.db");
    ScanDialog dialog(cli, defaultDb, this);
    dialog.exec();
    // If a scan completed, open/reload the store it wrote into.
    const QString scanned = dialog.scannedDatabase();
    if (!scanned.isEmpty()) {
        openDatabase(scanned);
    }
}

void MainWindow::onDeepScan() {
    // Same dialog, opened in deep-scan mode (F-038).
    const QString cli = findPontusCli();
    const QString defaultDb = client_.isOpen() ? client_.dbPath() : QStringLiteral("pontus.db");
    ScanDialog dialog(cli, defaultDb, this);
    dialog.presetDeep();
    dialog.exec();
    const QString scanned = dialog.scannedDatabase();
    if (!scanned.isEmpty()) {
        openDatabase(scanned);
    }
}

void MainWindow::onPassiveListen() {
    // Passive host discovery (F-047): listen for mDNS/SSDP announcements and seed
    // in-scope announcers as assets. Shells out to `pontus-cli listen --add`.
    const QString db = client_.isOpen() ? client_.dbPath() : QStringLiteral("pontus.db");
    ToolDialog dialog(
        QStringLiteral("Passive listen"), findPontusCli(),
        QStringLiteral("Listen-only discovery: joins the mDNS/SSDP multicast groups and seeds the "
                       "hosts that announce themselves (scope defaults to your local subnets). No "
                       "active scan — near-zero packets sent (F-047, D-013)."),
        {
            {QStringLiteral("duration"), QStringLiteral("Duration"), QStringLiteral("e.g. 30s, 2m"),
             QStringLiteral("30s"), true},
            {QStringLiteral("scope"), QStringLiteral("Scope"),
             QStringLiteral("optional — defaults to your local subnets"), QString(), false},
            {QStringLiteral("db"), QStringLiteral("Database"), QString(), db, true},
        },
        [](const QMap<QString, QString>& v) {
            QStringList args{QStringLiteral("listen"), QStringLiteral("--duration"),
                             v.value(QStringLiteral("duration")), QStringLiteral("--add"),
                             QStringLiteral("--db"), v.value(QStringLiteral("db"))};
            if (!v.value(QStringLiteral("scope")).isEmpty()) {
                args << QStringLiteral("--scope") << v.value(QStringLiteral("scope"));
            }
            return args;
        },
        QStringLiteral("Listen"), /*mutatesStore=*/true, this);
    dialog.exec();
    if (!dialog.mutatedDatabase().isEmpty()) {
        openDatabase(dialog.mutatedDatabase());
    }
}

void MainWindow::onCtDiscovery() {
    // Certificate-transparency discovery (F-043): seed a domain's CT-logged
    // hostnames that resolve into scope. Shells out to `pontus-cli ct --add`.
    const QString db = client_.isOpen() ? client_.dbPath() : QStringLiteral("pontus.db");
    ToolDialog dialog(
        QStringLiteral("Certificate-transparency discovery"), findPontusCli(),
        QStringLiteral("Discovers a domain's hostnames from public certificate-transparency logs "
                       "(crt.sh) and seeds the in-scope ones as assets to scan later. Sends no "
                       "packet to the target (F-043)."),
        {
            {QStringLiteral("domain"), QStringLiteral("Domain"), QStringLiteral("e.g. example.com"),
             QString(), true},
            {QStringLiteral("scope"), QStringLiteral("Scope"),
             QStringLiteral("optional — defaults to the domain's own address(es)"), QString(), false},
            {QStringLiteral("db"), QStringLiteral("Database"), QString(), db, true},
        },
        [](const QMap<QString, QString>& v) {
            QStringList args{QStringLiteral("ct"), v.value(QStringLiteral("domain")),
                             QStringLiteral("--add"), QStringLiteral("--db"),
                             v.value(QStringLiteral("db"))};
            if (!v.value(QStringLiteral("scope")).isEmpty()) {
                args << QStringLiteral("--scope") << v.value(QStringLiteral("scope"));
            }
            return args;
        },
        QStringLiteral("Discover"), /*mutatesStore=*/true, this);
    dialog.exec();
    if (!dialog.mutatedDatabase().isEmpty()) {
        openDatabase(dialog.mutatedDatabase());
    }
}

void MainWindow::onTraceroute() {
    // Standalone traceroute with per-hop RTTs + AS-path (F-039). Read-only.
    ToolDialog dialog(
        QStringLiteral("Traceroute"), findPontusCli(),
        QStringLiteral("Traces the network path to a host with per-hop round-trip times and the "
                       "AS/owner of each responding hop. Scope-enforced (defaults to the target)."),
        {
            {QStringLiteral("target"), QStringLiteral("Target"),
             QStringLiteral("host, IP or URL — IPv4/IPv6"), QString(), true},
            {QStringLiteral("scope"), QStringLiteral("Scope"),
             QStringLiteral("optional — defaults to the target"), QString(), false},
        },
        [](const QMap<QString, QString>& v) {
            QStringList args{QStringLiteral("traceroute"), v.value(QStringLiteral("target"))};
            if (!v.value(QStringLiteral("scope")).isEmpty()) {
                args << QStringLiteral("--scope") << v.value(QStringLiteral("scope"));
            }
            return args;
        },
        QStringLiteral("Trace"), /*mutatesStore=*/false, this);
    dialog.exec();
}

void MainWindow::onDnsHygiene() {
    // DNS enumeration + hygiene checks (F-041). Read-only.
    ToolDialog dialog(
        QStringLiteral("DNS hygiene"), findPontusCli(),
        QStringLiteral("Enumerates a domain's records + DNSSEC status, then checks its nameservers "
                       "for a zone-transfer (AXFR) or open-resolver misconfiguration. The probed "
                       "servers are scope-enforced (F-041)."),
        {
            {QStringLiteral("domain"), QStringLiteral("Domain"), QStringLiteral("e.g. example.com"),
             QString(), true},
            {QStringLiteral("server"), QStringLiteral("Server"),
             QStringLiteral("optional — a specific DNS server to query/probe"), QString(), false},
            {QStringLiteral("scope"), QStringLiteral("Scope"),
             QStringLiteral("optional — defaults to the domain's nameservers"), QString(), false},
        },
        [](const QMap<QString, QString>& v) {
            QStringList args{QStringLiteral("dns"), v.value(QStringLiteral("domain"))};
            if (!v.value(QStringLiteral("server")).isEmpty()) {
                args << QStringLiteral("--server") << v.value(QStringLiteral("server"));
            }
            if (!v.value(QStringLiteral("scope")).isEmpty()) {
                args << QStringLiteral("--scope") << v.value(QStringLiteral("scope"));
            }
            return args;
        },
        QStringLiteral("Check"), /*mutatesStore=*/false, this);
    dialog.exec();
}

void MainWindow::onDiff() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    DiffDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::onHeatmap() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    HeatmapDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::onTopology() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    TopologyDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::onRisk() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    RiskDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::onOverview() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    // Modeless so the user can click through several views while it stays open —
    // the inventory behind it updates live, and Close (or reopening) dismisses it.
    auto* dialog = new OverviewDialog(&client_, this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    // Drill-through: a clicked figure applies its filter to the inventory.
    connect(dialog, &OverviewDialog::drillTo, this, [this](const QString& filter) {
        filter_->setText(filter);
    });
    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void MainWindow::onTimeline() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    TimelineDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::selectAssetRow(long long assetId) {
    for (int r = 0; r < proxy_->rowCount(); ++r) {
        const QModelIndex src = proxy_->mapToSource(proxy_->index(r, 0));
        if (model_->item(src.row(), 0)->data(Qt::DisplayRole).toLongLong() == assetId) {
            table_->selectRow(r);
            table_->scrollTo(proxy_->index(r, 0), QAbstractItemView::PositionAtCenter);
            table_->setFocus();
            return;
        }
    }
}

void MainWindow::onCommandPalette() {
    QList<PaletteCommand> commands;
    const auto add = [&commands](const QString& title, const QString& hint, std::function<void()> run) {
        commands.append({title, hint, std::move(run)});
    };

    // Actions.
    add(QStringLiteral("New scan…"), QStringLiteral("action"), [this] { onNewScan(); });
    add(QStringLiteral("Deep scan…"), QStringLiteral("action"), [this] { onDeepScan(); });
    add(QStringLiteral("Passive listen…"), QStringLiteral("action"), [this] { onPassiveListen(); });
    add(QStringLiteral("Certificate-transparency discovery…"), QStringLiteral("action"), [this] { onCtDiscovery(); });
    add(QStringLiteral("Traceroute…"), QStringLiteral("action"), [this] { onTraceroute(); });
    add(QStringLiteral("DNS hygiene…"), QStringLiteral("action"), [this] { onDnsHygiene(); });
    add(QStringLiteral("Open database…"), QStringLiteral("action"), [this] { onOpen(); });
    add(QStringLiteral("Refresh"), QStringLiteral("action"), [this] { onRefresh(); });
    add(QStringLiteral("Export latest scan…"), QStringLiteral("action"), [this] { onExport(); });

    // Views.
    add(QStringLiteral("Overview dashboard…"), QStringLiteral("view"), [this] { onOverview(); });
    add(QStringLiteral("Time-travel…"), QStringLiteral("view"), [this] { onTimeline(); });
    add(QStringLiteral("Drift / diff…"), QStringLiteral("view"), [this] { onDiff(); });
    add(QStringLiteral("Service heatmap…"), QStringLiteral("view"), [this] { onHeatmap(); });
    add(QStringLiteral("Topology…"), QStringLiteral("view"), [this] { onTopology(); });
    add(QStringLiteral("Risk / vulnerabilities…"), QStringLiteral("view"), [this] { onRisk(); });
    add(QStringLiteral("Plugin findings…"), QStringLiteral("view"), [this] { onFindings(); });
    add(QStringLiteral("Certificates…"), QStringLiteral("view"), [this] { onCerts(); });
    add(QStringLiteral("Availability & latency…"), QStringLiteral("view"), [this] { onAvailability(); });
    add(QStringLiteral("Local network config…"), QStringLiteral("view"), [this] { onNetConfig(); });
    add(QStringLiteral("Plugin registry…"), QStringLiteral("view"), [this] { onRegistry(); });

    // Filters: clear, built-in smart filters, and the user's saved views. Applying
    // one selects it in the View combo (which applies its filter).
    add(QStringLiteral("Filter: all assets"), QStringLiteral("filter"), [this] { filter_->clear(); });
    const auto applyView = [this](const QString& name) { views_->setCurrentText(name); };
    for (const auto& v : kBuiltinViews) {
        add(QStringLiteral("Filter: %1").arg(v.first), QStringLiteral("filter"),
            [applyView, name = v.first] { applyView(name); });
    }
    for (const auto& v : loadUserViews()) {
        add(QStringLiteral("Filter: %1").arg(v.first), QStringLiteral("saved view"),
            [applyView, name = v.first] { applyView(name); });
    }

    // Jump to an asset: clear any filter so the row is visible, then select it.
    for (const QJsonValue& v : client_.assets()) {
        const QJsonObject a = v.toObject();
        const long long id = a.value("id").toInt();
        const QString identity = a.value("identity_value").toString();
        const QString ip = orDash(a.value("last_ip"));
        add(QStringLiteral("Go to asset: %1").arg(identity),
            ip == QStringLiteral("-") ? QStringLiteral("asset") : ip, [this, id] {
                filter_->clear();
                selectAssetRow(id);
            });
    }

    CommandPalette palette(commands, this);
    if (palette.exec() == QDialog::Accepted) {
        const int idx = palette.chosenIndex();
        if (idx >= 0 && idx < commands.size() && commands.at(idx).run) {
            commands.at(idx).run(); // run after the palette closes (no stacked dialogs)
        }
    }
}

void MainWindow::onFindings() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    FindingsDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::onCerts() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    CertsDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::onAvailability() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    AvailabilityDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::onExport() {
    if (!client_.isOpen()) {
        statusBar()->showMessage(QStringLiteral("Open a database first."));
        return;
    }
    const QJsonArray scans = client_.scans(1); // newest first
    if (scans.isEmpty()) {
        statusBar()->showMessage(QStringLiteral("No scans to export."));
        return;
    }
    const long long scanId = scans.first().toObject().value("id").toInt();

    // A name filter → its file extension, so we can keep the filename's suffix in
    // step with the selected filter.
    const auto extForFilter = [](const QString& f) -> QString {
        if (f.startsWith(QLatin1String("JSON"))) return QStringLiteral("json");
        if (f.startsWith(QLatin1String("SARIF"))) return QStringLiteral("sarif");
        if (f.startsWith(QLatin1String("CSV"))) return QStringLiteral("csv");
        return QStringLiteral("html");
    };

    QFileDialog dialog(this, QStringLiteral("Export latest scan (#%1)").arg(scanId));
    dialog.setAcceptMode(QFileDialog::AcceptSave);
    dialog.setNameFilters({QStringLiteral("HTML report (*.html)"), QStringLiteral("JSON (*.json)"),
                           QStringLiteral("SARIF 2.1 (*.sarif)"), QStringLiteral("CSV (*.csv)")});
    dialog.selectFile(QStringLiteral("pontus-report.html"));
    // When the user changes the filter, rewrite the filename's extension to match.
    connect(&dialog, &QFileDialog::filterSelected, &dialog, [&dialog, &extForFilter](const QString& f) {
        const QString files = dialog.selectedFiles().value(0);
        QString base = QFileInfo(files).completeBaseName();
        if (base.isEmpty()) {
            base = QStringLiteral("pontus-report");
        }
        dialog.selectFile(base + QLatin1Char('.') + extForFilter(f));
    });

    if (dialog.exec() != QDialog::Accepted) {
        return; // cancelled
    }
    const QString path = dialog.selectedFiles().value(0);
    if (path.isEmpty()) {
        return;
    }

    // Format follows the actual file extension (robust regardless of the filter),
    // defaulting to HTML.
    const QString suffix = QFileInfo(path).suffix().toLower();
    QString format = QStringLiteral("html");
    if (suffix == QLatin1String("json")) {
        format = QStringLiteral("json");
    } else if (suffix == QLatin1String("sarif")) {
        format = QStringLiteral("sarif");
    } else if (suffix == QLatin1String("csv")) {
        format = QStringLiteral("csv");
    }

    const QString text = client_.exportScan(scanId, format);
    if (text.isEmpty()) {
        statusBar()->showMessage(QStringLiteral("Export failed."));
        return;
    }
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        statusBar()->showMessage(QStringLiteral("Could not write %1").arg(path));
        return;
    }
    file.write(text.toUtf8());
    file.close();
    statusBar()->showMessage(QStringLiteral("Exported scan %1 to %2").arg(scanId).arg(path));
}

void MainWindow::onNetConfig() {
    // Local config is "self" info — no store needed, so this works without an
    // open database.
    NetConfigDialog dialog(&client_, this);
    dialog.exec();
}

void MainWindow::onRegistry() {
    // The registry is fetched + verified over the network — no store needed.
    RegistryDialog dialog(&client_, this);
    dialog.exec();
}

QString MainWindow::findPontusCli() const {
    const QString fromEnv = qEnvironmentVariable("PONTUS_CLI");
    if (!fromEnv.isEmpty() && QFileInfo(fromEnv).isExecutable()) {
        return fromEnv;
    }
    const QString appDir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        appDir + QStringLiteral("/pontus-cli"),                          // installed alongside
        appDir + QStringLiteral("/../../target/debug/pontus-cli"),       // dev: gui/build → target
        appDir + QStringLiteral("/../../target/release/pontus-cli"),
    };
    for (const QString& candidate : candidates) {
        const QFileInfo info(candidate);
        if (info.isExecutable()) {
            return info.absoluteFilePath();
        }
    }
    return QStandardPaths::findExecutable(QStringLiteral("pontus-cli"));
}

QString MainWindow::findManual() const {
    const QString appDir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        appDir + QStringLiteral("/../../docs/MANUAL.md"),      // dev: gui/build → repo/docs
        appDir + QStringLiteral("/docs/MANUAL.md"),            // installed alongside
        appDir + QStringLiteral("/../share/pontus/MANUAL.md"), // installed (share)
        appDir + QStringLiteral("/../doc/pontus/MANUAL.md"),
    };
    for (const QString& candidate : candidates) {
        const QFileInfo info(candidate);
        if (info.exists()) {
            return info.absoluteFilePath();
        }
    }
    return {};
}

void MainWindow::onManual() {
    const QString path = findManual();
    if (path.isEmpty()) {
        statusBar()->showMessage(QStringLiteral("Manual not found (docs/MANUAL.md)."));
        return;
    }
    // Render the Markdown to a self-contained HTML file and open that: browsers are
    // the default handler for .html (a raw .md opens in a text editor and wouldn't
    // render). Conversion is offline via QTextDocument — no extra dependency.
    QFile md(path);
    if (!md.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(path)); // fallback: hand it to the OS
        return;
    }
    const QString markdown = QString::fromUtf8(md.readAll());
    md.close();

    QTextDocument doc;
    doc.setMarkdown(markdown, QTextDocument::MarkdownDialectGitHub);
    QString html = doc.toHtml();
    // Inject readability CSS (theme-neutral, works on the browser's own background).
    const QString css = QStringLiteral(
        "<style>body{max-width:900px;margin:24px auto;padding:0 18px;"
        "font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;line-height:1.55;}"
        "pre,code{background:rgba(127,127,127,0.14);border-radius:4px;}"
        "pre{padding:10px;overflow:auto;}"
        "table{border-collapse:collapse;}"
        "th,td{border:1px solid rgba(127,127,127,0.45);padding:4px 9px;}</style>");
    html.replace(QStringLiteral("</head>"), css + QStringLiteral("</head>"));

    const QString out = QDir(QDir::tempPath()).filePath(QStringLiteral("pontus-manual.html"));
    QFile f(out);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(path)); // fallback
        return;
    }
    f.write(html.toUtf8());
    f.close();
    QDesktopServices::openUrl(QUrl::fromLocalFile(out));
}

void MainWindow::onAbout() {
    QMessageBox::about(
        this, QStringLiteral("About Pontus"),
        QStringLiteral(
            "<h3>Pontus %1</h3>"
            "<p>A GUI-native network scanner and asset-inventory platform — a modern, "
            "stateful successor to Nmap/Zenmap.</p>"
            "<p>Pontus treats the <b>asset</b> as the durable thing and a scan as an "
            "event against it: it keeps history, surfaces drift, ranks vulnerabilities "
            "by exploitability, and runs unattended.</p>"
            "<p><a href='https://github.com/Darian-Frey/Pontus'>github.com/Darian-Frey/Pontus</a></p>")
            .arg(client_.version()));
}

void MainWindow::onFilterChanged(const QString& text) {
    proxy_->setFilterFixedString(text);
    // If the user is typing (rather than applying a view), the filter is no longer
    // a named view — reset the combo to "All assets" without re-triggering a filter.
    if (!applyingView_ && views_ && views_->currentIndex() != 0) {
        const QSignalBlocker block(views_);
        views_->setCurrentIndex(0);
        if (deleteViewBtn_) {
            deleteViewBtn_->setEnabled(false);
        }
    }
}

void MainWindow::reloadViews() {
    const QSignalBlocker block(views_);
    views_->clear();
    views_->addItem(QStringLiteral("All assets"));
    views_->setItemData(0, QString(), kPatternRole);
    views_->setItemData(0, QStringLiteral("all"), kKindRole);
    for (const auto& v : kBuiltinViews) {
        views_->addItem(v.first);
        const int i = views_->count() - 1;
        views_->setItemData(i, v.second, kPatternRole);
        views_->setItemData(i, QStringLiteral("builtin"), kKindRole);
    }
    for (const auto& v : loadUserViews()) {
        views_->addItem(v.first);
        const int i = views_->count() - 1;
        views_->setItemData(i, v.second, kPatternRole);
        views_->setItemData(i, QStringLiteral("user"), kKindRole);
    }
    views_->setCurrentIndex(0);
}

void MainWindow::onViewSelected(int index) {
    if (index < 0) {
        return;
    }
    const QString kind = views_->itemData(index, kKindRole).toString();
    deleteViewBtn_->setEnabled(kind == QStringLiteral("user"));
    // Apply the view's pattern to the filter box (guarded so onFilterChanged does
    // not immediately reset the combo back to "All assets").
    applyingView_ = true;
    filter_->setText(views_->itemData(index, kPatternRole).toString());
    applyingView_ = false;
}

void MainWindow::onSaveView() {
    bool ok = false;
    const QString name = QInputDialog::getText(this, QStringLiteral("Save view"),
                                               QStringLiteral("Name for this filter:"),
                                               QLineEdit::Normal, QString(), &ok)
                             .trimmed();
    if (!ok || name.isEmpty()) {
        return;
    }
    QList<QPair<QString, QString>> views = loadUserViews();
    // Replace an existing view of the same name, else append.
    bool replaced = false;
    for (auto& v : views) {
        if (v.first == name) {
            v.second = filter_->text();
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        views.append({name, filter_->text()});
    }
    saveUserViews(views);
    reloadViews();
    views_->setCurrentText(name); // triggers onViewSelected → applies + enables Delete
    statusBar()->showMessage(QStringLiteral("Saved view \"%1\"").arg(name));
}

void MainWindow::onDeleteView() {
    const int index = views_->currentIndex();
    if (index < 0 || views_->itemData(index, kKindRole).toString() != QStringLiteral("user")) {
        return;
    }
    const QString name = views_->currentText();
    QList<QPair<QString, QString>> views = loadUserViews();
    views.removeIf([&name](const QPair<QString, QString>& v) { return v.first == name; });
    saveUserViews(views);
    reloadViews();
    views_->setCurrentIndex(0); // back to "All assets" (clears the filter)
    statusBar()->showMessage(QStringLiteral("Deleted view \"%1\"").arg(name));
}

void MainWindow::applyDensity(const QString& density) {
    const int rowH = (density == QLatin1String("compact")) ? 21 : 26;
    if (table_) {
        table_->verticalHeader()->setDefaultSectionSize(rowH);
    }
    if (history_) {
        history_->verticalHeader()->setDefaultSectionSize(rowH);
    }
}

void MainWindow::closeEvent(QCloseEvent* event) {
    // Persist the split position and inventory column layout for next launch (tier 4).
    QSettings s;
    s.beginGroup(QStringLiteral("layout"));
    if (splitter_) {
        s.setValue(QStringLiteral("splitter"), splitter_->saveState());
    }
    if (table_) {
        s.setValue(QStringLiteral("columns"), table_->horizontalHeader()->saveState());
    }
    s.endGroup();
    QMainWindow::closeEvent(event);
}

void MainWindow::reload() {
    model_->removeRows(0, model_->rowCount());
    history_->setRowCount(0);
    detailHeader_->setText(QStringLiteral("Select an asset"));
    macLabel_->clear();
    if (enrichLabel_) {
        enrichLabel_->hide();
    }
    if (osLabel_) {
        osLabel_->hide();
    }
    if (riskTimeline_) {
        riskTimeline_->setPoints({});
    }

    // Reset the annotation editor until an asset is (re)selected.
    currentAsset_ = -1;
    for (QLineEdit* e : {tagsEdit_, ownerEdit_, noteEdit_}) {
        if (e) {
            e->clear();
        }
    }
    for (QWidget* w : {static_cast<QWidget*>(tagsEdit_), static_cast<QWidget*>(ownerEdit_),
                       static_cast<QWidget*>(noteEdit_), static_cast<QWidget*>(saveAnnBtn_)}) {
        if (w) {
            w->setEnabled(false);
        }
    }

    const QJsonArray assets = client_.assets();
    for (const QJsonValue& v : assets) {
        const QJsonObject a = v.toObject();
        QList<QStandardItem*> row;
        row << numericItem(a.value("id").toInt());
        row << textItem(a.value("identity_kind").toString());
        row << textItem(a.value("identity_value").toString());
        row << textItem(orDash(a.value("hostname")));
        row << textItem(orDash(a.value("last_ip")));
        row << textItem(orDash(a.value("mac")));
        row << textItem(orDash(a.value("os")));
        QStringList services;
        for (const QJsonValue& s : a.value("services").toArray()) {
            services << s.toString();
        }
        row << textItem(services.isEmpty() ? QStringLiteral("-") : services.join(QStringLiteral(", ")));
        row << textItem(a.value("up").toBool() ? QStringLiteral("up") : QStringLiteral("down"));
        row << numericItem(a.value("observations").toInt());
        QStringList tags;
        for (const QJsonValue& t : a.value("tags").toArray()) {
            tags << t.toString();
        }
        row << textItem(tags.isEmpty() ? QStringLiteral("-") : tags.join(QStringLiteral(", ")));
        row << textItem(orDash(a.value("owner")));
        row << textItem(a.value("last_seen").toString());
        model_->appendRow(row);
    }
    // Column widths are governed by the per-column resize modes set in the
    // constructor (content-hugging + capped interactive), so no blanket
    // resizeColumnsToContents() here — that is what let Services balloon.
    statusBar()->showMessage(
        QStringLiteral("%1 — %2 asset(s)").arg(client_.dbPath()).arg(assets.size()));
}

void MainWindow::onSelectionChanged() {
    const QModelIndexList rows = table_->selectionModel()->selectedRows();
    if (rows.isEmpty()) {
        return;
    }
    const QModelIndex src = proxy_->mapToSource(rows.first());
    const long long id = model_->item(src.row(), 0)->data(Qt::DisplayRole).toLongLong();
    const QString identity = model_->item(src.row(), 2)->text();
    const QString mac = model_->item(src.row(), 5)->text();
    showHistory(id, identity, mac);
}

void MainWindow::onSaveAnnotation() {
    if (currentAsset_ < 0 || !client_.isOpen()) {
        return;
    }
    const long long asset = currentAsset_;
    if (!client_.setAnnotation(asset, tagsEdit_->text(), noteEdit_->text(), ownerEdit_->text())) {
        statusBar()->showMessage(QStringLiteral("Failed to save annotation for asset %1").arg(asset));
        return;
    }
    // Refresh the inventory so the Tags/Owner columns reflect the edit, then
    // reselect the same asset to keep the detail pane in place.
    reload();
    for (int r = 0; r < proxy_->rowCount(); ++r) {
        const QModelIndex idx = proxy_->index(r, 0);
        if (model_->item(proxy_->mapToSource(idx).row(), 0)->data(Qt::DisplayRole).toLongLong() == asset) {
            table_->selectRow(r);
            break;
        }
    }
    statusBar()->showMessage(QStringLiteral("Saved annotation for asset %1").arg(asset));
}

void MainWindow::showHistory(long long assetId, const QString& identity, const QString& mac) {
    detailHeader_->setText(QStringLiteral("Asset %1 — %2").arg(assetId).arg(identity));
    const bool haveMac = !mac.isEmpty() && mac != QStringLiteral("-");
    macLabel_->setText(QStringLiteral("MAC: %1").arg(haveMac ? mac : QStringLiteral("— (no MAC learned)")));

    // Load the annotation (F-032) into the now-enabled editor.
    currentAsset_ = assetId;
    const QJsonObject ann = client_.annotation(assetId);
    QStringList tags;
    for (const QJsonValue& t : ann.value("tags").toArray()) {
        tags << t.toString();
    }
    tagsEdit_->setText(tags.join(QStringLiteral(", ")));
    ownerEdit_->setText(ann.value("owner").toString());
    noteEdit_->setText(ann.value("note").toString());
    for (QWidget* w : {static_cast<QWidget*>(tagsEdit_), static_cast<QWidget*>(ownerEdit_),
                       static_cast<QWidget*>(noteEdit_), static_cast<QWidget*>(saveAnnBtn_)}) {
        w->setEnabled(true);
    }
    const QJsonArray history = client_.assetHistory(assetId);
    history_->setRowCount(history.size());
    for (int i = 0; i < history.size(); ++i) {
        const QJsonObject o = history.at(i).toObject();
        const QJsonObject state = o.value("state").toObject();
        auto* obsItem = new QTableWidgetItem(o.value("observed_at").toString());
        obsItem->setToolTip(obsItem->text()); // elided timestamp → full on hover
        history_->setItem(i, 0, obsItem);
        history_->setItem(i, 1, new QTableWidgetItem(QString::number(o.value("scan_id").toInt())));
        history_->setItem(i, 2, new QTableWidgetItem(o.value("ip").toString()));
        history_->setItem(i, 3, new QTableWidgetItem(state.value("up").toBool() ? "yes" : "no"));
        const QJsonValue os = state.value("os_guess");
        history_->setItem(i, 4, new QTableWidgetItem(os.isString() ? os.toString() : QStringLiteral("-")));
        auto* portsItem = new QTableWidgetItem(portsSummary(state));
        portsItem->setToolTip(portsItem->text()); // full open-ports list on hover
        history_->setItem(i, 5, portsItem);
    }
    // Column widths follow the resize modes set in the constructor (no blanket
    // resize — Open ports stretches and elides).

    // Risk timeline (F-034): exposure/risk charted across the asset's scans.
    riskTimeline_->setPoints(client_.assetRiskTimeline(assetId));

    // Reconciled OS (F-040): every collected OS signal merged into one guess with
    // an evidence trail. Hidden when the asset has no OS signals yet.
    const QJsonObject os = client_.reconciledOs(assetId);
    if (os.isEmpty()) {
        osLabel_->hide();
    } else {
        const QString detail = os.value(QStringLiteral("detail")).toString();
        const QString family = os.value(QStringLiteral("family")).toString();
        const QString label = detail.isEmpty() ? family
                              : detail.startsWith(family) ? detail
                              : QStringLiteral("%1 (%2)").arg(family, detail);
        const int conf = qRound(os.value(QStringLiteral("confidence")).toDouble() * 100.0);
        QString html = QStringLiteral("<b>OS:</b> %1 &mdash; %2%")
                           .arg(label.toHtmlEscaped())
                           .arg(conf);
        const QJsonArray evidence = os.value(QStringLiteral("evidence")).toArray();
        for (const QJsonValue& e : evidence) {
            html += QStringLiteral("<br><span style='color:gray'>&nbsp;&nbsp;%1</span>")
                        .arg(e.toString().toHtmlEscaped());
        }
        osLabel_->setText(html);
        osLabel_->show();
    }

    // Enrichment (F-027): ASN / owner / country / cloud for a public IP. Hidden
    // when the asset has not been enriched (e.g. a private-IP LAN host).
    const QJsonObject enr = client_.enrichment(assetId);
    if (enr.isEmpty()) {
        enrichLabel_->hide();
    } else {
        QStringList parts;
        const QJsonValue asn = enr.value(QStringLiteral("asn"));
        const QString owner = enr.value(QStringLiteral("asn_name")).toString();
        if (asn.isDouble()) {
            parts << (owner.isEmpty() ? QStringLiteral("AS%1").arg(asn.toInteger())
                                      : QStringLiteral("AS%1 %2").arg(asn.toInteger()).arg(owner));
        } else if (!owner.isEmpty()) {
            parts << owner;
        }
        const QString country = enr.value(QStringLiteral("country")).toString();
        if (!country.isEmpty()) {
            parts << country;
        }
        const QString cloud = enr.value(QStringLiteral("cloud")).toString();
        if (!cloud.isEmpty()) {
            parts << cloud;
        }
        // Rich-text key/value rows with accent-coloured labels (tier 3).
        const QString accent = QApplication::palette().color(QPalette::Link).name();
        const auto row = [&accent](const QString& label, const QString& value) {
            return QStringLiteral("<b style='color:%1'>%2</b>&nbsp;%3")
                .arg(accent, label, value.toHtmlEscaped());
        };
        QStringList rows;
        rows << row(QStringLiteral("Network"),
                    parts.isEmpty() ? QStringLiteral("—") : parts.join(QStringLiteral(" · ")));

        // WHOIS ownership (F-027 WHOIS), if `enrich --whois` recorded any.
        QStringList whois;
        const QString org = enr.value(QStringLiteral("whois_org")).toString();
        const QString netname = enr.value(QStringLiteral("whois_netname")).toString();
        const QString abuse = enr.value(QStringLiteral("whois_abuse")).toString();
        if (!org.isEmpty()) {
            whois << org;
        }
        if (!netname.isEmpty()) {
            whois << netname;
        }
        if (!abuse.isEmpty()) {
            whois << abuse;
        }
        if (!whois.isEmpty()) {
            rows << row(QStringLiteral("WHOIS"), whois.join(QStringLiteral(" · ")));
        }

        // City-level geolocation (F-027 geo), if `enrich --geo` recorded any.
        QStringList place;
        const QString city = enr.value(QStringLiteral("geo_city")).toString();
        const QString region = enr.value(QStringLiteral("geo_region")).toString();
        if (!city.isEmpty()) {
            place << city;
        }
        if (!region.isEmpty()) {
            place << region;
        }
        const QString latlon = enr.value(QStringLiteral("geo_latlon")).toString();
        if (!place.isEmpty() || !latlon.isEmpty()) {
            QString loc = place.join(QStringLiteral(", "));
            if (!latlon.isEmpty()) {
                loc += loc.isEmpty() ? latlon : QStringLiteral(" (%1)").arg(latlon);
            }
            rows << row(QStringLiteral("Location"), loc);
        }
        enrichLabel_->setText(rows.join(QStringLiteral("<br>")));
        enrichLabel_->show();
    }

    // Deep-inspection findings for the newest observation (history is newest-first),
    // rendered as themed HTML rows; empty → the placeholder shows.
    const QString inspection =
        history.isEmpty() ? QString() : inspectionText(history.at(0).toObject().value("state").toObject());
    if (inspection.isEmpty()) {
        inspection_->clear();
    } else {
        inspection_->setHtml(inspection);
    }
}
